package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

const testWebhookSecret = "01234567890123456789012345678901"

func TestHTTPSenderSignsRawEnvelopeAndHTTPStatusClassification(t *testing.T) {
	for _, tt := range []struct {
		status    int
		transient bool
	}{
		{200, false}, {204, false}, {302, false}, {400, false}, {401, false}, {404, false},
		{408, true}, {429, true}, {500, true}, {503, true},
	} {
		t.Run(strconv.Itoa(tt.status), func(t *testing.T) {
			if got := transientHTTPStatus(tt.status); got != tt.transient {
				t.Fatalf("transientHTTPStatus(%d) = %t, want %t", tt.status, got, tt.transient)
			}
		})
	}

	receiver := newWebhookReceiver(testWebhookSecret, false)
	server := httptest.NewServer(receiver)
	defer server.Close()
	sender := NewHTTPSenderWithOptions(server.Client(), SenderOptions{AllowLoopbackForTest: true})
	event := domain.WebhookEvent{
		EventID: "event-1", TenantID: "tenant-1", Type: domain.WebhookEventMatched,
		OccurredAt: time.Now().UTC(), Payload: json.RawMessage(`{"amount_cents":101}`),
	}
	result, err := sender.Send(context.Background(), OutboundWebhook{Event: event, URL: server.URL, Secret: testWebhookSecret})
	if err != nil || result.StatusCode != http.StatusNoContent {
		t.Fatalf("Send() = %+v, %v", result, err)
	}
	requests := receiver.snapshot()
	if len(requests) != 1 || requests[0].accepted != http.StatusNoContent {
		t.Fatalf("receiver requests = %+v", requests)
	}
}

func TestHTTPSenderUsesNanosecondTimestampForRapidRequests(t *testing.T) {
	receiver := newWebhookReceiver(testWebhookSecret, false)
	server := httptest.NewServer(receiver)
	defer server.Close()
	sender := NewHTTPSenderWithOptions(server.Client(), SenderOptions{AllowLoopbackForTest: true})
	base := time.Now().UTC().UnixNano()
	sender.now = func() time.Time { return time.Unix(0, base) }
	event := domain.WebhookEvent{
		EventID: "event-rapid", TenantID: "tenant-1", Type: domain.WebhookEventMatched,
		OccurredAt: time.Now().UTC(), Payload: json.RawMessage(`{}`),
	}
	for range 2 {
		if _, err := sender.Send(context.Background(), OutboundWebhook{Event: event, URL: server.URL, Secret: testWebhookSecret}); err != nil {
			t.Fatal(err)
		}
	}
	requests := receiver.snapshot()
	if len(requests) != 2 {
		t.Fatalf("requests = %+v", requests)
	}
	first, err := strconv.ParseInt(requests[0].timestamp, 10, 64)
	if err != nil || first < 1_000_000_000_000_000_000 {
		t.Fatalf("timestamp = %q, want Unix nanoseconds", requests[0].timestamp)
	}
	second, err := strconv.ParseInt(requests[1].timestamp, 10, 64)
	if err != nil || second != first+1 {
		t.Fatalf("second timestamp = %d, want %d", second, first+1)
	}
	if requests[0].signature == requests[1].signature {
		t.Fatalf("identical clock readings reused signature: %+v", requests)
	}
}

func TestHTTPSenderBlocksLoopbackUnlessExplicitlyAllowed(t *testing.T) {
	receiver := newWebhookReceiver(testWebhookSecret, false)
	server := httptest.NewServer(receiver)
	defer server.Close()
	sender := NewHTTPSenderWithOptions(server.Client(), SenderOptions{})
	event := domain.WebhookEvent{EventID: "event-ssrf", TenantID: "tenant-1", Type: domain.WebhookEventMatched, Payload: json.RawMessage(`{}`)}
	if _, err := sender.Send(context.Background(), OutboundWebhook{Event: event, URL: server.URL, Secret: testWebhookSecret}); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("loopback send error = %v, want blocked loopback", err)
	}
	if got := len(receiver.snapshot()); got != 0 {
		t.Fatalf("blocked loopback receiver got %d requests", got)
	}
}

func TestHTTPSenderBlocksPrivateLinkLocalAndMetadataResolvedAddresses(t *testing.T) {
	for _, tt := range []struct {
		name string
		ips  []string
	}{
		{"private", []string{"10.0.0.1"}},
		{"private-ipv6", []string{"fd00::1"}},
		{"link-local", []string{"169.254.169.254"}},
		{"cgnat", []string{"100.64.0.1"}},
		{"metadata", []string{"100.100.100.200"}},
		{"benchmark", []string{"198.18.0.1"}},
		{"documentation-v4", []string{"192.0.2.1"}},
		{"documentation-v6", []string{"3fff::1"}},
		{"reserved-v4", []string{"240.0.0.1"}},
		{"multicast-v6", []string{"ff00::1"}},
		{"mixed-public-private", []string{"8.8.8.8", "10.0.0.1"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resolver := staticIPResolver{host: "webhook.example", ips: parseTestIPs(tt.ips)}
			sender := NewHTTPSenderWithOptions(&http.Client{Timeout: time.Second}, SenderOptions{Resolver: resolver})
			event := domain.WebhookEvent{EventID: "event-ssrf", TenantID: "tenant-1", Type: domain.WebhookEventMatched, Payload: json.RawMessage(`{}`)}
			if _, err := sender.Send(context.Background(), OutboundWebhook{Event: event, URL: "http://webhook.example/webhook", Secret: testWebhookSecret}); err == nil || !strings.Contains(err.Error(), "blocked") {
				t.Fatalf("resolved send error = %v, want blocked address", err)
			}
		})
	}
}

func TestHTTPSenderDoesNotFollowRedirects(t *testing.T) {
	var targetRequests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetRequests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()
	sender := NewHTTPSenderWithOptions(redirect.Client(), SenderOptions{AllowLoopbackForTest: true})
	event := domain.WebhookEvent{EventID: "event-redirect", TenantID: "tenant-1", Type: domain.WebhookEventMatched, Payload: json.RawMessage(`{}`)}
	result, err := sender.Send(context.Background(), OutboundWebhook{Event: event, URL: redirect.URL, Secret: testWebhookSecret})
	if err != nil || result.StatusCode != http.StatusFound {
		t.Fatalf("redirect result = %+v, %v", result, err)
	}
	if got := targetRequests.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests", got)
	}
}

type staticIPResolver struct {
	host string
	ips  []net.IP
}

func (r staticIPResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if host != r.host {
		return nil, fmt.Errorf("unexpected DNS host %q", host)
	}
	result := make([]net.IPAddr, 0, len(r.ips))
	for _, ip := range r.ips {
		result = append(result, net.IPAddr{IP: ip})
	}
	return result, nil
}

func parseTestIPs(values []string) []net.IP {
	result := make([]net.IP, 0, len(values))
	for _, value := range values {
		result = append(result, net.ParseIP(value))
	}
	return result
}

func TestWebhookReceiverRejectsStaleAndReplayedRequestsButDeduplicatesEventID(t *testing.T) {
	receiver := newWebhookReceiver(testWebhookSecret, true)
	server := httptest.NewServer(receiver)
	defer server.Close()
	body := []byte(`{"event_id":"event-replay","tenant_id":"tenant-1","type":"tenant.silent","occurred_at":"2026-11-29T12:00:00Z","payload":{}}`)

	stale := time.Now().Add(-10 * time.Minute).UnixNano()
	if status := signedRequest(t, server.URL, body, stale, testWebhookSecret); status != http.StatusUnauthorized {
		t.Fatalf("stale timestamp status = %d, want 401", status)
	}
	fresh := time.Now().UnixNano()
	if status := signedRequest(t, server.URL, body, fresh, testWebhookSecret); status != http.StatusNoContent {
		t.Fatalf("fresh request status = %d, want 204", status)
	}
	if status := signedRequest(t, server.URL, body, fresh, testWebhookSecret); status != http.StatusConflict {
		t.Fatalf("replayed timestamp/signature status = %d, want 409", status)
	}
	if status := signedRequest(t, server.URL, body, fresh+1, testWebhookSecret); status != http.StatusOK {
		t.Fatalf("idempotent event retry status = %d, want 200", status)
	}
	if got := receiver.processedCount(); got != 1 {
		t.Fatalf("processed event count = %d, want 1", got)
	}
}

func TestWorkerRetries5xxWithSameEventIDAndRecordsSuccess(t *testing.T) {
	repo, tenant := newWorkerFixture(t)
	receiver := newWebhookReceiver(testWebhookSecret, false)
	receiver.statuses = []int{http.StatusServiceUnavailable, http.StatusNoContent}
	server := httptest.NewServer(receiver)
	defer server.Close()
	endpoint, err := repo.CreateWebhookEndpoint(context.Background(), domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: server.URL, Secret: testWebhookSecret,
	})
	if err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(context.Background(), domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventMatched, DedupeKey: "matched-1", Payload: json.RawMessage(`{"amount_cents":101}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := newTestWorker(repo, server.Client(), 3)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	pending, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || pending.Status != domain.WebhookEventPending || pending.Attempts != 1 || pending.LastError == "" {
		t.Fatalf("pending event = %+v, %v", pending, err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	sent, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || sent.Status != domain.WebhookEventSent || sent.Attempts != 2 || sent.LastError != "" {
		t.Fatalf("sent event = %+v, %v", sent, err)
	}
	requests := receiver.snapshot()
	if len(requests) != 2 || requests[0].eventID != event.EventID || requests[1].eventID != event.EventID {
		t.Fatalf("requests = %+v", requests)
	}
	if requests[0].signature == requests[1].signature {
		t.Fatalf("rapid retry reused signature: %+v", requests)
	}
	for _, request := range requests {
		if !strings.HasSuffix(request.occurredAt, "Z") {
			t.Fatalf("occurred_at = %q, want UTC", request.occurredAt)
		}
	}
	if endpoint.ID == "" || strings.Contains(sent.LastError, testWebhookSecret) {
		t.Fatalf("endpoint=%+v error=%q", endpoint, sent.LastError)
	}
}

func TestWorkerDeadLettersPermanentFailureAndReplayKeepsEventID(t *testing.T) {
	repo, tenant := newWorkerFixture(t)
	receiver := newWebhookReceiver(testWebhookSecret, false)
	receiver.statuses = []int{http.StatusBadRequest, http.StatusNoContent}
	server := httptest.NewServer(receiver)
	defer server.Close()
	if _, err := repo.CreateWebhookEndpoint(context.Background(), domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: server.URL, Secret: testWebhookSecret,
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(context.Background(), domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := newTestWorker(repo, server.Client(), 5)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	dead, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || dead.Status != domain.WebhookEventDeadLetter || dead.Attempts != 1 {
		t.Fatalf("dead event = %+v, %v", dead, err)
	}
	generation, err := repo.ReplayWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || generation != 2 {
		t.Fatalf("replay = %d, %v", generation, err)
	}
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	sent, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || sent.Status != domain.WebhookEventSent || sent.Attempts != 1 {
		t.Fatalf("replayed event = %+v, %v", sent, err)
	}
	requests := receiver.snapshot()
	if len(requests) != 2 || requests[0].eventID != event.EventID || requests[1].eventID != event.EventID {
		t.Fatalf("replay requests = %+v", requests)
	}
}

func TestWorkerStopsTransientRetriesAtConfiguredAttemptLimit(t *testing.T) {
	repo, tenant := newWorkerFixture(t)
	receiver := newWebhookReceiver(testWebhookSecret, false)
	receiver.statuses = []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable}
	server := httptest.NewServer(receiver)
	defer server.Close()
	if _, err := repo.CreateWebhookEndpoint(context.Background(), domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: server.URL, Secret: testWebhookSecret,
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(context.Background(), domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	worker := newTestWorker(repo, server.Client(), 2)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	dead, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || dead.Status != domain.WebhookEventDeadLetter || dead.Attempts != 2 {
		t.Fatalf("dead event = %+v, %v", dead, err)
	}
	if got := len(receiver.snapshot()); got != 2 {
		t.Fatalf("request count = %d, want 2", got)
	}
}

func TestWorkerTreatsNetworkFailureAsTransient(t *testing.T) {
	repo, tenant := newWorkerFixture(t)
	server := httptest.NewServer(newWebhookReceiver(testWebhookSecret, false))
	url := server.URL + "?token=do-not-record"
	server.Close()
	if _, err := repo.CreateWebhookEndpoint(context.Background(), domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: url, Secret: testWebhookSecret,
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(context.Background(), domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := newTestWorker(repo, http.DefaultClient, 2).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	pending, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || pending.Status != domain.WebhookEventPending || pending.Attempts != 1 || pending.LastError == "" {
		t.Fatalf("network failure event = %+v, %v", pending, err)
	}
	if strings.Contains(pending.LastError, "do-not-record") {
		t.Fatalf("network error leaked endpoint query: %q", pending.LastError)
	}
}

func TestWorkerRechecksTenantStatusAfterClaimBeforeSending(t *testing.T) {
	repo, tenant := newWorkerFixture(t)
	receiver := newWebhookReceiver(testWebhookSecret, false)
	server := httptest.NewServer(receiver)
	defer server.Close()
	if _, err := repo.CreateWebhookEndpoint(context.Background(), domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: server.URL, Secret: testWebhookSecret,
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(context.Background(), domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	wrapped := &suspendAfterClaimRepository{WebhookWorkerRepository: repo, lifecycle: repo, tenantID: tenant.ID}
	worker := newTestWorker(wrapped, server.Client(), 2)
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(receiver.snapshot()); got != 0 {
		t.Fatalf("suspended tenant received %d requests", got)
	}
	pending, _, err := repo.GetWebhookEvent(context.Background(), tenant.ID, event.EventID)
	if err != nil || pending.Status != domain.WebhookEventPending || pending.Attempts != 0 {
		t.Fatalf("paused event = %+v, %v", pending, err)
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(context.Background(), tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(receiver.snapshot()); got != 1 {
		t.Fatalf("reactivated request count = %d, want 1", got)
	}
}

func TestWorkerProcessesTenantsBeyondFirstPage(t *testing.T) {
	repo, _ := newWorkerFixture(t)
	ctx := context.Background()
	for _, email := range []string{"worker-2@example.com", "worker-3@example.com"} {
		if _, err := repo.CreateTenant(ctx, store.NewTenant{
			RegisteredEmail: email, AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
		}); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := repo.ActiveTenantIDs(ctx, "", 100)
	if err != nil || len(ids) != 3 {
		t.Fatalf("active tenants = %+v, %v", ids, err)
	}
	targetID := ids[len(ids)-1]
	receiver := newWebhookReceiver(testWebhookSecret, false)
	server := httptest.NewServer(receiver)
	defer server.Close()
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: targetID, URL: server.URL, Secret: testWebhookSecret,
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: targetID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	worker := newTestWorker(repo, server.Client(), 2)
	worker.config.TenantLimit = 1
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(receiver.snapshot()); got != 1 {
		t.Fatalf("later tenant page received %d requests, want 1", got)
	}
}

func TestWorkerReconcilesFailedSendAfterSuspensionAndReactivation(t *testing.T) {
	repo, tenant := newRestrictedWorkerFixture(t)
	ctx := context.Background()
	receiver := newWebhookReceiver(testWebhookSecret, false)
	receiver.statuses = []int{http.StatusServiceUnavailable}
	server := httptest.NewServer(receiver)
	defer server.Close()
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: server.URL, Secret: testWebhookSecret,
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	sender := &suspendDuringSendRepository{
		Sender: NewHTTPSenderWithOptions(server.Client(), SenderOptions{AllowLoopbackForTest: true}),
		repo:   repo, tenantID: tenant.ID,
	}
	worker := newTestWorkerWithSender(repo, sender, 3)
	worker.config.RetryPolicy = domain.RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Hour, MaxBackoff: time.Hour}
	if err := worker.RunOnce(ctx); !errors.Is(err, store.ErrWebhookAggregateDeferred) {
		t.Fatalf("first RunOnce() error = %v, want deferred aggregate", err)
	}
	if got := len(receiver.snapshot()); got != 1 {
		t.Fatalf("in-flight requests = %d, want 1", got)
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	pending, _, err := repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || pending.Status != domain.WebhookEventPending || pending.Attempts != 1 || pending.LastError == "" {
		t.Fatalf("reconciled worker event = %+v, %v", pending, err)
	}
	if got := len(receiver.snapshot()); got != 1 {
		t.Fatalf("scheduled retry was sent early: %d requests", got)
	}
}

type suspendDuringSendRepository struct {
	Sender
	repo     *store.Store
	tenantID string
	once     sync.Once
	err      error
}

func (s *suspendDuringSendRepository) Send(ctx context.Context, request OutboundWebhook) (SendResult, error) {
	s.once.Do(func() {
		status := domain.TenantSuspended
		_, s.err = s.repo.UpdateTenantLifecycle(ctx, s.tenantID, domain.TenantLifecycleUpdate{Status: &status})
	})
	if s.err != nil {
		return SendResult{}, s.err
	}
	return s.Sender.Send(ctx, request)
}

func TestWorkerRunReturnsWhenContextIsCanceled(t *testing.T) {
	repo, _ := newWorkerFixture(t)
	worker := newTestWorker(repo, http.DefaultClient, 2)
	worker.config.PollInterval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- worker.Run(ctx) }()
	time.Sleep(15 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not stop after cancellation")
	}
}

type suspendAfterClaimRepository struct {
	domain.WebhookWorkerRepository
	lifecycle interface {
		UpdateTenantLifecycle(context.Context, string, domain.TenantLifecycleUpdate) (domain.Tenant, error)
	}
	tenantID  string
	suspended bool
}

func (r *suspendAfterClaimRepository) ClaimWebhookDeliveries(ctx context.Context, tenantID string, now time.Time, lease time.Duration, limit int) ([]domain.ClaimedWebhookDelivery, error) {
	claims, err := r.WebhookWorkerRepository.ClaimWebhookDeliveries(ctx, tenantID, now, lease, limit)
	if err == nil && len(claims) > 0 && !r.suspended {
		status := domain.TenantSuspended
		_, err = r.lifecycle.UpdateTenantLifecycle(ctx, tenantID, domain.TenantLifecycleUpdate{Status: &status})
		r.suspended = err == nil
	}
	return claims, err
}

func newTestWorker(repo domain.WebhookWorkerRepository, client *http.Client, maxAttempts int) *Worker {
	return newTestWorkerWithSender(repo, NewHTTPSenderWithOptions(client, SenderOptions{AllowLoopbackForTest: true}), maxAttempts)
}

func newTestWorkerWithSender(repo domain.WebhookWorkerRepository, sender Sender, maxAttempts int) *Worker {
	cfg := DefaultConfig()
	cfg.RetryPolicy = domain.RetryPolicy{MaxAttempts: maxAttempts, InitialBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond}
	cfg.PollInterval = time.Millisecond
	cfg.BatchSize = 10
	cfg.TenantLimit = 10
	cfg.Lease = time.Minute
	cfg.Jitter = func() float64 { return 1 }
	worker, err := New(repo, sender, cfg)
	if err != nil {
		panic(err)
	}
	return worker
}

func newWorkerFixture(t *testing.T) (*store.Store, store.CreatedTenant) {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	schema := fmt.Sprintf("webhook_worker_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	})
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	repo, err := store.New(ctx, databaseURL+separator+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "worker@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo, tenant
}

func newRestrictedWorkerFixture(t *testing.T) (*store.Store, store.CreatedTenant) {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	role := fmt.Sprintf("pagos_webhook_worker_%d", time.Now().UnixNano())
	password := role + "_password"
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("webhook_worker_rls_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema+` AUTHORIZATION `+quotedRole); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(context.Background(), `DROP OWNED BY `+quotedRole)
		_, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+quotedRole)
	})
	parsedURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	parsedURL.User = url.UserPassword(role, password)
	query := parsedURL.Query()
	query.Set("search_path", schema)
	parsedURL.RawQuery = query.Encode()
	repo, err := store.New(ctx, parsedURL.String(), testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "worker-rls@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo, tenant
}

type capturedWebhook struct {
	eventID    string
	signature  string
	timestamp  string
	occurredAt string
	accepted   int
}

type webhookReceiver struct {
	mu        sync.Mutex
	secret    string
	strict    bool
	statuses  []int
	requests  []capturedWebhook
	seenSig   map[string]bool
	processed map[string]bool
}

func newWebhookReceiver(secret string, strict bool) *webhookReceiver {
	return &webhookReceiver{
		secret: secret, strict: strict, seenSig: make(map[string]bool), processed: make(map[string]bool),
	}
}

func (r *webhookReceiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	timestampText := req.Header.Get(domain.HeaderWebhookTimestamp)
	timestamp, err := strconv.ParseInt(timestampText, 10, 64)
	if err != nil || time.Since(time.Unix(0, timestamp)) > 5*time.Minute || time.Unix(0, timestamp).Sub(time.Now()) > 5*time.Minute {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	signature := req.Header.Get(domain.HeaderWebhookSignature)
	mac := hmac.New(sha256.New, []byte(r.secret))
	_, _ = mac.Write([]byte(timestampText + "."))
	_, _ = mac.Write(body)
	providedSignature, decodeErr := hex.DecodeString(signature)
	if decodeErr != nil || !hmac.Equal(mac.Sum(nil), providedSignature) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var event domain.WebhookEvent
	if err := json.Unmarshal(body, &event); err != nil || req.Header.Get(domain.HeaderWebhookEventID) != event.EventID {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.strict && r.seenSig[signature] {
		w.WriteHeader(http.StatusConflict)
		return
	}
	r.seenSig[signature] = true
	if r.processed[event.EventID] {
		r.requests = append(r.requests, capturedWebhook{eventID: event.EventID, signature: signature, timestamp: timestampText, occurredAt: event.OccurredAt.Format(time.RFC3339Nano), accepted: http.StatusOK})
		w.WriteHeader(http.StatusOK)
		return
	}
	status := http.StatusNoContent
	if len(r.statuses) > 0 {
		status = r.statuses[0]
		r.statuses = r.statuses[1:]
	}
	r.requests = append(r.requests, capturedWebhook{eventID: event.EventID, signature: signature, timestamp: timestampText, occurredAt: event.OccurredAt.Format(time.RFC3339Nano), accepted: status})
	if status >= 200 && status < 300 {
		r.processed[event.EventID] = true
	}
	w.WriteHeader(status)
}

func (r *webhookReceiver) snapshot() []capturedWebhook {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]capturedWebhook(nil), r.requests...)
}

func (r *webhookReceiver) processedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.processed)
}

func signedRequest(t *testing.T, url string, body []byte, timestamp int64, secret string) int {
	t.Helper()
	timestampText := strconv.FormatInt(timestamp, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestampText + "."))
	_, _ = mac.Write(body)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(domain.HeaderWebhookTimestamp, timestampText)
	req.Header.Set(domain.HeaderWebhookSignature, hex.EncodeToString(mac.Sum(nil)))
	req.Header.Set(domain.HeaderWebhookEventID, "event-replay")
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return response.StatusCode
}
