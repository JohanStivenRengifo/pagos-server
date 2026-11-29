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
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/store"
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
	sender := NewHTTPSender(server.Client())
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

func TestWebhookReceiverRejectsStaleAndReplayedRequestsButDeduplicatesEventID(t *testing.T) {
	receiver := newWebhookReceiver(testWebhookSecret, true)
	server := httptest.NewServer(receiver)
	defer server.Close()
	body := []byte(`{"event_id":"event-replay","tenant_id":"tenant-1","type":"tenant.silent","occurred_at":"2026-11-29T12:00:00Z","payload":{}}`)

	stale := time.Now().Add(-10 * time.Minute).Unix()
	if status := signedRequest(t, server.URL, body, stale, testWebhookSecret); status != http.StatusUnauthorized {
		t.Fatalf("stale timestamp status = %d, want 401", status)
	}
	fresh := time.Now().Unix()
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
	cfg := DefaultConfig()
	cfg.RetryPolicy = domain.RetryPolicy{MaxAttempts: maxAttempts, InitialBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond}
	cfg.PollInterval = time.Millisecond
	cfg.BatchSize = 10
	cfg.TenantLimit = 10
	cfg.Lease = time.Minute
	cfg.Jitter = func() float64 { return 1 }
	worker, err := New(repo, NewHTTPSender(client), cfg)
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
	repo, err := store.New(ctx, databaseURL+separator+"search_path="+schema)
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
	if err != nil || time.Since(time.Unix(timestamp, 0)) > 5*time.Minute || time.Unix(timestamp, 0).Sub(time.Now()) > 5*time.Minute {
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
