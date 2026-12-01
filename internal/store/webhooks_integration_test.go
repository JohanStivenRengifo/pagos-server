package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func TestRequiredWebhookEventsAreTransactionalAndTenantScoped(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "events@example.com")
	other := createWebhookTestTenant(t, repo, "other-events@example.com")
	endpoint, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.ID == "" || endpoint.Secret != "01234567890123456789012345678901" {
		t.Fatalf("created endpoint = %+v", endpoint)
	}
	listed, err := repo.ListWebhookEndpoints(ctx, tenant.ID)
	if err != nil || len(listed) != 1 || listed[0].URL != endpoint.URL {
		t.Fatalf("listed endpoints = %+v, %v", listed, err)
	}

	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "matched", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	result, err := repo.IngestBankMessage(ctx, testBankMessage(tenant.ID, "<matched@example.com>", intent.ExpectedAmountCents, time.Now()))
	if err != nil || result.Status != "MATCHED" {
		t.Fatalf("match = %+v, %v", result, err)
	}

	expiring, err := repo.CreatePaymentIntent(ctx, tenant.ID, "expired", 200000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.ExpireTenantIntents(ctx, tenant.ID, expiring.GraceUntil.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := repo.ExpireTenantIntents(ctx, tenant.ID, expiring.GraceUntil.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}

	review := ReviewMessage{
		TenantID: tenant.ID, Source: "bancolombia", MessageID: "<review@example.com>",
		BodyHash: sha256.Sum256([]byte("review")), Status: "REVIEW", Reason: "parser review", Raw: []byte("review"),
	}
	if err := repo.RecordReview(ctx, review); err != nil {
		t.Fatal(err)
	}
	review.MessageID = "<rejected@example.com>"
	review.BodyHash = sha256.Sum256([]byte("rejected"))
	review.Raw = []byte("rejected")
	review.Status = "REJECTED_AUTH"
	if err := repo.RecordReview(ctx, review); err != nil {
		t.Fatal(err)
	}

	payload := json.RawMessage(`{"silence_hours":24}`)
	first, created, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: payload,
	})
	if err != nil || !created {
		t.Fatalf("emit tenant.silent = %+v, %t, %v", first, created, err)
	}
	_, created, err = repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: payload,
	})
	if err != nil || created {
		t.Fatalf("duplicate tenant.silent created = %t, %v", created, err)
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: other.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: payload,
	}); err != nil {
		t.Fatal(err)
	}

	events, err := repo.ListWebhookEvents(ctx, tenant.ID, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	counts := make(map[domain.WebhookEventType]int)
	for _, event := range events {
		counts[event.Type]++
		if event.TenantID != tenant.ID || event.EventID == "" || event.OccurredAt.IsZero() || !json.Valid(event.Payload) {
			t.Fatalf("invalid event = %+v", event)
		}
	}
	for _, eventType := range []domain.WebhookEventType{
		domain.WebhookEventMatched, domain.WebhookEventExpired,
		domain.WebhookEventPaymentIntentReviewRequired, domain.WebhookEventInboundRejected, domain.WebhookEventTenantSilent,
	} {
		if counts[eventType] != 1 {
			t.Fatalf("event count %s = %d, want 1; all=%+v", eventType, counts[eventType], counts)
		}
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 20)
	if err != nil || len(claims) != len(events) {
		t.Fatalf("claims = %d, events = %d, error = %v", len(claims), len(events), err)
	}
	for _, claim := range claims {
		if claim.EndpointID != endpoint.ID || claim.URL != endpoint.URL || claim.Secret != endpoint.Secret || claim.TenantID != tenant.ID {
			t.Fatalf("claim = %+v", claim)
		}
	}
	otherEvents, err := repo.ListWebhookEvents(ctx, other.ID, "", 20)
	if err != nil || len(otherEvents) != 1 || otherEvents[0].Type != domain.WebhookEventTenantSilent {
		t.Fatalf("other tenant events = %+v, %v", otherEvents, err)
	}
}

func TestWebhookCreationAuditDoesNotCopyURLQueryCredentials(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "audit@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook?token=do-not-audit", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := repo.ListAudit(ctx, tenant.ID, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var creation *domain.AuditEntry
	for i := range entries {
		if entries[i].Action == "webhook.create" {
			creation = &entries[i]
			break
		}
	}
	if creation == nil {
		t.Fatalf("webhook.create audit not found: %+v", entries)
	}
	raw, err := json.Marshal(creation.Diff)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "do-not-audit") {
		t.Fatalf("webhook audit leaked URL query: %s", raw)
	}
}

func TestNewWebhookEndpointDoesNotReplayAlreadySentHistory(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "history@example.com")
	event, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/one", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claims = %+v, %v", claims, err)
	}
	if err := repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claims[0].DeliveryID, TenantID: tenant.ID, Attempt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/two", Secret: "11234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	claims, err = repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 10)
	if err != nil || len(claims) != 0 {
		t.Fatalf("new endpoint replayed sent history: claims=%+v event=%+v error=%v", claims, event, err)
	}
}

func TestWebhookClaimsPauseWhileTenantIsSuspended(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "paused@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	suspended := domain.TenantSuspended
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 10)
	if err != nil || len(claims) != 0 {
		t.Fatalf("suspended claims = %+v, %v", claims, err)
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	claims, err = repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 10)
	if err != nil || len(claims) != 1 {
		t.Fatalf("reactivated claims = %+v, %v", claims, err)
	}
}

func TestSuspensionDuringSendDefersAggregateAndReconciliationRepairsIt(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createWebhookTestTenant(t, repo, "inflight-suspension@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
	if err != nil || len(claims) != 1 {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
	suspended := domain.TenantSuspended
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	status, found, err := repo.TenantStatus(ctx, tenant.ID)
	if err != nil || !found || status != domain.TenantSuspended {
		t.Fatalf("tenant status before completion = %q, %t, %v", status, found, err)
	}
	if err := repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claims[0].DeliveryID, TenantID: tenant.ID, Attempt: 1,
	}); !errors.Is(err, ErrWebhookAggregateDeferred) {
		t.Fatalf("completion error = %v, want deferred aggregate", err)
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	stale, found, err := repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || !found || stale.Status != domain.WebhookEventPending || stale.Attempts != 0 {
		t.Fatalf("stale aggregate before reconciliation = %+v, %t, %v", stale, found, err)
	}
	repaired, err := repo.ReconcileWebhookAggregates(ctx, tenant.ID, 10)
	if err != nil || repaired != 1 {
		t.Fatalf("reconciled count = %d, %v", repaired, err)
	}
	sent, _, err := repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || sent.Status != domain.WebhookEventSent || sent.Attempts != 1 {
		t.Fatalf("repaired aggregate = %+v, %v", sent, err)
	}
}

func TestFailedSendDuringSuspensionReconcilesPendingAggregate(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createWebhookTestTenant(t, repo, "failed-inflight@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
	if err != nil || len(claims) != 1 {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
	suspended := domain.TenantSuspended
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	if err := repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claims[0].DeliveryID, TenantID: tenant.ID, Attempt: 1, MaxAttempts: 3,
		NextAttemptAt: time.Now().Add(time.Hour), Err: errors.New("temporary receiver failure"),
	}); !errors.Is(err, ErrWebhookAggregateDeferred) {
		t.Fatalf("completion error = %v, want deferred aggregate", err)
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	stale, _, err := repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || stale.Attempts != 0 {
		t.Fatalf("stale aggregate = %+v, %v", stale, err)
	}
	repaired, err := repo.ReconcileWebhookAggregates(ctx, tenant.ID, 10)
	if err != nil || repaired != 1 {
		t.Fatalf("reconciled count = %d, %v", repaired, err)
	}
	pending, _, err := repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || pending.Status != domain.WebhookEventPending || pending.Attempts != 1 || pending.LastAttemptAt == nil || pending.LastError == "" {
		t.Fatalf("reconciled pending aggregate = %+v, %v", pending, err)
	}
}

func TestConcurrentTwoEndpointCompletionsDoNotLoseAggregate(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "concurrent-endpoints@example.com")
	for _, target := range []string{"https://example.com/one", "https://example.com/two"} {
		if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
			TenantID: tenant.ID, URL: target, Secret: "01234567890123456789012345678901",
		}); err != nil {
			t.Fatal(err)
		}
	}
	const eventCount = 20
	for i := range eventCount {
		if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
			TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: fmt.Sprintf("incident-%d", i), Payload: json.RawMessage(`{}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, eventCount*2)
	if err != nil || len(claims) != eventCount*2 {
		t.Fatalf("claims = %d, %v", len(claims), err)
	}
	byEvent := make(map[string][]domain.ClaimedWebhookDelivery)
	for _, claim := range claims {
		byEvent[claim.EventID] = append(byEvent[claim.EventID], claim)
	}
	errs := make(chan error, eventCount*2)
	for _, deliveries := range byEvent {
		for _, delivery := range deliveries {
			go func() {
				errs <- repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
					DeliveryID: delivery.DeliveryID, TenantID: tenant.ID, Attempt: 1,
				})
			}()
		}
	}
	for range eventCount * 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	events, err := repo.ListWebhookEvents(ctx, tenant.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Status != domain.WebhookEventSent || event.Attempts != 2 {
			t.Fatalf("event %s lost concurrent aggregate: %+v", event.EventID, event)
		}
	}
}

func TestConcurrentReconciliationsSerializeOneMultiEndpointEvent(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createWebhookTestTenant(t, repo, "concurrent-reconcile@example.com")
	for _, target := range []string{"https://example.com/one", "https://example.com/two"} {
		if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
			TenantID: tenant.ID, URL: target, Secret: "01234567890123456789012345678901",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 2)
	if err != nil || len(claims) != 2 {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
	suspended := domain.TenantSuspended
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	for _, claim := range claims {
		if err := repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
			DeliveryID: claim.DeliveryID, TenantID: tenant.ID, Attempt: 1,
		}); !errors.Is(err, ErrWebhookAggregateDeferred) {
			t.Fatalf("completion error = %v, want deferred aggregate", err)
		}
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	type reconciliation struct {
		count int
		err   error
	}
	results := make(chan reconciliation, 2)
	for range 2 {
		go func() {
			count, err := repo.ReconcileWebhookAggregates(runCtx, tenant.ID, 10)
			results <- reconciliation{count: count, err: err}
		}()
	}
	total := 0
	for range 2 {
		result := <-results
		if result.err != nil {
			t.Fatalf("concurrent reconciliation error: %v", result.err)
		}
		total += result.count
	}
	if total != 1 {
		t.Fatalf("repaired count = %d, want 1", total)
	}
}

func TestWebhookReconciliationHasBoundedTenantLeadingIndexes(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "query-plan@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		var dirtyIndex, eventIndex int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE indexname='webhook_deliveries_aggregate_dirty_idx'),
			       count(*) FILTER (WHERE indexname='webhook_deliveries_tenant_event_idx')
			FROM pg_indexes WHERE schemaname=current_schema()`).Scan(&dirtyIndex, &eventIndex); err != nil {
			return err
		}
		if dirtyIndex != 1 || eventIndex != 1 {
			t.Fatalf("supporting indexes = dirty %d, event %d", dirtyIndex, eventIndex)
		}
		if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
			return err
		}
		var plan []byte
		if err := tx.QueryRow(ctx, `
			EXPLAIN (FORMAT JSON)
			SELECT d.event_id FROM webhook_deliveries d
			JOIN outbox_events e ON e.id=d.event_id AND e.tenant_id=d.tenant_id
			WHERE d.tenant_id=$1 AND d.aggregate_dirty
			ORDER BY d.id LIMIT 10 FOR UPDATE OF e SKIP LOCKED`, tenant.ID).Scan(&plan); err != nil {
			return err
		}
		if !strings.Contains(string(plan), "webhook_deliveries_aggregate_dirty_idx") {
			t.Fatalf("bounded candidate query plan = %s", plan)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentWorkersClaimOneDeliveryOnly(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "concurrent@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	claims := make(chan []domain.ClaimedWebhookDelivery, 2)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			claimed, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
			claims <- claimed
			errs <- err
		}()
	}
	total := 0
	for range 2 {
		total += len(<-claims)
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if total != 1 {
		t.Fatalf("concurrent claims = %d, want 1", total)
	}
}

func TestDeadLetterReplayCreatesNewGenerationForSameEvent(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "replay@example.com")
	if _, err := repo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/webhook", Secret: "01234567890123456789012345678901",
	}); err != nil {
		t.Fatal(err)
	}
	event, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
	if err != nil || len(claims) != 1 {
		t.Fatalf("first claims = %+v, %v", claims, err)
	}
	if err := repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claims[0].DeliveryID, TenantID: tenant.ID, Attempt: 1,
		Permanent: true, Err: errors.New("receiver rejected request"),
	}); err != nil {
		t.Fatal(err)
	}
	stored, found, err := repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || !found || stored.Status != domain.WebhookEventDeadLetter || stored.Attempts != 1 || stored.LastError == "" {
		t.Fatalf("dead event = %+v, %t, %v", stored, found, err)
	}
	generation, err := repo.ReplayWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || generation != 2 {
		t.Fatalf("replay generation = %d, %v", generation, err)
	}
	claims, err = repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
	if err != nil || len(claims) != 1 || claims[0].EventID != event.EventID || claims[0].Generation != 2 || claims[0].Attempts != 0 {
		t.Fatalf("replay claims = %+v, %v", claims, err)
	}
	if err := repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claims[0].DeliveryID, TenantID: tenant.ID, Attempt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	stored, _, err = repo.GetWebhookEvent(ctx, tenant.ID, event.EventID)
	if err != nil || stored.Status != domain.WebhookEventSent || stored.Attempts != 1 {
		t.Fatalf("replayed event = %+v, %v", stored, err)
	}
	attacker := createWebhookTestTenant(t, repo, "attacker@example.com")
	if _, found, err := repo.GetWebhookEvent(ctx, attacker.ID, event.EventID); err != nil || found {
		t.Fatalf("cross-tenant event found = %t, error = %v", found, err)
	}
}

func createWebhookTestTenant(t *testing.T, repo *Store, email string) CreatedTenant {
	t.Helper()
	tenant, err := repo.CreateTenant(context.Background(), NewTenant{
		RegisteredEmail: email, AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return tenant
}
