package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func TestRecordReviewPersistsParseFailedForSilentTenantDetection(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "parse-failed@example.com")
	raw := []byte("authenticated bank message with an unknown template")
	if err := repo.RecordReview(ctx, ReviewMessage{
		TenantID: tenant.ID,
		Source:   "bancolombia",
		Status:   "PARSE_FAILED",
		Reason:   "parser rejected authenticated bank message",
		BodyHash: sha256.Sum256(raw),
		Raw:      raw,
	}); err != nil {
		t.Fatalf("RecordReview() error = %v", err)
	}

	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "PARSE_FAILED", 10, 0)
	if err != nil {
		t.Fatalf("ListInboundMessages() error = %v", err)
	}
	if len(messages) != 1 || messages[0].Status != "PARSE_FAILED" {
		t.Fatalf("parse failures = %+v", messages)
	}
}

func TestSilentTenantDetectsHistoricalSilenceAndSuppressesDuplicateIncidents(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "silent@example.com")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-25*time.Hour), "bancolombia/1")

	ids, err := repo.SilentTenantIDs(ctx, "", 100)
	if err != nil || len(ids) != 1 || ids[0] != tenant.ID {
		t.Fatalf("candidate IDs = %v, %v", ids, err)
	}
	first := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if !first.Eligible || !first.Silent || first.Reason != domain.SilentTenantReasonSilence || first.IncidentNumber != 1 {
		t.Fatalf("first evaluation = %+v", first)
	}
	if first.Event == nil || first.Event.Type != domain.WebhookEventTenantSilent {
		t.Fatalf("first event = %+v", first.Event)
	}
	if first.LastParsedAt == nil || first.LastParsedAt.Location() != time.UTC {
		t.Fatalf("last parsed timestamp = %v, want UTC", first.LastParsedAt)
	}
	if _, created, err := repo.EmitWebhookEvent(ctx, *first.Event); err != nil || !created {
		t.Fatalf("first emission created = %t, error = %v", created, err)
	}

	second := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if !second.Silent || second.IncidentNumber != 1 || second.Event == nil || second.Event.DedupeKey != first.Event.DedupeKey {
		t.Fatalf("duplicate evaluation = %+v, first = %+v", second, first)
	}
	if _, created, err := repo.EmitWebhookEvent(ctx, *second.Event); err != nil || created {
		t.Fatalf("duplicate emission created = %t, error = %v", created, err)
	}
	events, err := repo.ListWebhookEvents(ctx, tenant.ID, "", 10)
	if err != nil || len(events) != 1 || events[0].Type != domain.WebhookEventTenantSilent {
		t.Fatalf("silent events = %+v, %v", events, err)
	}
	metrics, err := repo.SilentTenantMetrics(ctx)
	if err != nil || metrics.Evaluations != 2 || metrics.IncidentsOpened != 1 || metrics.Recoveries != 0 || metrics.SilentTenants != 1 {
		t.Fatalf("metrics = %+v, %v", metrics, err)
	}
	if metrics.LastEvaluatedAt == nil || metrics.LastEvaluatedAt.Location() != time.UTC {
		t.Fatalf("last evaluated timestamp = %v, want UTC", metrics.LastEvaluatedAt)
	}
}

func TestSilentTenantDetectsParseFailureRateOnlyAboveThresholdAndMinimum(t *testing.T) {
	repo := newTestStore(t)
	tenant := createWebhookTestTenant(t, repo, "parse-rate@example.com")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-time.Hour), "bancolombia/1")
	for i := 0; i < 15; i++ {
		seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-time.Hour), "bancolombia/1")
	}
	for i := 0; i < 4; i++ {
		seedSilentInbound(t, repo, tenant.ID, "PARSE_FAILED", now.Add(-time.Hour), "")
	}

	atBoundary := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if atBoundary.Silent || atBoundary.ParseAttempts != 20 || atBoundary.ParseFailures != 4 || atBoundary.Event != nil {
		t.Fatalf("20%% boundary evaluation = %+v", atBoundary)
	}

	seedSilentInbound(t, repo, tenant.ID, "PARSE_FAILED", now.Add(-time.Hour), "")
	degraded := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if !degraded.Silent || degraded.Reason != domain.SilentTenantReasonParseFailureRate ||
		degraded.ParseAttempts != 21 || degraded.ParseFailures != 5 || degraded.Event == nil {
		t.Fatalf("degraded evaluation = %+v", degraded)
	}
	var payload struct {
		Reason           string  `json:"reason"`
		ParseAttempts    int     `json:"parse_attempts"`
		ParseFailures    int     `json:"parse_failures"`
		ParseFailureRate float64 `json:"parse_failure_rate"`
	}
	if err := json.Unmarshal(degraded.Event.Payload, &payload); err != nil {
		t.Fatalf("decode event payload: %v", err)
	}
	if payload.Reason != "PARSE_FAILURE_RATE" || payload.ParseAttempts != 21 || payload.ParseFailures != 5 || payload.ParseFailureRate <= 20 {
		t.Fatalf("event payload = %+v", payload)
	}
}

func TestSilentTenantIgnoresFailureRateWithoutMinimumAttempts(t *testing.T) {
	repo := newTestStore(t)
	tenant := createWebhookTestTenant(t, repo, "too-few-attempts@example.com")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-time.Hour), "bancolombia/1")
	for i := 0; i < 5; i++ {
		seedSilentInbound(t, repo, tenant.ID, "PARSE_FAILED", now.Add(-time.Hour), "")
	}

	evaluation := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if evaluation.Silent || evaluation.ParseAttempts != 6 || evaluation.ParseFailures != 5 {
		t.Fatalf("low-sample evaluation = %+v", evaluation)
	}
}

func TestSilentTenantRecoveryResetsIncidentAndAllowsANewIncident(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "recovery@example.com")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-25*time.Hour), "bancolombia/1")
	first := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if !first.Silent || first.IncidentNumber != 1 {
		t.Fatalf("first incident = %+v", first)
	}
	if _, _, err := repo.EmitWebhookEvent(ctx, *first.Event); err != nil {
		t.Fatal(err)
	}

	seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-time.Hour), "bancolombia/1")
	recovered := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if recovered.Silent || recovered.Reason != "" || recovered.IncidentNumber != 1 || recovered.Event != nil {
		t.Fatalf("recovery evaluation = %+v", recovered)
	}

	if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE inbound_messages SET received_at=$1 WHERE tenant_id=$2 AND status='UNMATCHED'`, now.Add(-25*time.Hour), tenant.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	second := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now)
	if !second.Silent || second.IncidentNumber != 2 || second.Event == nil || second.Event.DedupeKey == first.Event.DedupeKey {
		t.Fatalf("second incident = %+v, first = %+v", second, first)
	}
	if _, created, err := repo.EmitWebhookEvent(ctx, *second.Event); err != nil || !created {
		t.Fatalf("second emission created = %t, error = %v", created, err)
	}
	events, err := repo.ListWebhookEvents(ctx, tenant.ID, "", 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("silent events after recovery = %+v, %v", events, err)
	}
	for _, event := range events {
		if event.Type != domain.WebhookEventTenantSilent {
			t.Fatalf("unexpected event after recovery = %+v", event)
		}
	}
	metrics, err := repo.SilentTenantMetrics(ctx)
	if err != nil || metrics.IncidentsOpened != 2 || metrics.Recoveries != 1 || metrics.SilentTenants != 1 {
		t.Fatalf("metrics after recovery = %+v, %v", metrics, err)
	}
}

func TestSilentTenantRequiresHistoricalParsedActivity(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	newTenant := createWebhookTestTenant(t, repo, "no-history@example.com")
	failuresOnly := createWebhookTestTenant(t, repo, "failures-only@example.com")
	untrustedOnly := createWebhookTestTenant(t, repo, "untrusted-only@example.com")
	parsedIgnored := createWebhookTestTenant(t, repo, "parsed-ignored@example.com")
	for i := 0; i < 25; i++ {
		seedSilentInbound(t, repo, failuresOnly.ID, "PARSE_FAILED", now.Add(-time.Hour), "")
	}
	seedSilentInbound(t, repo, untrustedOnly.ID, "REJECTED_AUTH", now.Add(-25*time.Hour), "")
	seedSilentInbound(t, repo, parsedIgnored.ID, "IGNORED", now.Add(-25*time.Hour), "bancolombia/1")

	ids, err := repo.SilentTenantIDs(ctx, "", 100)
	if err != nil || len(ids) != 1 || ids[0] != parsedIgnored.ID {
		t.Fatalf("eligible candidate IDs = %v, %v", ids, err)
	}
	for _, tenantID := range []string{newTenant.ID, failuresOnly.ID, untrustedOnly.ID} {
		evaluation := evaluateSilentTenant(t, repo, tenantID, domain.DefaultSilentTenantPolicy(), now)
		if evaluation.Eligible || evaluation.Silent || evaluation.Event != nil {
			t.Fatalf("ineligible tenant %s evaluation = %+v", tenantID, evaluation)
		}
	}
}

func TestSilentTenantSkipsSuspendedTenantsUntilReactivated(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "suspended-silent@example.com")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	seedSilentInbound(t, repo, tenant.ID, "UNMATCHED", now.Add(-25*time.Hour), "bancolombia/1")
	suspended := domain.TenantSuspended
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	ids, err := repo.SilentTenantIDs(ctx, "", 100)
	if err != nil || len(ids) != 0 {
		t.Fatalf("suspended candidate IDs = %v, %v", ids, err)
	}
	if evaluation := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now); evaluation.Eligible || evaluation.Silent {
		t.Fatalf("suspended evaluation = %+v", evaluation)
	}

	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, domain.TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	if evaluation := evaluateSilentTenant(t, repo, tenant.ID, domain.DefaultSilentTenantPolicy(), now); !evaluation.Silent {
		t.Fatalf("reactivated evaluation = %+v", evaluation)
	}
}

func TestSilentTenantStateEnforcesCrossTenantRLS(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	attacker := seedRLSTenant(t, admin, "silent-attacker")
	victim := seedRLSTenant(t, admin, "silent-victim")
	for _, tenantID := range []string{attacker.tenantID, victim.tenantID} {
		if _, err := admin.Exec(ctx, `
			INSERT INTO tenant_silent_state
				(tenant_id, incident_active, incident_number, reason, incident_started_at)
			VALUES ($1, true, 1, 'SILENCE', now())`, tenantID); err != nil {
			t.Fatal(err)
		}
	}
	rlsPool := openRLSRolePool(t, admin)
	var count int
	if err := rlsPool.QueryRow(ctx, `SELECT count(*) FROM tenant_silent_state`).Scan(&count); err != nil {
		t.Fatalf("unscoped state read: %v", err)
	}
	if count != 0 {
		t.Fatalf("unscoped state rows = %d, want 0", count)
	}

	tx, err := rlsPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, attacker.tenantID); err != nil {
		t.Fatal(err)
	}
	var visible string
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM tenant_silent_state`).Scan(&visible); err != nil {
		t.Fatalf("tenant-scoped state read: %v", err)
	}
	if visible != attacker.tenantID {
		t.Fatalf("visible tenant = %q, want %q", visible, attacker.tenantID)
	}
	tag, err := tx.Exec(ctx, `UPDATE tenant_silent_state SET reason='PARSE_FAILURE_RATE' WHERE tenant_id=$1`, victim.tenantID)
	if err != nil {
		t.Fatalf("cross-tenant state update: %v", err)
	}
	if tag.RowsAffected() != 0 {
		t.Fatalf("cross-tenant state updated %d rows", tag.RowsAffected())
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var victimReason string
	if err := admin.QueryRow(ctx, `SELECT reason FROM tenant_silent_state WHERE tenant_id=$1`, victim.tenantID).Scan(&victimReason); err != nil {
		t.Fatal(err)
	}
	if victimReason != "SILENCE" {
		t.Fatalf("victim reason = %q, want SILENCE", victimReason)
	}
}

func evaluateSilentTenant(t *testing.T, repo *Store, tenantID string, policy domain.SilentTenantPolicy, now time.Time) domain.SilentTenantEvaluation {
	t.Helper()
	evaluation, err := repo.EvaluateSilentTenant(context.Background(), tenantID, policy, now)
	if err != nil {
		t.Fatalf("EvaluateSilentTenant() error = %v", err)
	}
	return evaluation
}

var silentInboundSequence atomic.Uint64

func seedSilentInbound(t *testing.T, repo *Store, tenantID, status string, receivedAt time.Time, parserVersion string) {
	t.Helper()
	seed := fmt.Sprintf("%s-%s-%d", tenantID, status, silentInboundSequence.Add(1))
	bodyHash := sha256.Sum256([]byte(seed))
	if err := repo.withTenantTx(context.Background(), tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `
			INSERT INTO inbound_messages
				(tenant_id, source, message_id, body_hash, parser_version, status, raw_message, received_at)
			VALUES ($1, 'bancolombia', $2, $3, $4, $5, convert_to($2, 'UTF8'), $6)`,
			tenantID, seed, bodyHash[:], parserVersion, status, receivedAt)
		return err
	}); err != nil {
		t.Fatalf("seed %s inbound message: %v", status, err)
	}
}
