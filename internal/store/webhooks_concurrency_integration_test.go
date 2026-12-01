package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

func TestWebhookEndpointCreationSerializesExpirationEmission(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	runtimePool := openRLSRolePool(t, admin)
	fixtureRepo := &Store{pool: runtimePool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createWebhookTestTenant(t, fixtureRepo, "expiration-create-race@example.com")
	intent, err := fixtureRepo.CreatePaymentIntent(ctx, tenant.ID, "expiration-create-race", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	createStore := newSingleConnectionWebhookStore(t, runtimePool, "webhook-create-expiration")
	expireStore := newSingleConnectionWebhookStore(t, runtimePool, "webhook-expire-create")
	release := pauseWebhookCreationBeforeCommit(t, admin, time.Now().UnixNano())
	createDone := make(chan error, 1)
	go func() {
		_, err := createStore.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
			TenantID: tenant.ID, URL: "https://example.com/expiration-race", Secret: "01234567890123456789012345678901",
		})
		createDone <- err
	}()
	if completed, err := waitForWebhookDatabaseLock(ctx, admin, "webhook-create-expiration", nil); completed || err != nil {
		t.Fatalf("endpoint creation did not reach the forced pre-commit pause: completed=%t error=%v", completed, err)
	}

	expireDone := make(chan error, 1)
	go func() {
		expireDone <- expireStore.ExpireTenantIntents(ctx, tenant.ID, intent.GraceUntil.Add(time.Second))
	}()
	completed, earlyErr := waitForWebhookDatabaseLock(ctx, admin, "webhook-expire-create", expireDone)
	if !completed {
		assertWebhookWaitingOnTenantRow(t, admin, "webhook-expire-create")
	}
	release()
	if err := <-createDone; err != nil {
		t.Fatalf("concurrent endpoint creation: %v", err)
	}
	expireErr := earlyErr
	if !completed {
		expireErr = <-expireDone
	}
	if expireErr != nil {
		t.Fatalf("concurrent expiration: %v", expireErr)
	}

	var deliveries int
	if err := admin.QueryRow(ctx, `
		SELECT count(*)
		FROM webhook_deliveries d
		JOIN outbox_events e ON e.tenant_id=d.tenant_id AND e.id=d.event_id
		JOIN webhook_endpoints w ON w.tenant_id=d.tenant_id AND w.id=d.endpoint_id
		WHERE d.tenant_id=$1 AND e.type='payment_intent.expired'`, tenant.ID).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 {
		t.Fatalf("expiration deliveries after endpoint creation race = %d, want 1", deliveries)
	}
}

func TestExpirationTakesTenantLockBeforeLockingPaymentIntents(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	runtimePool := openRLSRolePool(t, admin)
	fixtureRepo := &Store{pool: runtimePool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createWebhookTestTenant(t, fixtureRepo, "expiration-lock-order@example.com")
	intent, err := fixtureRepo.CreatePaymentIntent(ctx, tenant.ID, "expiration-lock-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	lockConn, err := runtimePool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lockTx, err := lockConn.Begin(ctx)
	if err != nil {
		lockConn.Release()
		t.Fatal(err)
	}
	if _, err := lockTx.Exec(ctx, `SELECT id FROM tenants WHERE id=$1 FOR UPDATE`, tenant.ID); err != nil {
		_ = lockTx.Rollback(ctx)
		lockConn.Release()
		t.Fatal(err)
	}
	released := false
	defer func() {
		if !released {
			_ = lockTx.Rollback(ctx)
			lockConn.Release()
		}
	}()

	expireStore := newSingleConnectionWebhookStore(t, runtimePool, "webhook-expiration-lock-order")
	expireDone := make(chan error, 1)
	go func() {
		expireDone <- expireStore.ExpireTenantIntents(ctx, tenant.ID, intent.GraceUntil.Add(time.Second))
	}()
	if completed, err := waitForWebhookDatabaseLock(ctx, admin, "webhook-expiration-lock-order", expireDone); completed || err != nil {
		t.Fatalf("expiration did not reach tenant lock: completed=%t error=%v", completed, err)
	}
	assertWebhookWaitingOnTenantRow(t, admin, "webhook-expiration-lock-order")
	var touchedPaymentIntents bool
	if err := admin.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_stat_activity a
			JOIN pg_locks l ON l.pid=a.pid
			WHERE a.application_name='webhook-expiration-lock-order'
			  AND l.relation='payment_intents'::regclass
			  AND l.mode='RowExclusiveLock'
		)`).Scan(&touchedPaymentIntents); err != nil {
		t.Fatal(err)
	}
	if touchedPaymentIntents {
		t.Fatal("expiration locked payment_intents before the tenant row, allowing an inverse lock-order deadlock")
	}
	if err := lockTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	lockConn.Release()
	released = true
	if err := <-expireDone; err != nil {
		t.Fatalf("expiration after tenant lock release: %v", err)
	}
}

func TestWebhookEndpointCreationSerializesReplayAndIncludesNewEndpoint(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	runtimePool := openRLSRolePool(t, admin)
	fixtureRepo := &Store{pool: runtimePool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createWebhookTestTenant(t, fixtureRepo, "replay-create-race@example.com")
	original, err := fixtureRepo.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
		TenantID: tenant.ID, URL: "https://example.com/original", Secret: "01234567890123456789012345678901",
	})
	if err != nil {
		t.Fatal(err)
	}
	event, _, err := fixtureRepo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "replay-create-race", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := fixtureRepo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 1)
	if err != nil || len(claims) != 1 {
		t.Fatalf("initial claims = %+v, error=%v", claims, err)
	}
	if err := fixtureRepo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claims[0].DeliveryID, TenantID: tenant.ID, Attempt: 1,
		Permanent: true, Err: errors.New("receiver rejected request"),
	}); err != nil {
		t.Fatal(err)
	}

	createStore := newSingleConnectionWebhookStore(t, runtimePool, "webhook-create-replay")
	replayStore := newSingleConnectionWebhookStore(t, runtimePool, "webhook-replay-create")
	release := pauseWebhookCreationBeforeCommit(t, admin, time.Now().UnixNano())
	createDone := make(chan error, 1)
	go func() {
		_, err := createStore.CreateWebhookEndpoint(ctx, domain.NewWebhookEndpoint{
			TenantID: tenant.ID, URL: "https://example.com/new", Secret: "01234567890123456789012345678901",
		})
		createDone <- err
	}()
	if completed, err := waitForWebhookDatabaseLock(ctx, admin, "webhook-create-replay", nil); completed || err != nil {
		t.Fatalf("endpoint creation did not reach the forced pre-commit pause: completed=%t error=%v", completed, err)
	}

	generation := 0
	replayDone := make(chan error, 1)
	go func() {
		var err error
		generation, err = replayStore.ReplayWebhookEvent(ctx, tenant.ID, event.EventID)
		replayDone <- err
	}()
	completed, earlyErr := waitForWebhookDatabaseLock(ctx, admin, "webhook-replay-create", replayDone)
	release()
	if err := <-createDone; err != nil {
		t.Fatalf("concurrent endpoint creation: %v", err)
	}
	replayErr := earlyErr
	if !completed {
		replayErr = <-replayDone
	}
	if replayErr != nil || generation != 2 {
		t.Fatalf("concurrent replay = generation %d, error %v; want generation 2", generation, replayErr)
	}

	rows, err := admin.Query(ctx, `
		SELECT endpoint_id::text, count(*)
		FROM webhook_deliveries
		WHERE tenant_id=$1 AND event_id=$2 AND generation=2
		GROUP BY endpoint_id`, tenant.ID, event.EventID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := make(map[string]int)
	for rows.Next() {
		var endpointID string
		var count int
		if err := rows.Scan(&endpointID, &count); err != nil {
			t.Fatal(err)
		}
		counts[endpointID] = count
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(counts) != 2 || counts[original.ID] != 1 {
		t.Fatalf("generation 2 deliveries by endpoint = %v, want original and newly created endpoint once each", counts)
	}
}

func newSingleConnectionWebhookStore(t *testing.T, source *pgxpool.Pool, applicationName string) *Store {
	t.Helper()
	cfg := source.Config()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = applicationName
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &Store{pool: pool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
}

func pauseWebhookCreationBeforeCommit(t *testing.T, admin *pgxpool.Pool, key int64) func() {
	t.Helper()
	ctx := context.Background()
	functionName := fmt.Sprintf("pause_webhook_create_%d", key)
	triggerName := fmt.Sprintf("pause_webhook_create_%d", key)
	quotedFunction := pgx.Identifier{functionName}.Sanitize()
	quotedTrigger := pgx.Identifier{triggerName}.Sanitize()
	if _, err := admin.Exec(ctx, `
		CREATE FUNCTION `+quotedFunction+`() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.action='webhook.create' THEN
				PERFORM pg_advisory_xact_lock(`+fmt.Sprint(key)+`);
			END IF;
			RETURN NEW;
		END
		$$`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE TRIGGER `+quotedTrigger+` BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION `+quotedFunction+`()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, `DROP TRIGGER IF EXISTS `+quotedTrigger+` ON audit_log`)
		_, _ = admin.Exec(cleanupCtx, `DROP FUNCTION IF EXISTS `+quotedFunction+`()`)
	})
	conn, err := admin.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		conn.Release()
		t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key)
			conn.Release()
		})
	}
	t.Cleanup(release)
	return release
}

func assertWebhookWaitingOnTenantRow(t *testing.T, admin *pgxpool.Pool, applicationName string) {
	t.Helper()
	var query string
	if err := admin.QueryRow(context.Background(), `SELECT query FROM pg_stat_activity WHERE application_name=$1`, applicationName).Scan(&query); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, "FROM tenants") || !strings.Contains(strings.ToUpper(query), "FOR UPDATE") {
		t.Fatalf("operation %s waited on %q instead of the tenant row lock", applicationName, query)
	}
}

func waitForWebhookDatabaseLock(ctx context.Context, admin *pgxpool.Pool, applicationName string, done <-chan error) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if done != nil {
			select {
			case err := <-done:
				return true, err
			default:
			}
		}
		var waiting bool
		if err := admin.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity
				WHERE application_name=$1 AND wait_event_type='Lock'
			)`, applicationName).Scan(&waiting); err != nil {
			return false, err
		}
		if waiting {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, fmt.Errorf("timed out waiting for %s to block or finish: %w", applicationName, ctx.Err())
		case <-ticker.C:
		}
	}
}
