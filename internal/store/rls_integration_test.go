package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type rlsFixture struct {
	tenantID  string
	accountID string
	intentID  string
	inboundID string
	gmailID   string
	outboxID  string
}

type rlsTableCase struct {
	table         string
	attackerID    string
	victimID      string
	updateSQL     string
	valueColumn   string
	victimValue   string
	attackerValue string
}

func TestRLSPreventsCrossTenantReadsAndWritesWithoutTenantFilter(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}

	var enabled, forced int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE relrowsecurity), count(*) FILTER (WHERE relforcerowsecurity)
		FROM pg_class
		WHERE relnamespace = 'public'::regnamespace
		  AND relname = ANY($1::text[])`, []string{
		"tenant_accounts", "payment_intents", "inbound_messages", "gmail_confirmations", "outbox_events", "payment_intent_public_tokens",
	}).Scan(&enabled, &forced); err != nil {
		t.Fatalf("inspect RLS settings: %v", err)
	}
	if enabled != 6 || forced != 6 {
		t.Fatalf("tables with RLS enabled/forced = %d/%d, want 6/6", enabled, forced)
	}

	attacker := seedRLSTenant(t, admin, "attacker")
	victim := seedRLSTenant(t, admin, "victim")
	rlsPool := openRLSRolePool(t, admin)
	cases := []rlsTableCase{
		{
			table: "tenant_accounts", attackerID: attacker.accountID, victimID: victim.accountID,
			updateSQL:   `UPDATE tenant_accounts SET account_key=account_key || '-attacker'`,
			valueColumn: "account_key", victimValue: "victim-key", attackerValue: "attacker-key-attacker",
		},
		{
			table: "payment_intents", attackerID: attacker.intentID, victimID: victim.intentID,
			updateSQL:   `UPDATE payment_intents SET status='EXPIRED'`,
			valueColumn: "status", victimValue: "PENDING", attackerValue: "EXPIRED",
		},
		{
			table: "inbound_messages", attackerID: attacker.inboundID, victimID: victim.inboundID,
			updateSQL:   `UPDATE inbound_messages SET status='REVIEW'`,
			valueColumn: "status", victimValue: "UNMATCHED", attackerValue: "REVIEW",
		},
		{
			table: "gmail_confirmations", attackerID: attacker.gmailID, victimID: victim.gmailID,
			updateSQL:   `UPDATE gmail_confirmations SET code='87654321'`,
			valueColumn: "code", victimValue: "12345678", attackerValue: "87654321",
		},
		{
			table: "outbox_events", attackerID: attacker.outboxID, victimID: victim.outboxID,
			updateSQL:   `UPDATE outbox_events SET status='FAILED'`,
			valueColumn: "status", victimValue: "PENDING", attackerValue: "FAILED",
		},
	}

	for _, tc := range cases {
		t.Run(tc.table+" without tenant setting", func(t *testing.T) {
			var count int
			if err := rlsPool.QueryRow(ctx, `SELECT count(*) FROM `+tc.table).Scan(&count); err != nil {
				t.Fatalf("unfiltered read: %v", err)
			}
			if count != 0 {
				t.Fatalf("unfiltered row count = %d, want 0", count)
			}
		})
	}

	t.Run("attacker tenant context", func(t *testing.T) {
		tx, err := rlsPool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin transaction: %v", err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, attacker.tenantID); err != nil {
			t.Fatalf("set tenant context: %v", err)
		}

		for _, tc := range cases {
			ids, err := queryUnfilteredIDs(ctx, tx, tc.table)
			if err != nil {
				t.Fatalf("%s unfiltered read: %v", tc.table, err)
			}
			if len(ids) != 1 || ids[0] != tc.attackerID {
				t.Errorf("%s visible IDs = %v, want only %s", tc.table, ids, tc.attackerID)
			}
			tag, err := tx.Exec(ctx, tc.updateSQL)
			if err != nil {
				t.Fatalf("%s unfiltered update: %v", tc.table, err)
			}
			if tag.RowsAffected() != 1 {
				t.Errorf("%s updated rows = %d, want 1", tc.table, tag.RowsAffected())
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit transaction: %v", err)
		}
	})

	for _, tc := range cases {
		t.Run(tc.table+" victim unchanged", func(t *testing.T) {
			var victimValue, attackerValue string
			if err := admin.QueryRow(ctx, `SELECT `+tc.valueColumn+` FROM `+tc.table+` WHERE id=$1`, tc.victimID).Scan(&victimValue); err != nil {
				t.Fatalf("read victim row: %v", err)
			}
			if err := admin.QueryRow(ctx, `SELECT `+tc.valueColumn+` FROM `+tc.table+` WHERE id=$1`, tc.attackerID).Scan(&attackerValue); err != nil {
				t.Fatalf("read attacker row: %v", err)
			}
			if victimValue != tc.victimValue {
				t.Fatalf("victim %s = %q, want %q", tc.valueColumn, victimValue, tc.victimValue)
			}
			if attackerValue != tc.attackerValue {
				t.Fatalf("attacker %s = %q, want %q", tc.valueColumn, attackerValue, tc.attackerValue)
			}
		})
	}
}

func TestWithTenantTxSetsLocalContextAndHandlesCommitAndRollback(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	fixture := seedRLSTenant(t, admin, "transaction")
	rlsPool := openRLSRolePool(t, admin)
	repo := &Store{pool: rlsPool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}

	if err := repo.withTenantTx(ctx, fixture.tenantID, func(tx pgx.Tx) error {
		var setting string
		if err := tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&setting); err != nil {
			return err
		}
		if setting != fixture.tenantID {
			t.Errorf("tenant setting = %q, want %q", setting, fixture.tenantID)
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_accounts`).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			t.Errorf("visible account count = %d, want 1", count)
		}
		_, err := tx.Exec(ctx, `UPDATE tenant_accounts SET account_key='committed' WHERE id=$1`, fixture.accountID)
		return err
	}); err != nil {
		t.Fatalf("withTenantTx() commit error = %v", err)
	}

	var setting, accountKey string
	if err := rlsPool.QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&setting); err != nil {
		t.Fatalf("read tenant setting after commit: %v", err)
	}
	if setting != "" {
		t.Fatalf("tenant setting leaked after commit: %q", setting)
	}
	if err := admin.QueryRow(ctx, `SELECT account_key FROM tenant_accounts WHERE id=$1`, fixture.accountID).Scan(&accountKey); err != nil {
		t.Fatalf("read committed account: %v", err)
	}
	if accountKey != "committed" {
		t.Fatalf("committed account key = %q, want committed", accountKey)
	}

	rollback := errors.New("rollback transaction")
	err := repo.withTenantTx(ctx, fixture.tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE tenant_accounts SET account_key='rolled-back' WHERE id=$1`, fixture.accountID); err != nil {
			return err
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatalf("withTenantTx() rollback error = %v, want %v", err, rollback)
	}
	if err := admin.QueryRow(ctx, `SELECT account_key FROM tenant_accounts WHERE id=$1`, fixture.accountID).Scan(&accountKey); err != nil {
		t.Fatalf("read account after rollback: %v", err)
	}
	if accountKey != "committed" {
		t.Fatalf("account key after rollback = %q, want committed", accountKey)
	}
}

func TestTenantStoreOperationsWorkUnderRLS(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	rlsPool := openRLSRolePool(t, admin)
	repo := &Store{pool: rlsPool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}

	tenantA, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "rls-a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	tenantB, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "rls-b@example.com", AccountSuffix: "9876", AccountKey: "@ejemplo9876", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() second tenant error = %v", err)
	}
	resolved, ok, err := repo.TenantByAPIKey(ctx, tenantA.APIKey)
	if err != nil || !ok || resolved.ID != tenantA.ID || len(resolved.Accounts) != 1 {
		t.Fatalf("TenantByAPIKey() = %+v, %v, %v", resolved, ok, err)
	}

	intent, err := repo.CreatePaymentIntent(ctx, tenantA.ID, "rls-order", 100000, time.Hour)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() error = %v", err)
	}
	if _, ok, err := repo.GetPaymentIntent(ctx, tenantB.ID, intent.ID); err != nil || ok {
		t.Fatalf("cross-tenant GetPaymentIntent() = %v, %v", ok, err)
	}
	intents, err := repo.ListPaymentIntents(ctx, tenantA.ID, 10, 0)
	if err != nil || len(intents) != 1 || intents[0].ID != intent.ID {
		t.Fatalf("ListPaymentIntents() = %+v, %v", intents, err)
	}

	if err := repo.SaveGmailConfirmation(ctx, tenantA.ID, "12345678", time.Now()); err != nil {
		t.Fatalf("SaveGmailConfirmation() error = %v", err)
	}
	if code, ok, err := repo.LatestGmailConfirmation(ctx, tenantA.ID, time.Now()); err != nil || !ok || code != "12345678" {
		t.Fatalf("LatestGmailConfirmation() = %q, %v, %v", code, ok, err)
	}
	if _, ok, err := repo.LatestGmailConfirmation(ctx, tenantB.ID, time.Now()); err != nil || ok {
		t.Fatalf("cross-tenant LatestGmailConfirmation() = %v, %v", ok, err)
	}

	hash := sha256.Sum256([]byte("rls review"))
	if err := repo.RecordReview(ctx, ReviewMessage{
		TenantID: tenantA.ID, Source: "bancolombia", BodyHash: hash, Status: "REVIEW", Raw: []byte("rls review"),
	}); err != nil {
		t.Fatalf("RecordReview() error = %v", err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenantA.ID, "REVIEW", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("ListInboundMessages() = %+v, %v", messages, err)
	}
	if _, ok, err := repo.GetInboundMessage(ctx, tenantB.ID, messages[0].ID); err != nil || ok {
		t.Fatalf("cross-tenant GetInboundMessage() = %v, %v", ok, err)
	}
	if _, ok, err := repo.GetInboundMessage(ctx, tenantA.ID, messages[0].ID); err != nil || !ok {
		t.Fatalf("GetInboundMessage() = %v, %v", ok, err)
	}

	if err := repo.UpsertTenantAccount(ctx, tenantA.ID, "BANCOLOMBIA", "4321", "3000000000"); err != nil {
		t.Fatalf("UpsertTenantAccount() error = %v", err)
	}
	verifyTestAccount(t, repo, tenantA.ID)
	result, err := repo.IngestBankMessage(ctx, testBankMessage(tenantA.ID, "<rls-bank@example.com>", intent.ExpectedAmountCents, time.Now()))
	if err != nil || result.Status != "MATCHED" || result.PaymentIntentID != intent.ID {
		t.Fatalf("IngestBankMessage() = %+v, %v", result, err)
	}
	var matchedEvents, reviewEvents int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE type='payment_intent.matched'),
		       count(*) FILTER (WHERE type='payment_intent.review_required')
		FROM outbox_events WHERE tenant_id=$1`, tenantA.ID).Scan(&matchedEvents, &reviewEvents); err != nil {
		t.Fatalf("count outbox events: %v", err)
	}
	if matchedEvents != 1 || reviewEvents != 1 {
		t.Fatalf("outbox counts = matched %d, review %d; want 1 each", matchedEvents, reviewEvents)
	}
}

func TestIngestBankMessageDedupeIndexesAreTenantScoped(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	rlsPool := openRLSRolePool(t, admin)
	repo := &Store{pool: rlsPool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenantA, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "dedupe-a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() tenant A error = %v", err)
	}
	tenantB, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "dedupe-b@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() tenant B error = %v", err)
	}

	for _, tc := range []struct {
		name            string
		firstMessageID  string
		secondMessageID string
	}{
		{name: "message id", firstMessageID: "<dedupe-id@example.com>", secondMessageID: "<dedupe-id@example.com>"},
		{name: "body hash", firstMessageID: "<dedupe-body-a@example.com>", secondMessageID: "<dedupe-body-b@example.com>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bodyHash := sha256.Sum256([]byte(tc.name))
			first := testBankMessage(tenantA.ID, tc.firstMessageID, 100001, time.Now())
			first.BodyHash = bodyHash
			second := first
			second.TenantID = tenantB.ID
			second.MessageID = tc.secondMessageID
			second.Payment.MessageID = tc.secondMessageID

			firstResult, err := repo.IngestBankMessage(ctx, first)
			if err != nil || firstResult.Duplicate {
				t.Fatalf("first tenant ingest = %+v, %v", firstResult, err)
			}
			secondResult, err := repo.IngestBankMessage(ctx, second)
			if err != nil || secondResult.Duplicate {
				t.Fatalf("second tenant ingest = %+v, %v", secondResult, err)
			}
			retry, err := repo.IngestBankMessage(ctx, second)
			if err != nil || !retry.Duplicate {
				t.Fatalf("same-tenant retry = %+v, %v", retry, err)
			}

			var count int
			if err := admin.QueryRow(ctx, `
				SELECT count(*) FROM inbound_messages
				WHERE tenant_id=$1 AND source=$2 AND body_hash=$3`, tenantB.ID, second.Source, bodyHash[:]).Scan(&count); err != nil {
				t.Fatalf("count tenant B messages: %v", err)
			}
			if count != 1 {
				t.Fatalf("tenant B message count = %d, want 1", count)
			}
		})
	}
}

func TestValidateRuntimeRoleAcceptsNonBypassRole(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	if err := repo.ValidateRuntimeRole(ctx); err != nil {
		t.Fatalf("ValidateRuntimeRole() error = %v", err)
	}
}

func TestValidateRuntimeRoleRejectsUnsafeRoles(t *testing.T) {
	for _, attribute := range []string{"SUPERUSER", "BYPASSRLS", "CREATEROLE", "CREATEDB"} {
		t.Run(attribute, func(t *testing.T) {
			ctx := context.Background()
			admin := openTestPool(t)
			role, password := createUnsafeLoginRole(t, admin, attribute)
			repo := &Store{pool: connectLoginRolePool(t, role, password), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
			err := repo.ValidateRuntimeRole(ctx)
			if err == nil {
				t.Fatalf("ValidateRuntimeRole() accepted %s role", attribute)
			}
			if !strings.Contains(strings.ToUpper(err.Error()), attribute) {
				t.Fatalf("ValidateRuntimeRole() error = %v, want %s detail", err, attribute)
			}
		})
	}
}

func seedRLSTenant(t *testing.T, pool *pgxpool.Pool, name string) rlsFixture {
	t.Helper()
	ctx := context.Background()
	var fixture rlsFixture
	email := name + "@rls.example.com"
	if err := pool.QueryRow(ctx, `
		INSERT INTO tenants (registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain)
		VALUES ($1, '4321', sha256(convert_to($1, 'UTF8')), sha256(convert_to($2, 'UTF8')), 'in.example.com')
		RETURNING id`, email, name+"-api").Scan(&fixture.tenantID); err != nil {
		t.Fatalf("create %s tenant: %v", name, err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key)
		VALUES ($1, 'BANCOLOMBIA', '4321', $2) RETURNING id`, fixture.tenantID, name+"-key").Scan(&fixture.accountID); err != nil {
		t.Fatalf("create %s account: %v", name, err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO payment_intents (tenant_id, expected_amount_cents, idempotency_key, request_hash, expires_at, grace_until)
		VALUES ($1, 100001, $2, sha256(convert_to($2, 'UTF8')), now() + interval '1 hour', now() + interval '2 hours')
		RETURNING id`, fixture.tenantID, name+"-intent").Scan(&fixture.intentID); err != nil {
		t.Fatalf("create %s intent: %v", name, err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO inbound_messages (tenant_id, source, message_id, body_hash, status, raw_message)
		VALUES ($1, 'bancolombia', $2, sha256(convert_to($2, 'UTF8')), 'UNMATCHED', NULL) RETURNING id`,
		fixture.tenantID, name+"-message").Scan(&fixture.inboundID); err != nil {
		t.Fatalf("create %s inbound message: %v", name, err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO gmail_confirmations (tenant_id, code, sender, subject, expires_at)
		VALUES ($1, '12345678', 'forwarding-noreply@google.com', 'Gmail Forwarding Confirmation', now() + interval '15 minutes')
		RETURNING id`, fixture.tenantID).Scan(&fixture.gmailID); err != nil {
		t.Fatalf("create %s Gmail confirmation: %v", name, err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO outbox_events (tenant_id, payment_intent_id, type, payload, dedupe_key)
		VALUES ($1, $2::uuid, 'payment_intent.matched', jsonb_build_object('payment_intent_id', $2::uuid), 'fixture:' || $2::uuid) RETURNING id`,
		fixture.tenantID, fixture.intentID).Scan(&fixture.outboxID); err != nil {
		t.Fatalf("create %s outbox event: %v", name, err)
	}
	return fixture
}

func openRLSRolePool(t *testing.T, admin *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	role := fmt.Sprintf("pagos_rls_test_%d", time.Now().UnixNano())
	password := role + "_password"
	if _, err := admin.Exec(ctx, `CREATE ROLE `+pgx.Identifier{role}.Sanitize()+` LOGIN PASSWORD '`+password+`'`); err != nil {
		t.Fatalf("create RLS role: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		quotedRole := pgx.Identifier{role}.Sanitize()
		if _, err := admin.Exec(cleanupCtx, `DROP OWNED BY `+quotedRole); err != nil {
			t.Errorf("drop RLS role privileges: %v", err)
		}
		if _, err := admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+quotedRole); err != nil {
			t.Errorf("drop RLS role: %v", err)
		}
	})
	if _, err := admin.Exec(ctx, `GRANT USAGE ON SCHEMA public TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant schema usage: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON tenants, tenant_accounts, payment_intents, inbound_messages, gmail_confirmations, outbox_events, users, memberships, api_keys, inbound_addresses, account_verification_challenges, webhook_endpoints, webhook_deliveries, tenant_silent_state, retention_plans, tenant_api_rate_windows, verification_requests, receipt_hashes, payment_intent_public_tokens TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant table privileges: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT ON audit_log TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant audit privileges: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON risk_policies TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant risk policy privileges: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT ON risk_assessments, payment_reconciliations TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant risk and reconciliation privileges: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, UPDATE ON silent_tenant_metrics TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant silent tenant metrics privileges: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON fraud_signal_network_config TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant fraud signal config read privilege: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON fraud_signal_consents, fraud_signal_reports TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant fraud signal tenant privileges: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION fraud_signal_threshold(text, bytea) TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant fraud signal threshold function privilege: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION ensure_public_payment_token(uuid, bytea, timestamptz) TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant ensure public payment token privilege: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION revoke_public_payment_token(uuid, bytea, timestamptz) TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant revoke public payment token privilege: %v", err)
	}
	if _, err := admin.Exec(ctx, `GRANT EXECUTE ON FUNCTION resolve_public_payment(bytea) TO `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatalf("grant resolve public payment privilege: %v", err)
	}

	var superuser, bypassRLS bool
	if err := admin.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=$1`, role).Scan(&superuser, &bypassRLS); err != nil {
		t.Fatalf("inspect RLS role: %v", err)
	}
	if superuser || bypassRLS {
		t.Fatalf("RLS role privileges: superuser=%v bypassrls=%v, want both false", superuser, bypassRLS)
	}
	var ownedTables int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tableowner=$1`, role).Scan(&ownedTables); err != nil {
		t.Fatalf("inspect RLS role ownership: %v", err)
	}
	if ownedTables != 0 {
		t.Fatalf("RLS role owns %d tables, want 0", ownedTables)
	}

	return connectLoginRolePool(t, role, password)
}

func createUnsafeLoginRole(t *testing.T, admin *pgxpool.Pool, attribute string) (string, string) {
	t.Helper()
	ctx := context.Background()
	role := fmt.Sprintf("pagos_%s_test_%d", strings.ToLower(attribute), time.Now().UnixNano())
	password := role + "_password"
	_, err := admin.Exec(ctx, `CREATE ROLE `+pgx.Identifier{role}.Sanitize()+` LOGIN PASSWORD '`+password+`' `+attribute)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42501" {
			t.Skipf("database administrator cannot create %s test role: %v", attribute, err)
		}
		t.Fatalf("create %s test role: %v", attribute, err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("drop %s test role: %v", attribute, err)
		}
	})
	return role, password
}

func connectLoginRolePool(t *testing.T, role, password string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatalf("parse test database URL: %v", err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	cfg.MaxConns = 1
	cfg.MinConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect test role: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func queryUnfilteredIDs(ctx context.Context, tx pgx.Tx, table string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM `+table+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}


func TestRLSPaymentIntentPublicTokensIsolation(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intent_public_tokens, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	attacker := seedRLSTenant(t, admin, "attacker")
	victim := seedRLSTenant(t, admin, "victim")
	hashA := sha256.Sum256([]byte("token-a"))
	hashB := sha256.Sum256([]byte("token-b"))
	if _, err := admin.Exec(ctx, `INSERT INTO payment_intent_public_tokens (token_hash, tenant_id, payment_intent_id, expires_at, token_version) VALUES ($1,$2,$3,now()+interval '1 hour',1)`, hashA[:], attacker.tenantID, attacker.intentID); err != nil {
		t.Fatalf("insert attacker token: %v", err)
	}
	if _, err := admin.Exec(ctx, `INSERT INTO payment_intent_public_tokens (token_hash, tenant_id, payment_intent_id, expires_at, token_version) VALUES ($1,$2,$3,now()+interval '1 hour',1)`, hashB[:], victim.tenantID, victim.intentID); err != nil {
		t.Fatalf("insert victim token: %v", err)
	}
	rlsPool := openRLSRolePool(t, admin)
	var count int
	if err := rlsPool.QueryRow(ctx, `SELECT count(*) FROM payment_intent_public_tokens`).Scan(&count); err != nil {
		t.Fatalf("unfiltered read: %v", err)
	}
	if count != 0 {
		t.Fatalf("unfiltered row count = %d, want 0", count)
	}
	tx, err := rlsPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, attacker.tenantID); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM payment_intent_public_tokens`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("attacker visible count = %d, want 1", count)
	}
	tag, err := tx.Exec(ctx, `UPDATE payment_intent_public_tokens SET token_version=token_version+1`)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != 1 {
		t.Fatalf("updated rows = %d, want 1", tag.RowsAffected())
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var victimVersion int
	if err := admin.QueryRow(ctx, `SELECT token_version FROM payment_intent_public_tokens WHERE tenant_id=$1`, victim.tenantID).Scan(&victimVersion); err != nil {
		t.Fatal(err)
	}
	if victimVersion != 1 {
		t.Fatalf("victim token_version=%d, want 1", victimVersion)
	}
}
