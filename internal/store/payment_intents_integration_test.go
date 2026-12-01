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
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/testutil"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	pool := openTestPool(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE silent_tenant_metrics
		SET evaluations=0, incidents_opened=0, recoveries=0, silent_tenants=0, last_evaluated_at=NULL`); err != nil {
		t.Fatalf("reset silent tenant metrics: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		UPDATE fraud_signal_network_config
		SET enabled=false, hmac_salt=NULL, terms_version='2026-11-30', updated_at=now()
		WHERE singleton`); err != nil {
		t.Fatalf("reset fraud signal network: %v", err)
	}
	return &Store{pool: pool, rawMailCipher: testutil.RawMailCipher(t), publicTokenKey: testPublicTokenKey(t)}
}

func TestCreateTenantStoresOnlySecretHashes(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	created, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "Tenant@Example.com",
		AccountSuffix:   "4321",
		AccountKey:      "3000000000",
		InboundDomain:   "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	if created.RegisteredEmail != "tenant@example.com" {
		t.Fatalf("RegisteredEmail = %q", created.RegisteredEmail)
	}
	if !strings.HasPrefix(created.InboundAddress, "t_") || !strings.HasSuffix(created.InboundAddress, "@in.example.com") {
		t.Fatalf("InboundAddress = %q", created.InboundAddress)
	}
	if len(created.APIKey) < 32 {
		t.Fatalf("APIKey is too short: %q", created.APIKey)
	}

	token := strings.TrimPrefix(strings.SplitN(created.InboundAddress, "@", 2)[0], "t_")
	tokenHash := sha256.Sum256([]byte(token))
	keyHash := sha256.Sum256([]byte(created.APIKey))
	var inboundHash, apiHash []byte
	if err := store.pool.QueryRow(ctx, `SELECT inbound_token_hash, api_key_hash FROM tenants WHERE id=$1`, created.ID).Scan(&inboundHash, &apiHash); err != nil {
		t.Fatalf("read tenant hashes: %v", err)
	}
	if string(inboundHash) != string(tokenHash[:]) || string(apiHash) != string(keyHash[:]) {
		t.Fatal("stored hashes do not match returned secrets")
	}
	if strings.Contains(string(inboundHash), token) || strings.Contains(string(apiHash), created.APIKey) {
		t.Fatal("plaintext secret stored in hash column")
	}

	resolved, ok, err := store.TenantByInboundAddress(ctx, strings.ToUpper(created.InboundAddress))
	if err != nil || !ok || resolved.ID != created.ID {
		t.Fatalf("TenantByInboundAddress() = %+v, %v, %v", resolved, ok, err)
	}
	if _, ok, err := store.TenantByInboundAddress(ctx, "t_unknown@in.example.com"); err != nil || ok {
		t.Fatalf("unknown inbound address = %v, %v", ok, err)
	}
	resolved, ok, err = store.TenantByAPIKey(ctx, created.APIKey)
	if err != nil || !ok || resolved.ID != created.ID {
		t.Fatalf("TenantByAPIKey() = %+v, %v, %v", resolved, ok, err)
	}
	if _, ok, err := store.TenantByAPIKey(ctx, "wrong"); err != nil || ok {
		t.Fatalf("wrong API key = %v, %v", ok, err)
	}
}

func TestCreatePaymentIntentAllocatesUniqueAmountsIdempotently(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-1", 100000, time.Hour)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() error = %v", err)
	}
	if first.ExpectedAmountCents != 100001 {
		t.Fatalf("first amount = %d, want 100001", first.ExpectedAmountCents)
	}
	second, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-2", 100000, time.Hour)
	if err != nil {
		t.Fatalf("second CreatePaymentIntent() error = %v", err)
	}
	if second.ExpectedAmountCents != 100002 {
		t.Fatalf("second amount = %d, want 100002", second.ExpectedAmountCents)
	}
	retry, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-1", 100000, time.Hour)
	if err != nil || retry.ID != first.ID {
		t.Fatalf("idempotent retry = %+v, %v", retry, err)
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-1", 100001, time.Hour); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed idempotent request error = %v", err)
	}
}

func TestCreatePaymentIntentRejectsInvalidInput(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "zero", 0, time.Hour); err == nil {
		t.Fatal("CreatePaymentIntent() accepted zero amount")
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "ttl", 100000, -1); err == nil {
		t.Fatal("CreatePaymentIntent() accepted negative TTL")
	}
}

func TestExpiredIntentReleasesAmount(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com", GraceWindowSeconds: int64Pointer(1)})
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreatePaymentIntent(ctx, tenant.ID, "short", 100000, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	second, err := store.CreatePaymentIntent(ctx, tenant.ID, "next", 100000, time.Hour)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() after expiry error = %v", err)
	}
	if second.ID == first.ID || second.ExpectedAmountCents != first.ExpectedAmountCents {
		t.Fatalf("expired amount was not reused: first=%+v second=%+v", first, second)
	}
	got, ok, err := store.GetPaymentIntent(ctx, tenant.ID, first.ID)
	if err != nil || !ok || got.Status != "EXPIRED" {
		t.Fatalf("expired intent = %+v, %v, %v", got, ok, err)
	}
}

func TestCreatePaymentIntentExhausts99Candidates(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 99; i++ {
		if _, err := store.CreatePaymentIntent(ctx, tenant.ID, string(rune(i)), 100000, time.Hour); err != nil {
			t.Fatalf("allocate candidate %d: %v", i, err)
		}
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "overflow", 100000, time.Hour); !errors.Is(err, ErrNoUniqueAmount) {
		t.Fatalf("exhaustion error = %v, want ErrNoUniqueAmount", err)
	}
}

func TestCreatePaymentIntentIdempotentReplayReturnsSamePublicToken(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	first, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-1", 100000, time.Hour)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() error = %v", err)
	}
	if first.PublicToken == "" {
		t.Fatal("expected public token on create")
	}
	pp, found, err := store.GetPublicPayment(ctx, first.PublicToken)
	if err != nil || !found {
		t.Fatalf("GetPublicPayment(first token) = %+v, %v, %v", pp, found, err)
	}
	if pp.Intent.ID != first.ID {
		t.Fatalf("public payment intent id=%q want %q", pp.Intent.ID, first.ID)
	}

	replay, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-1", 100000, time.Hour)
	if err != nil {
		t.Fatalf("idempotent replay error = %v", err)
	}
	if replay.ID != first.ID {
		t.Fatalf("replay id=%q want %q", replay.ID, first.ID)
	}
	if replay.PublicToken == "" {
		t.Fatal("expected public token on idempotent replay")
	}
	if replay.PublicToken != first.PublicToken {
		t.Fatalf("expected replay to return same public token, got %q and %q", replay.PublicToken, first.PublicToken)
	}

	pp2, found, err := store.GetPublicPayment(ctx, first.PublicToken)
	if err != nil || !found {
		t.Fatalf("GetPublicPayment(same token after replay) = %+v, %v, %v", pp2, found, err)
	}
	if pp2.Intent.ID != first.ID {
		t.Fatalf("token intent id=%q want %q", pp2.Intent.ID, first.ID)
	}
}

func TestGetPublicPaymentIncludesReviewRequired(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "review-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET review_required=true, review_reason='RISK_THRESHOLD' WHERE tenant_id=$1 AND id=$2`, tenant.ID, intent.ID); err != nil {
		t.Fatalf("mark review_required: %v", err)
	}
	pp, found, err := store.GetPublicPayment(ctx, intent.PublicToken)
	if err != nil || !found {
		t.Fatalf("GetPublicPayment() = %+v, %v, %v", pp, found, err)
	}
	if !pp.Intent.ReviewRequired {
		t.Fatal("expected review_required=true")
	}
	if pp.Intent.ReviewReason != "RISK_THRESHOLD" {
		t.Fatalf("review_reason=%q", pp.Intent.ReviewReason)
	}
	if _, found, err := store.GetPublicPayment(ctx, "not-a-real-token"); err != nil || found {
		t.Fatalf("bad token lookup = found=%v err=%v", found, err)
	}
	_ = domain.PaymentIntent{}
}


func TestPublicPaymentTokenGrantsPreventCrossTenantCreation(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenantA, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "b@example.com", AccountSuffix: "9876", AccountKey: "3000000001", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intentA, err := store.CreatePaymentIntent(ctx, tenantA.ID, "order-a", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("attacker-token"))

	t.Run("unprivileged role cannot create token", func(t *testing.T) {
		role := fmt.Sprintf("pagos_nopriv_%d", time.Now().UnixNano())
		password := role + "_pw"
		quoted := pgx.Identifier{role}.Sanitize()
		if _, err := store.pool.Exec(ctx, `CREATE ROLE `+quoted+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = store.pool.Exec(context.Background(), `DROP ROLE IF EXISTS `+quoted)
		})
		if _, err := store.pool.Exec(ctx, `GRANT USAGE ON SCHEMA public TO `+quoted); err != nil {
			t.Fatal(err)
		}
		cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.User = role
		cfg.ConnConfig.Password = password
		cfg.MaxConns = 1
		cfg.MinConns = 0
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantA.ID); err != nil {
			t.Fatal(err)
		}
		err = tx.QueryRow(ctx, `SELECT public.ensure_public_payment_token($1,$2,$3)`, intentA.ID, hash[:], intentA.ExpiresAt).Scan(new(int))
		if err == nil {
			t.Fatal("unprivileged role was able to create public token")
		}
	})

	t.Run("runtime role in other tenant context cannot create token for foreign intent", func(t *testing.T) {
		role := fmt.Sprintf("pagos_runtime_cross_%d", time.Now().UnixNano())
		password := role + "_pw"
		quoted := pgx.Identifier{role}.Sanitize()
		if _, err := store.pool.Exec(ctx, `CREATE ROLE `+quoted+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = store.pool.Exec(context.Background(), `DROP ROLE IF EXISTS `+quoted)
		})
		if _, err := store.pool.Exec(ctx, `GRANT USAGE ON SCHEMA public TO `+quoted); err != nil {
			t.Fatal(err)
		}
		if _, err := store.pool.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON payment_intent_public_tokens, payment_intents TO `+quoted); err != nil {
			t.Fatal(err)
		}
		if _, err := store.pool.Exec(ctx, `GRANT EXECUTE ON FUNCTION ensure_public_payment_token(uuid, bytea, timestamptz) TO `+quoted); err != nil {
			t.Fatal(err)
		}
		cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
		if err != nil {
			t.Fatal(err)
		}
		cfg.ConnConfig.User = role
		cfg.ConnConfig.Password = password
		cfg.MaxConns = 1
		cfg.MinConns = 0
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantB.ID); err != nil {
			t.Fatal(err)
		}
		err = tx.QueryRow(ctx, `SELECT public.ensure_public_payment_token($1,$2,$3)`, intentA.ID, hash[:], intentA.ExpiresAt).Scan(new(int))
		if err == nil {
			t.Fatal("runtime role in other tenant context created token for foreign intent")
		}
	})
}


func TestLegacyPublicPaymentTokenSurvivesReplay(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "legacy@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil { t.Fatal(err) }
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-legacy", 100000, time.Hour)
	if err != nil { t.Fatal(err) }

	legacyToken := "legacy-random-token-that-cannot-be-rederived"
	legacyHash := sha256.Sum256([]byte(legacyToken))
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intent_public_tokens SET token_hash=$1, token_version=0 WHERE tenant_id=$2 AND payment_intent_id=$3`, legacyHash[:], tenant.ID, intent.ID); err != nil {
		t.Fatalf("set legacy token: %v", err)
	}

	replay, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-legacy", 100000, time.Hour)
	if err != nil { t.Fatalf("replay CreatePaymentIntent: %v", err) }
	if replay.ID != intent.ID { t.Fatalf("replay intent id=%q want %q", replay.ID, intent.ID) }
	if replay.PublicToken != "" { t.Fatalf("legacy replay should not derive plaintext token, got %q", replay.PublicToken) }

	pp, found, err := store.GetPublicPayment(ctx, legacyToken)
	if err != nil || !found { t.Fatalf("legacy token should still resolve: found=%v err=%v", found, err) }
	if pp.Intent.ID != intent.ID { t.Fatalf("resolved intent=%q want %q", pp.Intent.ID, intent.ID) }

	var version int
	var storedHash []byte
	if err := store.pool.QueryRow(ctx, `SELECT token_version, token_hash FROM payment_intent_public_tokens WHERE tenant_id=$1 AND payment_intent_id=$2`, tenant.ID, intent.ID).Scan(&version, &storedHash); err != nil {
		t.Fatal(err)
	}
	if version != 0 { t.Fatalf("token_version=%d want 0", version) }
	if string(storedHash) != string(legacyHash[:]) { t.Fatal("legacy hash was overwritten") }
}

func TestRevokePublicPaymentLinkInvalidatesPreviousToken(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "order-1", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if intent.PublicToken == "" {
		t.Fatal("expected public token")
	}
	oldToken := intent.PublicToken
	newToken, err := store.RevokePublicPaymentLink(ctx, tenant.ID, intent.ID)
	if err != nil {
		t.Fatalf("RevokePublicPaymentLink() error = %v", err)
	}
	if newToken == "" || newToken == oldToken {
		t.Fatalf("expected new token different from old, got old=%q new=%q", oldToken, newToken)
	}
	if _, found, err := store.GetPublicPayment(ctx, oldToken); err != nil || found {
		t.Fatalf("old token should be invalid: found=%v err=%v", found, err)
	}
	pp, found, err := store.GetPublicPayment(ctx, newToken)
	if err != nil || !found {
		t.Fatalf("new token should resolve: %+v found=%v err=%v", pp, found, err)
	}
	if pp.Intent.ID != intent.ID {
		t.Fatalf("resolved intent=%q want %q", pp.Intent.ID, intent.ID)
	}

	var action string
	var version int
	err = store.pool.QueryRow(ctx, `SELECT action, (diff->>'token_version')::int FROM audit_log WHERE tenant_id=$1 AND action='public_link_revoked' ORDER BY created_at DESC LIMIT 1`, tenant.ID).Scan(&action, &version)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if action != "public_link_revoked" || version < 2 {
		t.Fatalf("audit action=%q version=%d", action, version)
	}
}
