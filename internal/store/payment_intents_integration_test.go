package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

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
	return &Store{pool: pool, rawMailCipher: testutil.RawMailCipher(t)}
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

func TestCreatePaymentIntentIdempotentReplayRotatesPublicToken(t *testing.T) {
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
	if replay.PublicToken == first.PublicToken {
		t.Fatal("expected replay to rotate public token")
	}

	if _, found, err := store.GetPublicPayment(ctx, first.PublicToken); err != nil || found {
		t.Fatalf("old token should be invalid after rotation: found=%v err=%v", found, err)
	}
	pp2, found, err := store.GetPublicPayment(ctx, replay.PublicToken)
	if err != nil || !found {
		t.Fatalf("GetPublicPayment(replayed token) = %+v, %v, %v", pp2, found, err)
	}
	if pp2.Intent.ID != first.ID {
		t.Fatalf("rotated token intent id=%q want %q", pp2.Intent.ID, first.ID)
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
