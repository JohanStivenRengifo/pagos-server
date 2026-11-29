package store

import (
	"context"
	"testing"
	"time"
)

func TestTenantPolicyAndRegisteredAccounts(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	created, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail:    "policy@example.com",
		AccountSuffix:      "1111",
		AccountKey:         "3000000000",
		InboundDomain:      "in.example.com",
		IntentTTLSeconds:   900,
		GraceWindowSeconds: int64Pointer(1200),
		EmailProvider:      "OUTLOOK",
		MailPolicies: []MailSenderPolicy{
			{FromDomain: "ayn.notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"},
		},
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	tenant, ok, err := store.TenantByID(ctx, created.ID)
	if err != nil || !ok {
		t.Fatalf("TenantByID() = %+v, %v, %v", tenant, ok, err)
	}
	if tenant.IntentTTL != 15*time.Minute || tenant.GraceWindow != 20*time.Minute {
		t.Fatalf("tenant windows = %v, %v", tenant.IntentTTL, tenant.GraceWindow)
	}
	if tenant.EmailProvider != "OUTLOOK" || len(tenant.Accounts) != 1 {
		t.Fatalf("provider/accounts = %q, %+v", tenant.EmailProvider, tenant.Accounts)
	}
	account := tenant.Accounts[0]
	if account.Bank != "BANCOLOMBIA" || account.Last4 != "1111" || account.Key != "3000000000" {
		t.Fatalf("registered account = %+v", account)
	}
	if len(tenant.MailPolicies) != 1 || tenant.MailPolicies[0].FromDomain != "ayn.notificacionesbancolombia.com" {
		t.Fatalf("mail policies = %+v", tenant.MailPolicies)
	}
}

func TestTenantPolicyDefaults(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	created, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "defaults@example.com",
		AccountSuffix:   "1111",
		AccountKey:      "@EJEMPLO754",
		InboundDomain:   "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	tenant, _, err := store.TenantByID(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if tenant.IntentTTL != 30*time.Minute || tenant.GraceWindow != 60*time.Minute || tenant.EmailProvider != "GMAIL" {
		t.Fatalf("unexpected defaults: %+v", tenant)
	}
	if len(tenant.MailPolicies) != 3 {
		t.Fatalf("default mail policy count = %d, want 3", len(tenant.MailPolicies))
	}
	if tenant.Accounts[0].Key != "@ejemplo754" {
		t.Fatalf("normalized key = %q", tenant.Accounts[0].Key)
	}
}

func TestAmountRemainsReservedDuringGrace(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail:    "grace@example.com",
		AccountSuffix:      "1111",
		AccountKey:         "3000000000",
		InboundDomain:      "in.example.com",
		IntentTTLSeconds:   5,
		GraceWindowSeconds: int64Pointer(60),
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := store.CreatePaymentIntent(ctx, tenant.ID, "first", 100000, 0)
	if err != nil {
		t.Fatal(err)
	}
	expiresFor := first.ExpiresAt.Sub(first.CreatedAt)
	graceFor := first.GraceUntil.Sub(first.ExpiresAt)
	if expiresFor < 4990*time.Millisecond || expiresFor > 5*time.Second || graceFor < 59990*time.Millisecond || graceFor > 60*time.Second {
		t.Fatalf("unexpected windows: expires=%v grace=%v", expiresFor, graceFor)
	}
	if _, err := store.pool.Exec(ctx, `
		UPDATE payment_intents
		SET created_at=now()-interval '10 seconds', expires_at=now()-interval '5 seconds', grace_until=now()+interval '55 seconds'
		WHERE id=$1`, first.ID); err != nil {
		t.Fatal(err)
	}
	second, err := store.CreatePaymentIntent(ctx, tenant.ID, "second", 100000, 0)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() within grace error = %v", err)
	}
	if second.ExpectedAmountCents != 100002 {
		t.Fatalf("amount reused during grace: first=%d second=%d", first.ExpectedAmountCents, second.ExpectedAmountCents)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET created_at=now()-interval '10 seconds', expires_at=now()-interval '2 seconds', grace_until=now()-interval '1 second' WHERE id=$1`, first.ID); err != nil {
		t.Fatal(err)
	}
	third, err := store.CreatePaymentIntent(ctx, tenant.ID, "third", 100000, 0)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() after grace error = %v", err)
	}
	if third.ExpectedAmountCents != first.ExpectedAmountCents {
		t.Fatalf("amount not released after grace: first=%d third=%d", first.ExpectedAmountCents, third.ExpectedAmountCents)
	}
}
