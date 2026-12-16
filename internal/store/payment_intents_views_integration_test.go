package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"pagos/internal/domain"
)

func TestReviewRiskRulesForIntent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "rules@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "rules-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
		PaymentIntentID: intent.ID, AmountCents: intent.ExpectedAmountCents + 1,
		PayerName: "Ana Pérez", TransferAt: time.Now().UTC(),
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}); err != nil {
		t.Fatalf("CreateVerification() error = %v", err)
	}
	rules, err := store.ReviewRiskRulesForIntent(ctx, tenant.ID, intent.ID)
	if err != nil {
		t.Fatalf("ReviewRiskRulesForIntent() error = %v", err)
	}
	found := false
	for _, rule := range rules {
		if rule.RuleID == domain.RiskRuleAmountMismatch {
			found = true
		}
	}
	if !found {
		t.Fatalf("risk rules = %+v, want AMOUNT_MISMATCH", rules)
	}
	if empty, err := store.ReviewRiskRulesForIntent(ctx, tenant.ID, "00000000-0000-4000-8000-000000000000"); err != nil || len(empty) != 0 {
		t.Fatalf("unknown intent rules = %+v, %v", empty, err)
	}
}

func TestCreatePaymentIntentWithDetailsPersistsAndReplays(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "details@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	input := domain.NewPaymentIntent{
		TenantID: tenant.ID, IdempotencyKey: "details-1", BaseAmountCents: 50036,
		TTL: time.Hour, Concept: "Camisa talla M", CustomerName: "Ana Pérez", CustomerPhone: "3001234567",
	}
	created, err := store.CreatePaymentIntentDetailed(ctx, input)
	if err != nil {
		t.Fatalf("CreatePaymentIntentDetailed() error = %v", err)
	}
	if created.ExpectedAmountCents != 50037 {
		t.Fatalf("amount = %d, want 50037", created.ExpectedAmountCents)
	}
	if created.Concept != input.Concept || created.CustomerName != input.CustomerName || created.CustomerPhone != input.CustomerPhone {
		t.Fatalf("created intent lost details: %+v", created)
	}
	if created.PublicToken == "" {
		t.Fatal("expected public token")
	}
	got, ok, err := store.GetPaymentIntent(ctx, tenant.ID, created.ID)
	if err != nil || !ok {
		t.Fatalf("GetPaymentIntent() = %+v, %v, %v", got, ok, err)
	}
	if got.Concept != input.Concept || got.CustomerName != input.CustomerName || got.CustomerPhone != input.CustomerPhone {
		t.Fatalf("stored details = %+v", got)
	}

	replay, err := store.CreatePaymentIntentDetailed(ctx, input)
	if err != nil || replay.ID != created.ID || replay.PublicToken != created.PublicToken {
		t.Fatalf("idempotent replay = %+v, %v", replay, err)
	}

	changed := input
	changed.Concept = "Otra cosa"
	if _, err := store.CreatePaymentIntentDetailed(ctx, changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("changed concept replay error = %v, want ErrIdempotencyConflict", err)
	}

	invalid := input
	invalid.IdempotencyKey = "details-2"
	invalid.Concept = string(make([]byte, 201))
	if _, err := store.CreatePaymentIntentDetailed(ctx, invalid); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized concept error = %v, want ErrInvalidInput", err)
	}
}

func TestListPaymentIntentsFiltersBySpanishStateAndIncludesPayer(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "filters@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	create := func(key string) domain.PaymentIntent {
		t.Helper()
		intent, err := store.CreatePaymentIntent(ctx, tenant.ID, key, 100000, time.Hour)
		if err != nil {
			t.Fatalf("create %s: %v", key, err)
		}
		return intent
	}
	waiting := create("waiting")
	verifying := create("verifying")
	review := create("review")
	expired := create("expired")
	late := create("late")
	paid := create("paid")

	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET created_at=now()-interval '2 hours', expires_at=now()-interval '1 minute', grace_until=now()+interval '1 hour' WHERE id=$1`, verifying.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET review_required=true, review_reason='RISK_THRESHOLD' WHERE id=$1`, review.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET status='EXPIRED' WHERE id=$1`, expired.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET status='LATE_MATCHED' WHERE id=$1`, late.ID); err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	bank := testBankMessage(tenant.ID, "<filters-paid@example.com>", paid.ExpectedAmountCents, time.Now())
	bank.Payment.PayerName = "Juan Pérez"
	if _, err := store.IngestBankMessage(ctx, bank); err != nil {
		t.Fatalf("ingest paid transfer: %v", err)
	}

	cases := []struct {
		state domain.IntentState
		want  string
	}{
		{domain.IntentStateWaiting, waiting.ID},
		{domain.IntentStateVerifying, verifying.ID},
		{domain.IntentStateReview, review.ID},
		{domain.IntentStateExpired, expired.ID},
		{domain.IntentStateLatePaid, late.ID},
		{domain.IntentStatePaid, paid.ID},
	}
	for _, tc := range cases {
		t.Run(string(tc.state), func(t *testing.T) {
			list, err := store.ListPaymentIntentsByState(ctx, tenant.ID, tc.state, 50, 0)
			if err != nil {
				t.Fatalf("ListPaymentIntentsByState(%q) error = %v", tc.state, err)
			}
			if len(list) != 1 || list[0].ID != tc.want {
				t.Fatalf("ListPaymentIntentsByState(%q) = %+v, want only %s", tc.state, list, tc.want)
			}
			if tc.state == domain.IntentStatePaid {
				if list[0].PayerName != "Juan Pérez" {
					t.Fatalf("payer name = %q", list[0].PayerName)
				}
				if list[0].TransferAt == nil || list[0].TransferAt.IsZero() {
					t.Fatal("expected real transfer time from the bank alert")
				}
			}
		})
	}

	all, err := store.ListPaymentIntentsByState(ctx, tenant.ID, "", 50, 0)
	if err != nil || len(all) != 6 {
		t.Fatalf("unfiltered list = %d intents, %v", len(all), err)
	}
	if _, err := store.ListPaymentIntentsByState(ctx, tenant.ID, domain.IntentState("otro"), 50, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid state error = %v, want ErrInvalidInput", err)
	}
}

func TestIntentViewsAreTenantIsolated(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenantA, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "iso-a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "iso-b@example.com", AccountSuffix: "9876", AccountKey: "3000000001", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intentA, err := store.CreatePaymentIntentDetailed(ctx, domain.NewPaymentIntent{
		TenantID: tenantA.ID, IdempotencyKey: "iso-a", BaseAmountCents: 100000, TTL: time.Hour, Concept: "Solo A",
	})
	if err != nil {
		t.Fatal(err)
	}
	intentB, err := store.CreatePaymentIntentDetailed(ctx, domain.NewPaymentIntent{
		TenantID: tenantB.ID, IdempotencyKey: "iso-b", BaseAmountCents: 100000, TTL: time.Hour, Concept: "Solo B",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET review_required=true, review_reason='RISK_THRESHOLD' WHERE tenant_id=$1 AND id=$2`, tenantB.ID, intentB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateVerification(ctx, tenantB.ID, domain.VerificationRequest{
		PaymentIntentID: intentB.ID, AmountCents: intentB.ExpectedAmountCents + 1,
		PayerName: "Ana Pérez", TransferAt: time.Now().UTC(),
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}); err != nil {
		t.Fatal(err)
	}

	listA, err := store.ListPaymentIntentsByState(ctx, tenantA.ID, "", 50, 0)
	if err != nil || len(listA) != 1 || listA[0].ID != intentA.ID {
		t.Fatalf("tenant A list = %+v, %v; want only %s", listA, err, intentA.ID)
	}
	reviewA, err := store.ListPaymentIntentsByState(ctx, tenantA.ID, domain.IntentStateReview, 50, 0)
	if err != nil || len(reviewA) != 0 {
		t.Fatalf("tenant A review list = %+v, %v; want empty", reviewA, err)
	}
	reviewB, err := store.ListPaymentIntentsByState(ctx, tenantB.ID, domain.IntentStateReview, 50, 0)
	if err != nil || len(reviewB) != 1 || reviewB[0].ID != intentB.ID {
		t.Fatalf("tenant B review list = %+v, %v; want only %s", reviewB, err, intentB.ID)
	}

	rulesB, err := store.ReviewRiskRulesForIntent(ctx, tenantB.ID, intentB.ID)
	if err != nil || len(rulesB) == 0 {
		t.Fatalf("tenant B rules = %+v, %v; want AMOUNT_MISMATCH", rulesB, err)
	}
	if rulesA, err := store.ReviewRiskRulesForIntent(ctx, tenantA.ID, intentB.ID); err != nil || len(rulesA) != 0 {
		t.Fatalf("tenant A read B's rules = %+v, %v; want empty", rulesA, err)
	}

	if concept, err := store.PaymentIntentConcept(ctx, tenantA.ID, intentB.ID); err == nil || concept != "" {
		t.Fatalf("tenant A read B's concept = %q, %v; want empty error", concept, err)
	}
	if concept, err := store.PaymentIntentConcept(ctx, tenantB.ID, intentB.ID); err != nil || concept != "Solo B" {
		t.Fatalf("tenant B concept = %q, %v; want Solo B", concept, err)
	}
}
