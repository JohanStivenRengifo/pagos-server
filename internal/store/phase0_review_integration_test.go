package store

import (
	"context"
	"crypto/sha256"
	"sync"
	"testing"
	"time"
)

func int64Pointer(value int64) *int64 { return &value }

func TestTenantCanConfigureZeroGrace(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "zero-grace@example.com", AccountSuffix: "1111", AccountKey: "3000000000",
		InboundDomain: "in.example.com", GraceWindowSeconds: int64Pointer(0),
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "zero-grace", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !intent.GraceUntil.Equal(intent.ExpiresAt) {
		t.Fatalf("grace_until=%v expires_at=%v", intent.GraceUntil, intent.ExpiresAt)
	}
}

func TestEmptyKeyIsRejectedUntilAccountIsUpdated(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "upgrade@example.com", AccountSuffix: "1111", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE tenant_accounts SET account_key='' WHERE tenant_id=$1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "upgrade-order", 100000, time.Hour); err != nil {
		t.Fatal(err)
	}
	emptyKey := testBankMessage(tenant.ID, "<empty-key@example.com>", 100001, time.Now())
	emptyKey.Payment.AccountKey = ""
	result, err := store.IngestBankMessage(ctx, emptyKey)
	if err != nil || result.Status != "REJECTED_FOREIGN_ACCOUNT" {
		t.Fatalf("empty-key ingest = %+v, %v", result, err)
	}
	if err := store.UpsertTenantAccount(ctx, tenant.ID, "BANCOLOMBIA", "1111", "3000000000"); err != nil {
		t.Fatalf("UpsertTenantAccount() error = %v", err)
	}
	valid := testBankMessage(tenant.ID, "<valid-key@example.com>", 100001, time.Now())
	valid.Payment.AccountSuffix = "1111"
	valid.BodyHash = sha256.Sum256([]byte("valid key body"))
	valid.Payment.NormalizedBody = []byte("valid key body")
	result, err = store.IngestBankMessage(ctx, valid)
	if err != nil || result.Status != "ACCOUNT_UNVERIFIED" {
		t.Fatalf("unverified updated-key ingest = %+v, %v", result, err)
	}
	verifyTestAccount(t, store, tenant.ID)
	verified := testBankMessage(tenant.ID, "<verified-key@example.com>", 100001, time.Now())
	verified.Payment.AccountSuffix = "1111"
	verified.BodyHash = sha256.Sum256([]byte("verified key body"))
	verified.Payment.NormalizedBody = []byte("verified key body")
	result, err = store.IngestBankMessage(ctx, verified)
	if err != nil || result.Status != "MATCHED" {
		t.Fatalf("verified-key ingest = %+v, %v", result, err)
	}
}

func TestDistinctAuthenticMessagesRaceForOneIntent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "race@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "race-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	first := testBankMessage(tenant.ID, "<race-one@example.com>", intent.ExpectedAmountCents, time.Now())
	second := testBankMessage(tenant.ID, "<race-two@example.com>", intent.ExpectedAmountCents, time.Now())
	second.Payment.NormalizedBody = []byte("Monto: $1.000,01 Cuenta destino: 4321 second")
	second.BodyHash = sha256.Sum256(second.Payment.NormalizedBody)
	second.Raw = []byte("second authentic raw")

	results := make(chan IngestResult, 2)
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for _, input := range []BankMessage{first, second} {
		wg.Add(1)
		go func(input BankMessage) {
			defer wg.Done()
			result, err := store.IngestBankMessage(ctx, input)
			results <- result
			errs <- err
		}(input)
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ingest error = %v", err)
		}
	}
	matched, unmatched := 0, 0
	for result := range results {
		switch result.Status {
		case "MATCHED":
			matched++
			if result.PaymentIntentID != intent.ID {
				t.Fatalf("matched intent = %q", result.PaymentIntentID)
			}
		case "UNMATCHED":
			unmatched++
		default:
			t.Fatalf("unexpected result = %+v", result)
		}
	}
	if matched != 1 || unmatched != 1 {
		t.Fatalf("matched=%d unmatched=%d", matched, unmatched)
	}
	var outboxCount int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE payment_intent_id=$1`, intent.ID).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if outboxCount != 1 {
		t.Fatalf("outbox count = %d", outboxCount)
	}
}

func TestLateClassificationByArrivalAndMessageDate(t *testing.T) {
	for _, tt := range []struct {
		name        string
		arrivalLate bool
		messageLate bool
	}{
		{"arrival late", true, false},
		{"message date late", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestStore(t)
			ctx := context.Background()
			tenant, err := store.CreateTenant(ctx, NewTenant{
				RegisteredEmail: "late@example.com", AccountSuffix: "4321", AccountKey: "3000000000",
				InboundDomain: "in.example.com", IntentTTLSeconds: 1800, GraceWindowSeconds: int64Pointer(3600),
			})
			if err != nil {
				t.Fatal(err)
			}
			verifyTestAccount(t, store, tenant.ID)
			intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "late-order", 100000, 30*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			expiresAt := now.Add(-time.Minute)
			if !tt.arrivalLate {
				expiresAt = now.Add(time.Minute)
			}
			if _, err := store.pool.Exec(ctx, `UPDATE payment_intents SET created_at=$2::timestamptz - interval '1 minute', expires_at=$2::timestamptz, grace_until=$3::timestamptz WHERE id=$1`, intent.ID, expiresAt, expiresAt.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			messageDate := expiresAt.Add(-time.Minute)
			if tt.messageLate {
				messageDate = expiresAt.Add(time.Minute)
			}
			result, err := store.IngestBankMessage(ctx, testBankMessage(tenant.ID, "<late-classify@example.com>", intent.ExpectedAmountCents, messageDate))
			if err != nil || result.Status != "LATE_MATCHED" {
				t.Fatalf("late classification = %+v, %v", result, err)
			}
		})
	}
}
