package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/mail"
)

func testBankMessage(tenantID, messageID string, amount int64, date time.Time) BankMessage {
	body := []byte("Monto: $1.000,01 Cuenta destino: 4321")
	hash := sha256.Sum256(body)
	return BankMessage{
		TenantID:      tenantID,
		Source:        "bancolombia",
		ParserVersion: "bancolombia/recibida-llave/v1",
		MessageID:     messageID,
		DKIMDomain:    "notificacionesbancolombia.com",
		BodyHash:      hash,
		SignedHeaders: []string{"from", "to", "date", "message-id"},
		FromAddress:   "alertasynotificaciones@notificacionesbancolombia.com",
		ToAddresses:   []string{"tenant@example.com"},
		Payment: mail.Payment{
			AmountCents:    amount,
			AccountSuffix:  "4321",
			AccountKey:     "3000000000",
			Date:           date,
			MessageID:      messageID,
			NormalizedBody: body,
			Classification: domain.ReceivedTransfer,
		},
		Raw: []byte("From: bank\r\nTo: tenant@example.com\r\n\r\n" + string(body)),
	}
}

func TestIngestBankMessageMatchesAndCreatesOneOutboxEvent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	input := testBankMessage(tenant.ID, "<bank-1@example.com>", 100001, time.Now())

	result, err := store.IngestBankMessage(ctx, input)
	if err != nil {
		t.Fatalf("IngestBankMessage() error = %v", err)
	}
	if result.Status != "MATCHED" || result.PaymentIntentID != intent.ID || result.Duplicate {
		t.Fatalf("IngestBankMessage() = %+v", result)
	}
	got, ok, err := store.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || !ok || got.Status != "PAID" || got.PaidAt == nil {
		t.Fatalf("matched intent = %+v, %v, %v", got, ok, err)
	}

	var payload []byte
	var count int
	if err := store.pool.QueryRow(ctx, `SELECT count(*), min(payload::text) FROM outbox_events WHERE payment_intent_id=$1 AND type='payment_intent.matched'`, intent.ID).Scan(&count, &payload); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("outbox count = %d, want 1", count)
	}
	var decoded struct {
		PaymentIntentID string `json:"payment_intent_id"`
		AmountCents     int64  `json:"amount_cents"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("decode outbox payload: %v", err)
	}
	if decoded.PaymentIntentID != intent.ID || decoded.AmountCents != 100001 {
		t.Fatalf("outbox payload = %+v", decoded)
	}
}

func TestIngestBankMessageMatchesWithinCreationSecond(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "same-second", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	input := testBankMessage(tenant.ID, "<same-second@example.com>", intent.ExpectedAmountCents, intent.CreatedAt.Truncate(time.Second))
	result, err := store.IngestBankMessage(ctx, input)
	if err != nil || result.Status != "MATCHED" {
		t.Fatalf("same-second ingest = %+v, %v", result, err)
	}
}

func TestIngestBankMessageLateMatchesWithinGrace(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000",
		InboundDomain: "in.example.com", IntentTTLSeconds: 1800, GraceWindowSeconds: int64Pointer(3600),
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "late", 100000, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `
		UPDATE payment_intents
		SET created_at=now()-interval '31 minutes', expires_at=now()-interval '1 minute', grace_until=now()+interval '59 minutes'
		WHERE id=$1`, intent.ID); err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	input := testBankMessage(tenant.ID, "<late-31@example.com>", intent.ExpectedAmountCents, time.Now())
	result, err := store.IngestBankMessage(ctx, input)
	if err != nil || result.Status != "LATE_MATCHED" || result.PaymentIntentID != intent.ID {
		t.Fatalf("late ingest = %+v, %v", result, err)
	}
	got, _, err := store.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || got.Status != "LATE_MATCHED" {
		t.Fatalf("late intent = %+v, %v", got, err)
	}
	var count int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE payment_intent_id=$1 AND type='payment_intent.late_matched'`, intent.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("late outbox count = %d", count)
	}
}

func TestIngestBankMessageDoesNotMatchAfterGrace(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000",
		InboundDomain: "in.example.com", IntentTTLSeconds: 1800, GraceWindowSeconds: int64Pointer(3600),
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "too-late", 100000, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `
		UPDATE payment_intents
		SET created_at=now()-interval '3 hours', expires_at=now()-interval '2 hours', grace_until=now()-interval '1 hour'
		WHERE id=$1`, intent.ID); err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	result, err := store.IngestBankMessage(ctx, testBankMessage(tenant.ID, "<after-grace@example.com>", intent.ExpectedAmountCents, time.Now()))
	if err != nil || result.Status != "UNMATCHED" {
		t.Fatalf("after-grace ingest = %+v, %v", result, err)
	}
	got, _, err := store.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || got.Status != "EXPIRED" {
		t.Fatalf("after-grace intent = %+v, %v", got, err)
	}
}

func TestIngestBankMessageDeduplicatesByMessageIDAndBody(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "order", 100000, time.Hour); err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	first := testBankMessage(tenant.ID, "<bank-1@example.com>", 100001, time.Now())
	if _, err := store.IngestBankMessage(ctx, first); err != nil {
		t.Fatal(err)
	}
	duplicateID := first
	duplicateID.Raw = []byte("different wrapper")
	result, err := store.IngestBankMessage(ctx, duplicateID)
	if err != nil || !result.Duplicate {
		t.Fatalf("duplicate message ID = %+v, %v", result, err)
	}

	duplicateBody := first
	duplicateBody.MessageID = "<bank-2@example.com>"
	duplicateBody.Payment.MessageID = duplicateBody.MessageID
	result, err = store.IngestBankMessage(ctx, duplicateBody)
	if err != nil || !result.Duplicate {
		t.Fatalf("duplicate body = %+v, %v", result, err)
	}

	var inboundCount, outboxCount int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&inboundCount); err != nil {
		t.Fatal(err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE tenant_id=$1`, tenant.ID).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if inboundCount != 1 || outboxCount != 1 {
		t.Fatalf("counts = inbound %d, outbox %d", inboundCount, outboxCount)
	}
}

func TestIngestBankMessageReviewsAmountMismatchAndLeavesStaleMailUnmatched(t *testing.T) {
	for _, tt := range []struct {
		name       string
		amount     int64
		date       func() time.Time
		wantStatus string
		wantReview bool
	}{
		{"no amount match", 99999, func() time.Time { return time.Now() }, "REVIEW", true},
		{"stale date", 100001, func() time.Time { return time.Now().Add(-2 * time.Hour) }, "UNMATCHED", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := newTestStore(t)
			ctx := context.Background()
			tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
			if err != nil {
				t.Fatal(err)
			}
			intent, err := store.CreatePaymentIntent(ctx, tenant.ID, "order", 100000, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			verifyTestAccount(t, store, tenant.ID)
			result, err := store.IngestBankMessage(ctx, testBankMessage(tenant.ID, "<bank-1@example.com>", tt.amount, tt.date()))
			if err != nil || result.Status != tt.wantStatus || result.PaymentIntentID != "" {
				t.Fatalf("IngestBankMessage() = %+v, %v, want status %s", result, err, tt.wantStatus)
			}
			got, _, err := store.GetPaymentIntent(ctx, tenant.ID, intent.ID)
			if err != nil || got.Status != "PENDING" || got.ReviewRequired != tt.wantReview {
				t.Fatalf("intent status = %+v, %v", got, err)
			}
		})
	}
}

func TestIngestBankMessageConcurrentDuplicatesCreateSingleEvent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreatePaymentIntent(ctx, tenant.ID, "order", 100000, time.Hour); err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, store, tenant.ID)
	input := testBankMessage(tenant.ID, "<bank-race@example.com>", 100001, time.Now())

	var wg sync.WaitGroup
	results := make(chan IngestResult, 2)
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := store.IngestBankMessage(ctx, input)
			results <- result
			errs <- err
		}()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ingest error = %v", err)
		}
	}
	matched, duplicates := 0, 0
	for result := range results {
		if result.Duplicate {
			duplicates++
		}
		if result.Status == "MATCHED" && !result.Duplicate {
			matched++
		}
	}
	if matched != 1 || duplicates != 1 {
		t.Fatalf("concurrent results: matched=%d duplicates=%d", matched, duplicates)
	}
	var inboundCount, outboxCount int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&inboundCount); err != nil {
		t.Fatal(err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE tenant_id=$1`, tenant.ID).Scan(&outboxCount); err != nil {
		t.Fatal(err)
	}
	if inboundCount != 1 || outboxCount != 1 {
		t.Fatalf("concurrent counts = inbound %d, outbox %d", inboundCount, outboxCount)
	}
	var paidCount int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM payment_intents WHERE tenant_id=$1 AND status='PAID'`, tenant.ID).Scan(&paidCount); err != nil {
		t.Fatal(err)
	}
	if paidCount != 1 {
		t.Fatalf("paid intent count = %d, want 1", paidCount)
	}
}

func TestIngestBankMessageRejectsForeignRegisteredAccount(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "1111", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	input := testBankMessage(tenant.ID, "<foreign-account@example.com>", 100001, time.Now())
	input.Payment.AccountSuffix = "9999"
	input.Payment.AccountKey = "3000000000"
	result, err := store.IngestBankMessage(ctx, input)
	if err != nil || result.Status != "REJECTED_FOREIGN_ACCOUNT" {
		t.Fatalf("IngestBankMessage() = %+v, %v", result, err)
	}
}

func TestRecordReviewPersistsPhase0Outcome(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "1111", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("ignored body"))
	review := ReviewMessage{
		TenantID:       tenant.ID,
		Source:         "bancolombia",
		MessageID:      "<ignored@example.com>",
		BodyHash:       hash,
		Status:         "IGNORED",
		Reason:         "not a received transfer",
		PayerName:      "PAGADOR",
		AccountKey:     "@ejemplo",
		Classification: "IGNORED",
		ParserVersion:  "bancolombia/recibida-llave/v1",
		Raw:            []byte("ignored raw"),
	}
	if err := store.RecordReview(ctx, review); err != nil {
		t.Fatal(err)
	}
	messages, err := store.ListInboundMessages(ctx, tenant.ID, "IGNORED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("ListInboundMessages() = %+v, %v", messages, err)
	}
	got := messages[0]
	if got.Status != "IGNORED" || got.Classification != "IGNORED" || got.ParserVersion != "bancolombia/recibida-llave/v1" || got.AccountKey != "@ejemplo" || got.PayerName != "PAGADOR" {
		t.Fatalf("stored review = %+v", got)
	}
}

func TestRecordReviewDeduplicates(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("untrusted body"))
	review := ReviewMessage{
		TenantID:    tenant.ID,
		Source:      "bancolombia",
		MessageID:   "<review-1@example.com>",
		BodyHash:    hash,
		FromAddress: "alertasynotificaciones@notificacionesbancolombia.com",
		Reason:      "dkim verification failed",
		Raw:         []byte("untrusted raw message"),
	}
	if err := store.RecordReview(ctx, review); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordReview(ctx, review); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("review count = %d, want 1", count)
	}
}

func TestRecordReviewEnforcesTenantStorageQuota(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenant, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("quota review"))
	review := ReviewMessage{TenantID: tenant.ID, Source: "bancolombia", BodyHash: hash, Reason: "review", Raw: []byte("quota review")}
	if _, err := store.pool.Exec(ctx, `UPDATE tenants SET review_storage_bytes=$2 WHERE id=$1`, tenant.ID, MaxReviewStorageBytes-int64(len(review.Raw))+1); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordReview(ctx, review); !errors.Is(err, ErrReviewQuotaExceeded) {
		t.Fatalf("RecordReview() error = %v, want ErrReviewQuotaExceeded", err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE tenants SET review_storage_bytes=0 WHERE id=$1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordReview(ctx, review); err != nil {
		t.Fatalf("RecordReview() after reset error = %v", err)
	}
	var stored int64
	if err := store.pool.QueryRow(ctx, `SELECT review_storage_bytes FROM tenants WHERE id=$1`, tenant.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != int64(len(review.Raw)) {
		t.Fatalf("review_storage_bytes = %d, want %d", stored, len(review.Raw))
	}
}

func TestGmailConfirmationIsTenantScopedAndExpires(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenantA, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tenantB, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "b@example.com", AccountSuffix: "9876", AccountKey: "@ejemplo9876", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := store.SaveGmailConfirmation(ctx, tenantA.ID, "12345678", now); err != nil {
		t.Fatal(err)
	}
	code, ok, err := store.LatestGmailConfirmation(ctx, tenantA.ID, now.Add(14*time.Minute))
	if err != nil || !ok || code != "12345678" {
		t.Fatalf("LatestGmailConfirmation() = %q, %v, %v", code, ok, err)
	}
	if _, ok, err := store.LatestGmailConfirmation(ctx, tenantB.ID, now); err != nil || ok {
		t.Fatalf("other tenant confirmation = %v, %v", ok, err)
	}
	if _, ok, err := store.LatestGmailConfirmation(ctx, tenantA.ID, now.Add(16*time.Minute)); err != nil || ok {
		t.Fatalf("expired confirmation = %v, %v", ok, err)
	}
}

func TestInboundQueriesAreTenantScoped(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenantA, _ := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	tenantB, _ := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "b@example.com", AccountSuffix: "9876", AccountKey: "@ejemplo9876", InboundDomain: "in.example.com"})
	for _, tenantID := range []string{tenantA.ID, tenantB.ID} {
		hash := sha256.Sum256([]byte(tenantID))
		if err := store.RecordReview(ctx, ReviewMessage{TenantID: tenantID, Source: "bancolombia", BodyHash: hash, Reason: "review", Raw: []byte(tenantID)}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := store.ListInboundMessages(ctx, tenantA.ID, "REVIEW", 10, 0)
	if err != nil || len(list) != 1 || list[0].TenantID != tenantA.ID {
		t.Fatalf("ListInboundMessages() = %+v, %v", list, err)
	}
	if _, ok, err := store.GetInboundMessage(ctx, tenantB.ID, list[0].ID); err != nil || ok {
		t.Fatalf("cross-tenant GetInboundMessage() = %v, %v", ok, err)
	}
}

func TestTenantByID(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	created, err := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	tenant, ok, err := store.TenantByID(ctx, created.ID)
	if err != nil || !ok || tenant.RegisteredEmail != "a@example.com" {
		t.Fatalf("TenantByID() = %+v, %v, %v", tenant, ok, err)
	}
	if _, ok, err := store.TenantByID(ctx, "00000000-0000-0000-0000-000000000000"); err != nil || ok {
		t.Fatalf("unknown TenantByID() = %v, %v", ok, err)
	}
}

func TestGetPaymentIntentIsTenantScoped(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	tenantA, _ := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "a@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com"})
	tenantB, _ := store.CreateTenant(ctx, NewTenant{RegisteredEmail: "b@example.com", AccountSuffix: "9876", AccountKey: "@ejemplo9876", InboundDomain: "in.example.com"})
	intent, err := store.CreatePaymentIntent(ctx, tenantA.ID, "order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := store.GetPaymentIntent(ctx, tenantB.ID, intent.ID); err != nil || ok {
		t.Fatalf("cross-tenant GetPaymentIntent() = %v, %v", ok, err)
	}
	list, err := store.ListPaymentIntents(ctx, tenantB.ID, 10, 0)
	if err != nil || len(list) != 0 {
		t.Fatalf("cross-tenant ListPaymentIntents() = %+v, %v", list, err)
	}
}
