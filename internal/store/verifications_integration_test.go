package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

func TestCreateVerificationMatchesAuthenticTransferAndPersistsOnlyHashes(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, transferID := newVerificationFixture(t, repo, "verified", 100001, "Juan García", now.Add(-time.Minute))
	hashes := domain.ReceiptHashes{SHA256: sha256.Sum256([]byte("receipt image")), DHash: 0x000000000000003f}

	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID,
		AmountCents:     100001,
		PayerName:       "GARCIA, JUAN",
		TransferAt:      now.Add(-time.Minute),
		Receipt:         &hashes,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil {
		t.Fatalf("CreateVerification() error = %v", err)
	}
	if got.Status != domain.VerificationVerified || got.MatchedTransferID != transferID || got.ID == "" || got.CreatedAt.IsZero() {
		t.Fatalf("CreateVerification() = %+v", got)
	}
	if got.CreatedAt.Location() != time.UTC {
		t.Fatalf("CreatedAt location = %v, want UTC", got.CreatedAt.Location())
	}

	var status string
	var review bool
	var reason string
	var storedHash []byte
	var storedDHash []byte
	if err := repo.pool.QueryRow(ctx, `
		SELECT v.status, v.review_required, v.reason, r.sha256, r.dhash
		FROM verification_requests v
		JOIN receipt_hashes r ON r.verification_request_id=v.id
		WHERE v.id=$1`, got.ID).Scan(&status, &review, &reason, &storedHash, &storedDHash); err != nil {
		t.Fatal(err)
	}
	if status != "VERIFIED" || review || reason != "" || string(storedHash) != string(hashes.SHA256[:]) || len(storedDHash) != 8 {
		t.Fatalf("stored verification = status %q review %t reason %q hash %x dhash %x", status, review, reason, storedHash, storedDHash)
	}
	if binary.BigEndian.Uint64(storedDHash) != hashes.DHash {
		t.Fatalf("stored dHash = %016x, want %016x", binary.BigEndian.Uint64(storedDHash), hashes.DHash)
	}

	intent, ok, err := repo.GetPaymentIntent(ctx, tenantID, intentID)
	if err != nil || !ok || intent.Status != "PENDING" {
		t.Fatalf("verification changed payment intent: %+v, %v, %v", intent, ok, err)
	}
	message, ok, err := repo.GetInboundMessage(ctx, tenantID, transferID)
	if err != nil || !ok || message.Status != "UNMATCHED" {
		t.Fatalf("verification changed inbound reconciliation: %+v, %v, %v", message, ok, err)
	}

	retry, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 100001, PayerName: "Juan Garcia", TransferAt: now.Add(-time.Minute),
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || retry.Status != domain.VerificationAlreadyUsed {
		t.Fatalf("retry = %+v, %v, want ALREADY_USED", retry, err)
	}
}

func TestCreateVerificationAcceptsMixedCaseSignedHeadersFromIngestedEvidence(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "tenant@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	input := testBankMessage(tenant.ID, "<mixed-case-headers@example.com>", 950001, now)
	input.SignedHeaders = []string{"From", "To", "Date", "Message-ID"}
	input.Payment.PayerName = "Juan Garcia"
	result, err := repo.IngestBankMessage(ctx, input)
	if err != nil || result.Status != "UNMATCHED" {
		t.Fatalf("IngestBankMessage() = %+v, %v", result, err)
	}

	var transferID string
	var storedHeaders []string
	if err := repo.pool.QueryRow(ctx, `
		SELECT id::text, signed_headers FROM inbound_messages
		WHERE tenant_id=$1 AND message_id=$2`, tenant.ID, input.MessageID).Scan(&transferID, &storedHeaders); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(storedHeaders, input.SignedHeaders) {
		t.Fatalf("stored signed headers = %v, want preserved casing %v", storedHeaders, input.SignedHeaders)
	}

	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "mixed-case-headers", 950000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	setVerificationOrderCreatedAt(t, repo, tenant.ID, intent.ID, now)
	got, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
		PaymentIntentID: intent.ID, AmountCents: 950001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || got.Status != domain.VerificationVerified || got.MatchedTransferID != transferID {
		t.Fatalf("mixed-case signed header verification = %+v, %v, want VERIFIED transfer %s", got, err, transferID)
	}
}

func TestCreateVerificationReturnsPendingThenNotFoundWithoutAuthenticTransfer(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID := newVerificationOrder(t, repo, "waiting", 200001)
	policy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}

	pending, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 200001, PayerName: "Juan Garcia", TransferAt: now.Add(-time.Minute),
	}, policy)
	if err != nil || pending.Status != domain.VerificationPending {
		t.Fatalf("pending = %+v, %v", pending, err)
	}
	notFound, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 200001, PayerName: "Juan Garcia", TransferAt: now.Add(-16 * time.Minute),
	}, policy)
	if err != nil || notFound.Status != domain.VerificationNotFound {
		t.Fatalf("not found = %+v, %v", notFound, err)
	}
}

func TestCreateVerificationExpiresIntentBeforeMatching(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, _ := newVerificationFixture(t, repo, "expired", 250001, "Juan Garcia", now)
	if _, err := repo.pool.Exec(ctx, `
		UPDATE payment_intents
		SET created_at=now()-interval '2 hours', expires_at=now()-interval '1 hour', grace_until=now()-interval '30 minutes'
		WHERE tenant_id=$1 AND id=$2`, tenantID, intentID); err != nil {
		t.Fatal(err)
	}

	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 250001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || got.Status != domain.VerificationNotFound {
		t.Fatalf("expired intent verification = %+v, %v, want NOT_FOUND", got, err)
	}
}

func TestCreateVerificationReportsMismatchFields(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, _ := newVerificationFixture(t, repo, "mismatch", 300001, "Otra Persona", now.Add(-16*time.Minute))
	policy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}

	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 300001, PayerName: "Juan Garcia", TransferAt: now,
	}, policy)
	want := []domain.VerificationMismatchField{domain.VerificationMismatchTransferTime, domain.VerificationMismatchPayerName}
	if err != nil || got.Status != domain.VerificationMismatch || !reflect.DeepEqual(got.MismatchFields, want) {
		t.Fatalf("mismatch = %+v, %v, want fields %v", got, err, want)
	}

	got, err = repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 300002, PayerName: "Juan Garcia", TransferAt: now,
	}, policy)
	if err != nil || got.Status != domain.VerificationMismatch || !reflect.DeepEqual(got.MismatchFields, []domain.VerificationMismatchField{domain.VerificationMismatchAmount}) {
		t.Fatalf("amount mismatch = %+v, %v", got, err)
	}
	if got.Risk == nil || got.Risk.Score != 30 || len(got.Risk.TriggeredRules) != 1 || got.Risk.TriggeredRules[0].RuleID != domain.RiskRuleAmountMismatch {
		t.Fatalf("amount mismatch risk = %+v", got.Risk)
	}
}

func TestCreateVerificationReturnsAlreadyUsedForTransferLinkedToAnotherOrder(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, transferID := newVerificationFixture(t, repo, "used", 400001, "Juan Garcia", now)
	otherIntent, err := repo.CreatePaymentIntent(ctx, tenantID, "other-order", 500000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `
		UPDATE inbound_messages SET status='MATCHED', matched_payment_intent_id=$2
		WHERE id=$1 AND tenant_id=$3`, transferID, otherIntent.ID, tenantID); err != nil {
		t.Fatal(err)
	}

	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 400001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || got.Status != domain.VerificationAlreadyUsed || got.MatchedTransferID != transferID {
		t.Fatalf("already used = %+v, %v", got, err)
	}
}

func TestCreateVerificationDetectsExactAndPerceptualReceiptReuseOnlyWithinTenant(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	policy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}
	now := time.Now().UTC()
	exact := domain.ReceiptHashes{SHA256: sha256.Sum256([]byte("same receipt")), DHash: 0}
	near := domain.ReceiptHashes{SHA256: sha256.Sum256([]byte("near receipt")), DHash: 0x3f}
	tooFar := domain.ReceiptHashes{SHA256: sha256.Sum256([]byte("different receipt")), DHash: 0xaaaaaaaaaaaaaaaa}

	tenantID, intentID, _ := newVerificationFixture(t, repo, "reuse-a1", 600001, "Juan Garcia", now)
	first, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 600001, PayerName: "Juan Garcia", TransferAt: now, Receipt: &exact,
	}, policy)
	if err != nil || first.Status != domain.VerificationVerified || first.ReviewRequired {
		t.Fatalf("first receipt = %+v, %v", first, err)
	}

	expireVerificationOrder(t, repo, tenantID, intentID)
	transferAt := time.Now().UTC()
	ingestUnmatchedVerificationTransfer(t, repo, tenantID, "reuse-a2", 600001, transferAt, "Juan Garcia")
	intent, err := repo.CreatePaymentIntent(ctx, tenantID, "reuse-a2", 600000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	intentID = intent.ID
	setVerificationOrderCreatedAt(t, repo, tenantID, intentID, transferAt)
	reused, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 600001, PayerName: "Juan Garcia", TransferAt: transferAt, Receipt: &exact,
	}, policy)
	if err != nil || reused.Status != domain.VerificationVerified || !reused.ReviewRequired || reused.Reason != domain.VerificationReasonReceiptReused {
		t.Fatalf("exact reuse = %+v, %v", reused, err)
	}
	if reused.Risk == nil || reused.Risk.Score != 35 || len(reused.Risk.TriggeredRules) != 1 || reused.Risk.TriggeredRules[0].RuleID != domain.RiskRuleReceiptReused {
		t.Fatalf("exact reuse risk = %+v", reused.Risk)
	}

	expireVerificationOrder(t, repo, tenantID, intentID)
	transferAt = time.Now().UTC()
	ingestUnmatchedVerificationTransfer(t, repo, tenantID, "reuse-a3", 600001, transferAt, "Juan Garcia")
	intent, err = repo.CreatePaymentIntent(ctx, tenantID, "reuse-a3", 600000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	intentID = intent.ID
	setVerificationOrderCreatedAt(t, repo, tenantID, intentID, transferAt)
	reused, err = repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 600001, PayerName: "Juan Garcia", TransferAt: transferAt, Receipt: &near,
	}, policy)
	if err != nil || !reused.ReviewRequired || reused.Reason != domain.VerificationReasonReceiptReused {
		t.Fatalf("perceptual reuse = %+v, %v", reused, err)
	}

	expireVerificationOrder(t, repo, tenantID, intentID)
	transferAt = time.Now().UTC()
	ingestUnmatchedVerificationTransfer(t, repo, tenantID, "reuse-a4", 600001, transferAt, "Juan Garcia")
	intent, err = repo.CreatePaymentIntent(ctx, tenantID, "reuse-a4", 600000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	intentID = intent.ID
	setVerificationOrderCreatedAt(t, repo, tenantID, intentID, transferAt)
	distinct, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 600001, PayerName: "Juan Garcia", TransferAt: transferAt, Receipt: &tooFar,
	}, policy)
	if err != nil || distinct.ReviewRequired {
		t.Fatalf("distance above threshold = %+v, %v", distinct, err)
	}

	otherTenant, otherIntent, _ := newVerificationFixture(t, repo, "reuse-b", 700001, "Juan Garcia", time.Now().UTC())
	other, err := repo.CreateVerification(ctx, otherTenant, domain.VerificationRequest{
		PaymentIntentID: otherIntent, AmountCents: 700001, PayerName: "Juan Garcia", TransferAt: time.Now().UTC(), Receipt: &exact,
	}, policy)
	if err != nil || other.ReviewRequired {
		t.Fatalf("cross-tenant receipt = %+v, %v", other, err)
	}
}

func TestCreateVerificationDoesNotTreatUnauthenticatedReviewAsTransferEvidence(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenantID, intentID := newVerificationOrder(t, repo, "untrusted", 800001)
	now := time.Now().UTC()
	bodyHash := sha256.Sum256([]byte("untrusted review"))
	if err := repo.RecordReview(ctx, ReviewMessage{
		TenantID: tenantID, Source: "bancolombia", MessageID: "<untrusted@example.com>",
		BodyHash: bodyHash, DKIMDomain: "notificacionesbancolombia.com", SignedHeaders: []string{"from", "to", "date", "message-id"},
		PayerName: "Juan Garcia", Classification: string(domain.ReceivedTransfer), Status: "REJECTED_AUTH",
		Reason: "not authenticated", Raw: []byte("untrusted raw email"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `
		UPDATE inbound_messages SET amount_cents=800001, message_date=$2
		WHERE tenant_id=$1 AND message_id='<untrusted@example.com>'`, tenantID, now); err != nil {
		t.Fatal(err)
	}

	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 800001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || got.Status != domain.VerificationPending {
		t.Fatalf("unauthenticated evidence = %+v, %v, want PENDING", got, err)
	}
}

func TestCreateVerificationSerializesConcurrentUseOfOneTransfer(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, _ := newVerificationFixture(t, repo, "concurrent", 900001, "Juan Garcia", now)
	request := domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 900001, PayerName: "Juan Garcia", TransferAt: now,
	}
	policy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}

	start := make(chan struct{})
	results := make(chan domain.VerificationResult, 2)
	errorsCh := make(chan error, 2)
	var workers sync.WaitGroup
	for i := 0; i < 2; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			result, err := repo.CreateVerification(ctx, tenantID, request, policy)
			results <- result
			errorsCh <- err
		}()
	}
	close(start)
	workers.Wait()
	close(results)
	close(errorsCh)
	for err := range errorsCh {
		if err != nil {
			t.Fatalf("concurrent CreateVerification() error = %v", err)
		}
	}
	statuses := map[domain.VerificationStatus]int{}
	for result := range results {
		statuses[result.Status]++
	}
	if statuses[domain.VerificationVerified] != 1 || statuses[domain.VerificationAlreadyUsed] != 1 {
		t.Fatalf("concurrent statuses = %v, want one VERIFIED and one ALREADY_USED", statuses)
	}
}

func TestCreateVerificationRejectsInvalidInputAndMissingOrder(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenantID, intentID := newVerificationOrder(t, repo, "invalid", 1000001)
	policy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}
	valid := domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 1000001, PayerName: "Juan Garcia", TransferAt: time.Now().UTC(),
	}
	for _, mutate := range []func(*domain.VerificationRequest){
		func(request *domain.VerificationRequest) { request.PaymentIntentID = "" },
		func(request *domain.VerificationRequest) { request.AmountCents = 0 },
		func(request *domain.VerificationRequest) { request.PayerName = " !!! " },
		func(request *domain.VerificationRequest) { request.TransferAt = time.Time{} },
	} {
		request := valid
		mutate(&request)
		if _, err := repo.CreateVerification(ctx, tenantID, request, policy); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("invalid request %+v error = %v", request, err)
		}
	}
	if _, err := repo.CreateVerification(ctx, tenantID, valid, domain.VerificationPolicy{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid policy error = %v", err)
	}
	valid.PaymentIntentID = "99999999-9999-4999-8999-999999999999"
	if _, err := repo.CreateVerification(ctx, tenantID, valid, policy); !errors.Is(err, ErrPaymentIntentNotFound) {
		t.Fatalf("missing order error = %v", err)
	}
}

func TestVerificationTablesEnforceTenantRLS(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	attacker := seedRLSTenant(t, admin, "verification-attacker")
	victim := seedRLSTenant(t, admin, "verification-victim")
	attackerRequest, attackerReceipt := seedVerificationRLSRows(t, admin, attacker)
	victimRequest, victimReceipt := seedVerificationRLSRows(t, admin, victim)

	var enabled, forced int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE relrowsecurity), count(*) FILTER (WHERE relforcerowsecurity)
		FROM pg_class
		WHERE relnamespace='public'::regnamespace
		  AND relname=ANY(ARRAY['verification_requests', 'receipt_hashes'])`).Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if enabled != 2 || forced != 2 {
		t.Fatalf("verification RLS enabled/forced = %d/%d, want 2/2", enabled, forced)
	}

	role := openRLSRolePool(t, admin)
	for _, table := range []string{"verification_requests", "receipt_hashes"} {
		var count int
		if err := role.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s without tenant context = %d, %v", table, count, err)
		}
	}
	tx, err := role.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, attacker.tenantID); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]string{"verification_requests": attackerRequest, "receipt_hashes": attackerReceipt} {
		ids, err := queryUnfilteredIDs(ctx, tx, table)
		if err != nil || len(ids) != 1 || ids[0] != want {
			t.Fatalf("%s visible IDs = %v, %v, want only %s", table, ids, err, want)
		}
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO verification_requests
			(tenant_id, payment_intent_id, amount_cents, payer_name_hash, transfer_at, status)
		VALUES ($1, $2, 100001, decode(repeat('00', 32), 'hex'), now(), 'PENDING')`, victim.tenantID, victim.intentID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("cross-tenant verification insert error = %v, want RLS permission denied", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	var victimStatus, storedVictimReceipt string
	if err := admin.QueryRow(ctx, `SELECT status FROM verification_requests WHERE id=$1`, victimRequest).Scan(&victimStatus); err != nil || victimStatus != "PENDING" {
		t.Fatalf("victim verification changed: status %q, %v", victimStatus, err)
	}
	if err := admin.QueryRow(ctx, `SELECT id::text FROM receipt_hashes WHERE id=$1`, victimReceipt).Scan(&storedVictimReceipt); err != nil || storedVictimReceipt != victimReceipt {
		t.Fatalf("victim receipt changed: id %q, %v", storedVictimReceipt, err)
	}
}

func TestVerificationSchemaHasNoReceiptImageOrOCRColumns(t *testing.T) {
	repo := newTestStore(t)
	rows, err := repo.pool.Query(context.Background(), `
		SELECT table_name, column_name, data_type
		FROM information_schema.columns
		WHERE table_schema=current_schema()
		  AND table_name IN ('verification_requests', 'receipt_hashes')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var table, column, dataType string
		if err := rows.Scan(&table, &column, &dataType); err != nil {
			t.Fatal(err)
		}
		seen[table+"."+column] = true
		lower := strings.ToLower(column)
		if strings.Contains(lower, "image") || strings.Contains(lower, "raw") || strings.Contains(lower, "ocr") {
			t.Fatalf("verification schema stores forbidden receipt content in %s.%s", table, column)
		}
		if dataType == "bytea" && table == "verification_requests" && column != "payer_name_hash" {
			t.Fatalf("unexpected bytea content in %s.%s", table, column)
		}
		if dataType == "bytea" && table == "receipt_hashes" && column != "sha256" && column != "dhash" {
			t.Fatalf("unexpected bytea content in %s.%s", table, column)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{"verification_requests.payer_name_hash", "receipt_hashes.sha256", "receipt_hashes.dhash"} {
		if !seen[required] {
			t.Fatalf("missing verification hash column %s", required)
		}
	}
}

func seedVerificationRLSRows(t *testing.T, pool *pgxpool.Pool, fixture rlsFixture) (string, string) {
	t.Helper()
	ctx := context.Background()
	var requestID, receiptID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO verification_requests
			(tenant_id, payment_intent_id, amount_cents, payer_name_hash, transfer_at, status)
		VALUES ($1, $2, 100001, decode(repeat('00', 32), 'hex'), now(), 'PENDING')
		RETURNING id`, fixture.tenantID, fixture.intentID).Scan(&requestID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `
		INSERT INTO receipt_hashes
			(tenant_id, verification_request_id, payment_intent_id, sha256, dhash)
		VALUES ($1, $2, $3, decode(repeat('11', 32), 'hex'), decode(repeat('00', 8), 'hex'))
		RETURNING id`, fixture.tenantID, requestID, fixture.intentID).Scan(&receiptID); err != nil {
		t.Fatal(err)
	}
	return requestID, receiptID
}

func newVerificationFixture(t *testing.T, repo *Store, label string, amount int64, payer string, at time.Time) (string, string, string) {
	t.Helper()
	ctx := context.Background()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: label + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	ingestUnmatchedVerificationTransfer(t, repo, tenant.ID, label, amount, at, payer)
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, label, amount-1, time.Hour)
	if err != nil {
		t.Fatalf("create verification intent: %v", err)
	}
	setVerificationOrderCreatedAt(t, repo, tenant.ID, intent.ID, at)
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "UNMATCHED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("unmatched messages = %+v, %v", messages, err)
	}
	return tenant.ID, intent.ID, messages[0].ID
}

func newVerificationOrder(t *testing.T, repo *Store, label string, amount int64) (string, string) {
	t.Helper()
	tenant, err := repo.CreateTenant(context.Background(), NewTenant{
		RegisteredEmail: label + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	intent, err := repo.CreatePaymentIntent(context.Background(), tenant.ID, label, amount-1, time.Hour)
	if err != nil {
		t.Fatalf("CreatePaymentIntent() error = %v", err)
	}
	return tenant.ID, intent.ID
}

func ingestUnmatchedVerificationTransfer(t *testing.T, repo *Store, tenantID, label string, amount int64, at time.Time, payer string) {
	t.Helper()
	body := []byte(fmt.Sprintf("transfer %s amount %d at %s", label, amount, at.Format(time.RFC3339Nano)))
	result, err := repo.IngestBankMessage(context.Background(), BankMessage{
		TenantID: tenantID, Source: "bancolombia", ParserVersion: "bancolombia/recibida-llave/v1",
		MessageID: "<" + label + "@example.com>", DKIMDomain: "notificacionesbancolombia.com",
		BodyHash: sha256.Sum256(body), SignedHeaders: []string{"from", "to", "date", "message-id"},
		FromAddress: "alertasynotificaciones@notificacionesbancolombia.com", ToAddresses: []string{label + "@example.com"},
		Payment: domain.ParsedTransfer{
			PayerName: payer, AmountCents: amount, AccountSuffix: "4321", AccountKey: "3000000000",
			Date: at, MessageID: "<" + label + "@example.com>", NormalizedBody: body, Classification: domain.ReceivedTransfer,
		},
		Raw: append([]byte("From: bank\r\nTo: tenant@example.com\r\n\r\n"), body...),
	})
	if err != nil || result.Status != "UNMATCHED" {
		t.Fatalf("IngestBankMessage() = %+v, %v", result, err)
	}
}

func setVerificationOrderCreatedAt(t *testing.T, repo *Store, tenantID, intentID string, at time.Time) {
	t.Helper()
	if _, err := repo.pool.Exec(context.Background(), `
		UPDATE payment_intents SET created_at=$3 WHERE tenant_id=$1 AND id=$2`, tenantID, intentID, at.Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
}

func expireVerificationOrder(t *testing.T, repo *Store, tenantID, intentID string) {
	t.Helper()
	if _, err := repo.pool.Exec(context.Background(), `UPDATE payment_intents SET status='EXPIRED' WHERE tenant_id=$1 AND id=$2`, tenantID, intentID); err != nil {
		t.Fatal(err)
	}
}
