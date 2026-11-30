package domain

import (
	"reflect"
	"testing"
	"time"
)

func TestNormalizePayerNameIgnoresCaseDiacriticsPunctuationAndOrder(t *testing.T) {
	if got := NormalizePayerName("  García,   Juan! "); got != "GARCIA JUAN" {
		t.Fatalf("NormalizePayerName() = %q, want %q", got, "GARCIA JUAN")
	}
	if !PayerNamesCompatible("Juan García", "GARCIA, JUAN") {
		t.Fatal("PayerNamesCompatible() rejected equivalent normalized names")
	}
	if PayerNamesCompatible("Juan García", "Juan Carlos García") {
		t.Fatal("PayerNamesCompatible() accepted a different token set")
	}
}

func TestEvaluateVerificationVerifiesOneUnusedAuthenticTransferAtWindowBoundary(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	intent.CreatedAt = now.Add(-20 * time.Minute)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "GARCIA, JUAN",
		TransferAt:      now.Add(-15 * time.Minute),
	}
	transfers := []AuthenticTransfer{{
		ID: "transfer-1", AmountCents: intent.ExpectedAmountCents,
		PayerName: "Juan García", OccurredAt: request.TransferAt,
	}}

	got := EvaluateVerification(request, intent, transfers, VerificationPolicy{
		TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6,
	}, now)

	if got.Status != VerificationVerified || got.MatchedTransferID != "transfer-1" {
		t.Fatalf("EvaluateVerification() = %+v, want VERIFIED transfer-1", got)
	}
	if got.ReviewRequired || len(got.MismatchFields) != 0 {
		t.Fatalf("unexpected review or mismatch fields: %+v", got)
	}
}

func TestEvaluateVerificationRejectsTransferFromBeforeOrderCreation(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now.Add(-15 * time.Minute),
	}
	transfers := []AuthenticTransfer{{
		ID: "old-transfer", AmountCents: request.AmountCents,
		PayerName: "Juan Garcia", OccurredAt: request.TransferAt,
	}}

	got := EvaluateVerification(request, intent, transfers, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationMismatch || !reflect.DeepEqual(got.MismatchFields, []VerificationMismatchField{VerificationMismatchTransferTime}) {
		t.Fatalf("old transfer = %+v, want transfer_at mismatch", got)
	}
}

func TestEvaluateVerificationReturnsPendingWhileDeclaredTransferWindowIsOpen(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now.Add(-time.Minute),
	}

	got := EvaluateVerification(request, intent, nil, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationPending {
		t.Fatalf("EvaluateVerification() = %+v, want PENDING", got)
	}
}

func TestEvaluateVerificationIgnoresTransfersWithAnotherAmountWhenDecidingPending(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now,
	}
	transfers := []AuthenticTransfer{{ID: "other-amount", AmountCents: request.AmountCents + 1, PayerName: "Juan Garcia", OccurredAt: now}}

	got := EvaluateVerification(request, intent, transfers, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationPending {
		t.Fatalf("EvaluateVerification() = %+v, want PENDING", got)
	}
}

func TestEvaluateVerificationReturnsNotFoundAfterDeclaredTransferWindow(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now.Add(-16 * time.Minute),
	}

	got := EvaluateVerification(request, intent, nil, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationNotFound {
		t.Fatalf("EvaluateVerification() = %+v, want NOT_FOUND", got)
	}
}

func TestEvaluateVerificationReportsAmountTimeAndPayerMismatches(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents + 1,
		PayerName:       "Juan Garcia",
		TransferAt:      now,
	}

	got := EvaluateVerification(request, intent, nil, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationMismatch || !reflect.DeepEqual(got.MismatchFields, []VerificationMismatchField{VerificationMismatchAmount}) {
		t.Fatalf("amount mismatch = %+v", got)
	}

	request.AmountCents = intent.ExpectedAmountCents
	transfers := []AuthenticTransfer{{
		ID: "transfer-1", AmountCents: request.AmountCents,
		PayerName: "Otra Persona", OccurredAt: now.Add(-16 * time.Minute),
	}}
	got = EvaluateVerification(request, intent, transfers, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	want := []VerificationMismatchField{VerificationMismatchTransferTime, VerificationMismatchPayerName}
	if got.Status != VerificationMismatch || !reflect.DeepEqual(got.MismatchFields, want) {
		t.Fatalf("transfer mismatch = %+v, want fields %v", got, want)
	}
}

func TestEvaluateVerificationReturnsAlreadyUsedForConsumedTransfer(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now,
	}
	transfers := []AuthenticTransfer{{
		ID: "transfer-1", AmountCents: request.AmountCents,
		PayerName: "Juan Garcia", OccurredAt: now, Used: true,
	}}

	got := EvaluateVerification(request, intent, transfers, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationAlreadyUsed || got.MatchedTransferID != "transfer-1" {
		t.Fatalf("EvaluateVerification() = %+v, want ALREADY_USED transfer-1", got)
	}
}

func TestEvaluateVerificationDoesNotGuessWhenSeveralTransfersMatch(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now,
	}
	transfers := []AuthenticTransfer{
		{ID: "transfer-1", AmountCents: request.AmountCents, PayerName: "Juan Garcia", OccurredAt: now},
		{ID: "transfer-2", AmountCents: request.AmountCents, PayerName: "Juan Garcia", OccurredAt: now},
	}

	got := EvaluateVerification(request, intent, transfers, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationPending || !got.ReviewRequired || got.Reason != VerificationReasonMultipleMatches {
		t.Fatalf("EvaluateVerification() = %+v, want reviewed PENDING", got)
	}
}

func TestEvaluateVerificationTreatsPaidOrderAsAlreadyUsed(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	intent := verificationIntent(now)
	intent.Status = "PAID"
	request := VerificationRequest{
		PaymentIntentID: intent.ID,
		AmountCents:     intent.ExpectedAmountCents,
		PayerName:       "Juan Garcia",
		TransferAt:      now,
	}

	got := EvaluateVerification(request, intent, nil, VerificationPolicy{TransferWindow: 15 * time.Minute}, now)
	if got.Status != VerificationAlreadyUsed {
		t.Fatalf("EvaluateVerification() = %+v, want ALREADY_USED", got)
	}
}

func verificationIntent(now time.Time) PaymentIntent {
	return PaymentIntent{
		ID: "11111111-1111-4111-8111-111111111111", TenantID: "22222222-2222-4222-8222-222222222222",
		ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: now.Add(-time.Minute),
		ExpiresAt: now.Add(time.Hour), GraceUntil: now.Add(2 * time.Hour),
	}
}
