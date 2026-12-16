package inbound

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"pagos/internal/domain"
	pagosmail "pagos/internal/mail"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

const (
	trustedBankDomain = "notificacionesbancolombia.com"
	trustedBankFrom   = "alertasynotificaciones@notificacionesbancolombia.com"
	registeredEmail   = "tenant@example.com"
)

type fakeRepository struct {
	tenant       store.Tenant
	ingested     []store.BankMessage
	reviews      []store.ReviewMessage
	audit        []domain.AuditEntry
	gmailCode    string
	gmailTenant  string
	ingestErr    error
	ingestResult store.IngestResult
	reviewErr    error
	tenantErr    error
	gmailErr     error
}

func (f *fakeRepository) TenantByID(context.Context, string) (store.Tenant, bool, error) {
	return f.tenant, f.tenant.ID != "", f.tenantErr
}

func (f *fakeRepository) IngestBankMessage(_ context.Context, input store.BankMessage) (store.IngestResult, error) {
	f.ingested = append(f.ingested, input)
	result := f.ingestResult
	if result.Status == "" {
		result.Status = "MATCHED"
	}
	return result, f.ingestErr
}

func (f *fakeRepository) RecordReview(_ context.Context, input store.ReviewMessage) error {
	f.reviews = append(f.reviews, input)
	return f.reviewErr
}

func (f *fakeRepository) SaveGmailConfirmation(_ context.Context, tenantID, code string, _ time.Time) error {
	if f.gmailErr != nil {
		return f.gmailErr
	}
	f.gmailTenant = tenantID
	f.gmailCode = code
	return nil
}

func (f *fakeRepository) AppendAudit(_ context.Context, entry domain.AuditEntry) error {
	f.audit = append(f.audit, entry)
	return nil
}

func signedBank(t *testing.T, to, body string, keys []string) testutil.SignedFixture {
	t.Helper()
	return testutil.SignDKIM(t, trustedBankDomain, trustedBankFrom, to,
		"Sun, 29 Nov 2026 10:00:00 -0500", "<bank-123@example.com>",
		"Movimiento en tu cuenta", body, keys)
}

func TestServiceConfirmsOnlyFullyMatchingAuthenticatedMail(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	repo := phase0Repository()
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 1 || len(repo.reviews) != 0 {
		t.Fatalf("ingested=%d reviews=%d", len(repo.ingested), len(repo.reviews))
	}
	payment := repo.ingested[0].Payment
	if payment.AmountCents != 1200000 || payment.AccountSuffix != "1111" || payment.AccountKey != "3000000000" {
		t.Fatalf("parsed payment = %+v", payment)
	}
}

type fakePaymentNotifier struct {
	events []domain.PaymentMatched
	err    error
}

func (f *fakePaymentNotifier) NotifyPaymentMatched(_ context.Context, in domain.PaymentMatched) error {
	f.events = append(f.events, in)
	return f.err
}

func TestServiceNotifiesMatchedPaymentOnlyOnce(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	repo := phase0Repository()
	repo.ingestResult = store.IngestResult{Status: "LATE_MATCHED", PaymentIntentID: "intent-1"}
	notifier := &fakePaymentNotifier{}
	service := NewService(repo, fixture.LookupTXT)
	service.SetPaymentNotifier(notifier)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(notifier.events) != 1 {
		t.Fatalf("notifications = %+v, want one", notifier.events)
	}
	event := notifier.events[0]
	if event.PaymentIntentID != "intent-1" || event.TenantID != repo.tenant.ID || !event.Late || event.AmountCents != 1200000 {
		t.Fatalf("notification = %+v", event)
	}
	if !event.PaidAt.Equal(repo.ingested[0].Payment.Date) {
		t.Fatalf("notification paid_at = %v, want the bank transfer date %v", event.PaidAt, repo.ingested[0].Payment.Date)
	}

	repo.ingestResult = store.IngestResult{Status: "MATCHED", PaymentIntentID: "intent-1", Duplicate: true}
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("duplicate Ingest() error = %v", err)
	}
	if len(notifier.events) != 1 {
		t.Fatalf("duplicate delivery notified again: %+v", notifier.events)
	}
}

func TestServiceSendsSecurityMismatchesToReview(t *testing.T) {
	tests := []struct {
		name string
		to   string
		body string
		keys []string
	}{
		{"wrong recipient", "attacker@example.com", "Monto: $100.000,00\nCuenta destino: 4321", []string{"from", "to", "date", "message-id"}},
		{"unsigned to", registeredEmail, "Monto: $100.000,00\nCuenta destino: 4321", []string{"from", "date", "message-id"}},
		{"wrong account", registeredEmail, "Monto: $100.000,00\nCuenta destino: 9876", []string{"from", "to", "date", "message-id"}},
		{"unknown template", registeredEmail, "Your payment amount is 100000", []string{"from", "to", "date", "message-id"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := signedBank(t, tt.to, tt.body, tt.keys)
			repo := &fakeRepository{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantActive, RegisteredEmail: registeredEmail, AccountSuffix: "4321"}}
			service := NewService(repo, fixture.LookupTXT)

			if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
				t.Fatalf("Ingest() error = %v", err)
			}
			if len(repo.ingested) != 0 || len(repo.reviews) != 1 {
				t.Fatalf("ingested=%d reviews=%d", len(repo.ingested), len(repo.reviews))
			}
		})
	}
}

func TestServiceRecordsAuthenticatedParserFailuresAsParseFailed(t *testing.T) {
	fixture := signedBank(t, registeredEmail, "Your payment amount is 100000", []string{"from", "to", "date", "message-id"})
	repo := &fakeRepository{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantActive, RegisteredEmail: registeredEmail, AccountSuffix: "4321"}}
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "PARSE_FAILED" {
		t.Fatalf("ingested=%d reviews=%+v", len(repo.ingested), repo.reviews)
	}
}

func TestServiceReviewsModifiedBody(t *testing.T) {
	fixture := signedBank(t, registeredEmail, "Monto: $100.000,00\nCuenta destino: 4321",
		[]string{"from", "to", "date", "message-id"})
	modified := []byte(string(fixture.Raw))
	for i := range modified {
		if modified[i] == '1' {
			modified[i] = '9'
			break
		}
	}
	repo := &fakeRepository{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantActive, RegisteredEmail: registeredEmail, AccountSuffix: "4321"}}
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, modified); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 0 || len(repo.reviews) != 1 {
		t.Fatalf("ingested=%d reviews=%d", len(repo.ingested), len(repo.reviews))
	}
}

func TestServiceLeavesDateWindowMatchingToStore(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	repo := phase0Repository()
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 1 || len(repo.reviews) != 0 {
		t.Fatalf("date-window decision must be transactional in store: ingested=%d reviews=%d", len(repo.ingested), len(repo.reviews))
	}
}

func TestServiceCapturesAuthenticatedGmailConfirmation(t *testing.T) {
	fixture := testutil.SignDKIM(t, "google.com", "forwarding-noreply@google.com", "t_secret@in.example.com",
		"Sun, 29 Nov 2026 10:00:00 -0500", "<gmail-123@google.com>",
		"Gmail Forwarding Confirmation", "Your confirmation code is 12345678.",
		[]string{"from", "to", "date", "message-id"})
	repo := &fakeRepository{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantActive, RegisteredEmail: registeredEmail, AccountSuffix: "4321"}}
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if repo.gmailTenant != repo.tenant.ID || repo.gmailCode != "12345678" || len(repo.reviews) != 0 {
		t.Fatalf("gmail tenant=%q code=%q reviews=%d", repo.gmailTenant, repo.gmailCode, len(repo.reviews))
	}
}

func TestServiceRecordsGmailConfirmationSuspendedDuringSave(t *testing.T) {
	fixture := testutil.SignDKIM(t, "google.com", "forwarding-noreply@google.com", "t_secret@in.example.com",
		"Sun, 29 Nov 2026 10:00:00 -0500", "<gmail-suspended-save@google.com>",
		"Gmail Forwarding Confirmation", "Your confirmation code is 12345678.",
		[]string{"from", "to", "date", "message-id"})
	repo := &fakeRepository{
		tenant:   store.Tenant{ID: "tenant-1", Status: domain.TenantActive, RegisteredEmail: registeredEmail, AccountSuffix: "4321"},
		gmailErr: store.ErrTenantSuspended,
	}
	service := NewService(repo, fixture.LookupTXT)
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if repo.gmailCode != "" || len(repo.reviews) != 1 || repo.reviews[0].Status != "TENANT_SUSPENDED" {
		t.Fatalf("gmail code=%q reviews=%+v", repo.gmailCode, repo.reviews)
	}
}

func TestServiceRetriesAfterTemporaryDKIMFailure(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	calls := 0
	lookup := func(name string) ([]string, error) {
		calls++
		if calls == 1 {
			return nil, &net.DNSError{Err: "temporary DNS failure", IsTemporary: true}
		}
		return fixture.LookupTXT(name)
	}
	repo := phase0Repository()
	service := NewService(repo, lookup)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); !errors.Is(err, pagosmail.ErrTemporaryAuthentication) {
		t.Fatalf("first Ingest() error = %v", err)
	}
	if len(repo.reviews) != 0 {
		t.Fatal("temporary authentication failure was persisted as REVIEW")
	}
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("retry Ingest() error = %v", err)
	}
	if len(repo.ingested) != 1 {
		t.Fatalf("retry ingested %d messages", len(repo.ingested))
	}
}

func TestServiceReviewsForgedGmailConfirmation(t *testing.T) {
	fixture := testutil.SignDKIM(t, "google.com", "attacker@gmail.com", "t_secret@in.example.com",
		"Sun, 29 Nov 2026 10:00:00 -0500", "<gmail-123@google.com>",
		"Gmail Forwarding Confirmation", "12345678",
		[]string{"from", "to", "date", "message-id"})
	repo := &fakeRepository{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantActive, RegisteredEmail: registeredEmail, AccountSuffix: "4321"}}
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if repo.gmailCode != "" || len(repo.reviews) != 1 {
		t.Fatalf("forged Gmail code=%q reviews=%d", repo.gmailCode, len(repo.reviews))
	}
}

func TestServiceReturnsRepositoryFailures(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	want := errors.New("database unavailable")
	repo := phase0Repository()
	repo.ingestErr = want
	service := NewService(repo, fixture.LookupTXT)

	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); !errors.Is(err, want) {
		t.Fatalf("Ingest() error = %v, want %v", err, want)
	}
}

func TestServiceRecordsSuspendedTenantMailWithoutAuthenticationOrReconciliation(t *testing.T) {
	repo := &fakeRepository{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantSuspended}}
	lookups := 0
	service := NewService(repo, func(string) ([]string, error) {
		lookups++
		return nil, errors.New("suspended mail must not authenticate")
	})
	if err := service.Ingest(context.Background(), repo.tenant.ID, []byte("From: bank@example.com\r\n\r\nraw")); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if lookups != 0 || len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "TENANT_SUSPENDED" {
		t.Fatalf("lookups=%d ingested=%d reviews=%+v", lookups, len(repo.ingested), repo.reviews)
	}
}

func TestServiceRejectsMissingTenant(t *testing.T) {
	repo := &fakeRepository{}
	service := NewService(repo, nil)
	if err := service.Ingest(context.Background(), "missing", []byte("raw")); !errors.Is(err, ErrUnknownTenant) {
		t.Fatalf("Ingest() error = %v, want ErrUnknownTenant", err)
	}
}

func TestOriginalToMustContainExactlyRegisteredAddress(t *testing.T) {
	if originalToMatches("Tenant <tenant@example.com>", registeredEmail) != true {
		t.Fatal("display-name address should match")
	}
	if originalToMatches("tenant@example.com, attacker@example.com", registeredEmail) {
		t.Fatal("multiple recipients must not match")
	}
}
