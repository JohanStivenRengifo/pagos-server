package inbound

import (
	"bytes"
	"context"
	"net/mail"
	"testing"
	"time"

	"pagos/internal/domain"
	pagosmail "pagos/internal/mail"
	"pagos/internal/observability"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

const a1Body = "Bancolombia: Johan, recibiste una transferencia de PAGADOR UNO EJEMPLO por $12,000.00 en tu cuenta *1111 conectada a la llave 3000000000 el 25/11/26 a las 22:15. Con llaves es de una y gratis. Dudas al 018000912345."

func phase0Fixture(t *testing.T, body string) testutil.SignedFixture {
	t.Helper()
	html := `<html><body><table role="presentation"><tr><td><b>` + body + `</b></td></tr></table></body></html>`
	return testutil.SignDKIMWithContentType(t, "notificacionesbancolombia.com", "alertasynotificaciones@ayn.notificacionesbancolombia.com", registeredEmail,
		"Wed, 25 Nov 2026 22:15:00 -0500", "<phase0-bank@example.com>", "Bancolombia", html, "text/html; charset=UTF-8",
		[]string{"from", "to", "date", "message-id"})
}

func phase0Repository() *fakeRepository {
	return &fakeRepository{tenant: store.Tenant{
		ID:              "tenant-1",
		Status:          domain.TenantActive,
		RegisteredEmail: registeredEmail,
		AccountSuffix:   "1111",
		EmailProvider:   "GMAIL",
		MailPolicies: []domain.MailSenderPolicy{
			{FromDomain: "ayn.notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"},
		},
		Accounts: []domain.TenantAccount{
			{ID: "account-1", TenantID: "tenant-1", Bank: "BANCOLOMBIA", Last4: "1111", Key: "3000000000", Verified: true},
		},
	}}
}

func TestPhase0ServiceIngestsRegisteredReceivedTransfer(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	signedMessage, err := mail.ReadMessage(bytes.NewReader(fixture.Raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pagosmail.NewBancolombiaRecibidaLlaveV1().Parse(signedMessage); err != nil {
		t.Fatalf("direct parser failed: %v", err)
	}
	repo := phase0Repository()
	service := NewService(repo, fixture.LookupTXT)
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 1 || len(repo.reviews) != 0 {
		t.Fatalf("ingested=%d reviews=%d", len(repo.ingested), len(repo.reviews))
	}
	payment := repo.ingested[0].Payment
	if payment.Classification != domain.ReceivedTransfer || payment.PayerName != "PAGADOR UNO EJEMPLO" || payment.AmountCents != 1200000 || payment.AccountKey != "3000000000" {
		t.Fatalf("parsed payment = %+v", payment)
	}
	want := time.Date(2026, 11, 26, 3, 15, 0, 0, time.UTC)
	if !payment.Date.Equal(want) {
		t.Fatalf("payment date = %v, want %v", payment.Date, want)
	}
}

func TestPhase0ServiceRejectsForeignAccountOrKey(t *testing.T) {
	for _, tt := range []struct {
		name string
		body string
	}{
		{"foreign last4", "Bancolombia: Johan, recibiste una transferencia de PAGADOR UNO EJEMPLO por $12,000.00 en tu cuenta *9999 conectada a la llave 3000000000 el 25/11/26 a las 22:15."},
		{"foreign key", "Bancolombia: Johan, recibiste una transferencia de PAGADOR UNO EJEMPLO por $12,000.00 en tu cuenta *1111 conectada a la llave @OTRA el 25/11/26 a las 22:15."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := phase0Fixture(t, tt.body)
			repo := phase0Repository()
			service := NewService(repo, fixture.LookupTXT)
			if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
				t.Fatalf("Ingest() error = %v", err)
			}
			if len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "REJECTED_FOREIGN_ACCOUNT" {
				t.Fatalf("ingested=%d reviews=%+v", len(repo.ingested), repo.reviews)
			}
		})
	}
}

func TestPhase0ServiceNeverIngestsIgnoredTemplates(t *testing.T) {
	fixture := phase0Fixture(t, "Bancolombia: Transferiste $12,000.00 desde tu cuenta *1111 a la cuenta *2222222222 el 25/11/26 a las 22:35. ¿Dudas? Llamanos al 018000931987.")
	repo := phase0Repository()
	service := NewService(repo, fixture.LookupTXT)
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "IGNORED" {
		t.Fatalf("ingested=%d reviews=%+v", len(repo.ingested), repo.reviews)
	}
}

func TestPhase0ServiceRejectsUnconfiguredSender(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	repo := phase0Repository()
	repo.tenant.MailPolicies = []domain.MailSenderPolicy{{FromDomain: "an.notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"}}
	service := NewService(repo, fixture.LookupTXT)
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "REJECTED_AUTH" {
		t.Fatalf("ingested=%d reviews=%+v", len(repo.ingested), repo.reviews)
	}
}

func TestPhase0ServiceDistinguishesOutlookBodyModification(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	modified := bytes.Replace(fixture.Raw, []byte(a1Body), []byte(a1Body+" modified"), 1)
	repo := phase0Repository()
	repo.tenant.EmailProvider = "OUTLOOK"
	service := NewService(repo, fixture.LookupTXT)
	if err := service.Ingest(context.Background(), repo.tenant.ID, modified); err != nil {
		t.Fatalf("Ingest() error = %v", err)
	}
	if len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "DKIM_BODY_MODIFIED" {
		t.Fatalf("ingested=%d reviews=%+v", len(repo.ingested), repo.reviews)
	}
}

func TestPhase0ServiceFailsClosedWithoutRegisteredKey(t *testing.T) {
	for _, tt := range []struct {
		name     string
		accounts []domain.TenantAccount
	}{
		{"no accounts loaded", nil},
		{"empty registered key", []domain.TenantAccount{{Bank: "BANCOLOMBIA", Last4: "1111", Key: ""}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture := phase0Fixture(t, a1Body)
			repo := phase0Repository()
			repo.tenant.Accounts = tt.accounts
			service := NewService(repo, fixture.LookupTXT)
			if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
				t.Fatal(err)
			}
			if len(repo.ingested) != 0 || len(repo.reviews) != 1 || repo.reviews[0].Status != "REJECTED_FOREIGN_ACCOUNT" {
				t.Fatalf("ingested=%d reviews=%+v", len(repo.ingested), repo.reviews)
			}
		})
	}
}

func TestPhase0ServiceRecordsMailMetrics(t *testing.T) {
	fixture := phase0Fixture(t, a1Body)
	repo := phase0Repository()
	service := NewService(repo, fixture.LookupTXT)
	if err := service.Ingest(context.Background(), repo.tenant.ID, fixture.Raw); err != nil {
		t.Fatal(err)
	}
	snapshot := service.Metrics().Snapshot()
	if snapshot.Totals[observability.OutcomeAccepted] != 1 {
		t.Fatalf("accepted metrics = %+v", snapshot)
	}
	if got := snapshot.ByDomain["notificacionesbancolombia.com"][observability.OutcomeAccepted]; got != 1 {
		t.Fatalf("domain metrics = %+v", snapshot.ByDomain)
	}
}
