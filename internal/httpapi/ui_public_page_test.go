package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func TestPublicPaymentPageBrandingConceptNoIndexAndCopy(t *testing.T) {
	fake := newFakeStore()
	const tenantID = "11111111-1111-4111-8111-111111111111"
	token := "branding-token"
	fake.tenants["key-a"] = store.Tenant{ID: tenantID, Status: domain.TenantActive, RegisteredEmail: "a@example.com", BusinessName: "Tienda Doña Ana"}
	fake.branding[tenantID] = domain.TenantBranding{TenantID: tenantID, LogoContentType: "image/png", LogoData: []byte{0x89, 0x50, 0x4e, 0x47}}
	pp := domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: tenantID,
			ExpectedAmountCents: 50037, Status: "PAID", CreatedAt: time.Now().Add(-time.Hour),
			ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	fake.publicPayments[token] = pp
	fake.intents[pp.Intent.ID] = domain.PaymentIntent{ID: pp.Intent.ID, TenantID: tenantID, Concept: "Camisa talla M"}
	handler := New(fake, "admin-token-1234567890123456789012")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p/"+token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"Tienda Doña Ana",
		"data:image/png;base64,",
		"$500,37",
		"Camisa talla M",
		`data-copy="public-bank-key"`,
		`id="public-bank-key"`,
		`<meta name="robots" content="noindex, nofollow">`,
		"¡Pago confirmado!",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("public page missing %q:\n%s", want, body)
		}
	}
	if robots := rec.Header().Get("X-Robots-Tag"); !strings.Contains(robots, "noindex") {
		t.Fatalf("X-Robots-Tag = %q", robots)
	}
}

func TestPublicPaymentPageDoesNotLeakPayerOrInternalIDs(t *testing.T) {
	fake := newFakeStore()
	const tenantID = "11111111-1111-4111-8111-111111111111"
	const intentID = "33333333-3333-4333-8333-333333333333"
	token := "leak-token"
	pp := domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: intentID, TenantID: tenantID, ExpectedAmountCents: 50037, Status: "PENDING",
			CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
			PayerName: "JUAN SECRETO", CustomerName: "CLIENTE SECRETO", CustomerPhone: "3009999999",
			MatchedMessageID: "mensaje-secreto", ReviewReason: "motivo-secreto",
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	fake.publicPayments[token] = pp
	fake.intents[intentID] = pp.Intent
	handler := New(fake, "admin-token-1234567890123456789012")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p/"+token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, leak := range []string{
		tenantID, intentID, "JUAN SECRETO", "Juan Secreto", "CLIENTE SECRETO", "3009999999",
		"mensaje-secreto", "motivo-secreto", "PayerName", "payer_name",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("public page leaked %q:\n%s", leak, body)
		}
	}
}
