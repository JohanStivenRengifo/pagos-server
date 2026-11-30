package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
)

func TestPublicPaymentPageUnauthenticatedAndAccessible(t *testing.T) {
	fake := newFakeStore()
	token := "public-token-test"
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PENDING",
			CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	handler := New(fake, "admin-token-1234567890123456789012")

	req := httptest.NewRequest(http.MethodGet, "/p/"+token, nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		`lang="en"`,
		`name="viewport"`,
		`class="skip-link"`,
		`href="#main"`,
		`id="main"`,
		`tabindex="-1"`,
		`No envíes pantallazos; el pago se confirma solo.`,
		`role="status"`,
		`100001`,
		`BANCOLOMBIA`,
		`3000000000`,
		`4321`,
		`id="status"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q:\n%s", want, body)
		}
	}
	// no auth cookie required; security headers present
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
}

func TestPublicPaymentPageNotFoundForBadToken(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodGet, "/p/not-a-real-token", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPublicPaymentPageNeverLeaksPayerDataOrOtherIntents(t *testing.T) {
	fake := newFakeStore()
	token := "safe-token"
	otherIntentID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	fake.intents[otherIntentID] = domain.PaymentIntent{
		ID: otherIntentID, TenantID: "22222222-2222-4222-8222-222222222222",
		ExpectedAmountCents: 999999, Status: "PENDING",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		MatchedMessageID: "secret-msg", ReviewReason: "secret-reason",
	}
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PENDING",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p/"+token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()
	for _, leak := range []string{
		otherIntentID,
		"999999",
		"secret-msg",
		"secret-reason",
		"22222222-2222-4222-8222-222222222222",
		"payer",
		"Payer",
		"raw_message",
	} {
		if strings.Contains(body, leak) {
			t.Fatalf("body leaked %q:\n%s", leak, body)
		}
	}
}

func TestPublicPaymentPageEscapesInjectedContent(t *testing.T) {
	fake := newFakeStore()
	token := "escape-token"
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PENDING",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: `<script>alert(1)</script>`, AccountLast4: "<b>4321</b>", BankKey: `" onmouseover="evil"`,
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/p/"+token, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, `<script>alert(1)</script>`) {
		t.Fatal("script tag was not escaped")
	}
	if strings.Contains(body, `" onmouseover="evil"`) {
		t.Fatal("attribute injection was not escaped")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected escaped script in body:\n%s", body)
	}
}

func TestPublicPaymentStatusMapping(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name string
		pp   domain.PublicPayment
		want string
	}{
		{name: "waiting", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(time.Hour), GraceUntil: now.Add(2 * time.Hour)}}, want: "waiting"},
		{name: "verifying", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ReviewRequired: true, ExpiresAt: now.Add(time.Hour), GraceUntil: now.Add(2 * time.Hour)}}, want: "verifying"},
		{name: "paid", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PAID"}}, want: "paid"},
		{name: "late_matched_paid", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "LATE_MATCHED"}}, want: "paid"},
		{name: "expired_status", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "EXPIRED"}}, want: "expired"},
		{name: "expired_by_grace", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(-2 * time.Hour), GraceUntil: now.Add(-time.Minute)}}, want: "expired"},
		{name: "not_expired_before_grace", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(-time.Minute), GraceUntil: now.Add(time.Hour)}}, want: "waiting"},
		{name: "fallback_expires_at", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(-time.Minute)}}, want: "expired"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := publicPaymentStatus(tt.pp, now); got != tt.want {
				t.Fatalf("publicPaymentStatus()=%q want %q", got, tt.want)
			}
		})
	}
}

func TestPublicPaymentEventsTerminalStops(t *testing.T) {
	fake := newFakeStore()
	token := "events-token"
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PAID",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/p/"+token+"/events", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
		// ok - terminal status should stop handler
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("SSE handler did not stop for terminal status")
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"status":"paid"`) {
		t.Fatalf("body missing paid status: %s", body)
	}
}

func TestPublicPaymentEventsNotFoundForBadToken(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodGet, "/p/nope/events", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d", rec.Code)
	}
}
