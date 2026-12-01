package httpapi

import (
	"context"
	"errors"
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
		`lang="es-CO"`,
		`name="viewport"`,
		`class="skip-link"`,
		`href="#main"`,
		`id="main"`,
		`tabindex="-1"`,
		`No envíes pantallazos; el pago se confirma solo.`,
		`role="status"`,
		`$1.000,01`,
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
		{name: "before_expires_waiting", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(time.Hour), GraceUntil: now.Add(2 * time.Hour)}}, want: "waiting"},
		{name: "before_expires_review_required", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ReviewRequired: true, ExpiresAt: now.Add(time.Hour), GraceUntil: now.Add(2 * time.Hour)}}, want: "verifying"},
		{name: "between_expires_and_grace", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(-time.Minute), GraceUntil: now.Add(time.Hour)}}, want: "verifying"},
		{name: "paid", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PAID"}}, want: "paid"},
		{name: "late_matched_paid", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "LATE_MATCHED"}}, want: "paid"},
		{name: "expired_status", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "EXPIRED"}}, want: "expired"},
		{name: "after_grace_expired", pp: domain.PublicPayment{Intent: domain.PaymentIntent{Status: "PENDING", ExpiresAt: now.Add(-2 * time.Hour), GraceUntil: now.Add(-time.Minute)}}, want: "expired"},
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


func TestPublicPaymentEventsIncludeRetryIDAndLastEventID(t *testing.T) {
	fake := newFakeStore()
	token := "events-retry-token"
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PENDING",
			CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	handler := New(fake, "admin-token-1234567890123456789012")

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/p/"+token+"/events", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { handler.ServeHTTP(rec, req); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handler did not stop")
	}
	body := rec.Body.String()
	if !strings.Contains(body, "retry: 2000") {
		t.Fatalf("missing retry: %s", body)
	}
	if !strings.Contains(body, "id: 1") {
		t.Fatalf("missing id: %s", body)
	}
	if !strings.Contains(body, "event: status") {
		t.Fatalf("missing event: %s", body)
	}
	if !strings.Contains(body, "\"grace_until\"") {
		t.Fatalf("missing grace_until in payload: %s", body)
	}
	if !strings.Contains(body, "\"expires_at\"") {
		t.Fatalf("missing expires_at in payload: %s", body)
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel2()
	req2 := httptest.NewRequest(http.MethodGet, "/p/"+token+"/events", nil).WithContext(ctx2)
	req2.Header.Set("Last-Event-ID", "5")
	rec2 := httptest.NewRecorder()
	done2 := make(chan struct{})
	go func() { handler.ServeHTTP(rec2, req2); close(done2) }()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handler with Last-Event-ID did not stop")
	}
	body2 := rec2.Body.String()
	if !strings.Contains(body2, "id: 6") {
		t.Fatalf("expected resume after Last-Event-ID, got: %s", body2)
	}
	if !strings.Contains(body2, "\"status\":\"waiting\"") {
		t.Fatalf("missing current status on resume: %s", body2)
	}
}

func TestPublicPaymentEventsTransientErrorClosesStream(t *testing.T) {
	fake := newFakeStore()
	token := "events-transient-token"
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PENDING",
			CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
	fake.publicPaymentErr = errors.New("transient")
	fake.publicPaymentErrAt = 2 // initial check is call 1, first send is call 2
	handler := New(fake, "admin-token-1234567890123456789012")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/p/"+token+"/events", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { handler.ServeHTTP(rec, req); close(done) }()
	select {
	case <-done:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("SSE handler did not close on transient error")
	}
}


func TestPublicPaymentPageThreeTranches(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name     string
		intent   domain.PaymentIntent
		wantCopy string
	}{
		{name: "before_expires_countdown", intent: domain.PaymentIntent{ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(2 * time.Hour), GraceUntil: now.Add(3 * time.Hour)}, wantCopy: "Transfiere antes de las"},
		{name: "between_expires_and_grace_verifying", intent: domain.PaymentIntent{ID: "33333333-3333-4333-8333-333333333334", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute), GraceUntil: now.Add(time.Hour)}, wantCopy: "Si ya transferiste, estamos verificando; no vuelvas a pagar"},
		{name: "after_grace_expired", intent: domain.PaymentIntent{ID: "33333333-3333-4333-8333-333333333335", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: now.Add(-3 * time.Hour), ExpiresAt: now.Add(-2 * time.Hour), GraceUntil: now.Add(-time.Minute)}, wantCopy: "Este cobro venció; pide uno nuevo al negocio"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeStore()
			token := "token-" + tt.name
			fake.publicPayments[token] = domain.PublicPayment{Intent: tt.intent, Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000"}
			handler := New(fake, "admin-token-1234567890123456789012")
			req := httptest.NewRequest(http.MethodGet, "/p/"+token, nil)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK { t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String()) }
			if !strings.Contains(rec.Body.String(), tt.wantCopy) { t.Fatalf("body missing %q: %s", tt.wantCopy, rec.Body.String()) }
		})
	}
}

func TestPublicPaymentSSEReconnectGetsPaidEvent(t *testing.T) {
	fake := newFakeStore()
	token := "events-reconnect-paid"
	pp := domain.PublicPayment{Intent: domain.PaymentIntent{ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: time.Now().Add(-time.Minute), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour)}, Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000"}
	fake.publicPayments[token] = pp
	handler := New(fake, "admin-token-1234567890123456789012")
	ctx1, cancel1 := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel1()
	req1 := httptest.NewRequest(http.MethodGet, "/p/"+token+"/events", nil).WithContext(ctx1)
	rec1 := httptest.NewRecorder(); done1 := make(chan struct{})
	go func() { handler.ServeHTTP(rec1, req1); close(done1) }()
	select { case <-done1: case <-time.After(2*time.Second): t.Fatal("first SSE did not stop") }
	if !strings.Contains(rec1.Body.String(), "\"status\":\"waiting\"") { t.Fatalf("first SSE missing waiting: %s", rec1.Body.String()) }
	pp.Intent.Status = "PAID"; now := time.Now(); pp.Intent.PaidAt = &now; fake.publicPayments[token] = pp
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	req2 := httptest.NewRequest(http.MethodGet, "/p/"+token+"/events", nil).WithContext(ctx2)
	req2.Header.Set("Last-Event-ID", "1")
	rec2 := httptest.NewRecorder(); done2 := make(chan struct{})
	go func() { handler.ServeHTTP(rec2, req2); close(done2) }()
	select { case <-done2: case <-time.After(2*time.Second): t.Fatal("reconnect SSE did not stop") }
	body2 := rec2.Body.String()
	if !strings.Contains(body2, "\"status\":\"paid\"") { t.Fatalf("reconnect SSE missing paid: %s", body2) }
	if !strings.Contains(body2, "id: 2") { t.Fatalf("reconnect SSE missing resumed id: %s", body2) }
}
