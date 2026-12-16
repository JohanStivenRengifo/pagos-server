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

func TestUIDashboardScreensRequireAuthentication(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	paths := []string{
		"/", "/dashboard", "/home",
		"/intents", "/review", "/verifier", "/onboarding", "/keys", "/webhooks", "/audit", "/team",
	}
	for _, path := range paths {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("path=%s status=%d want redirect", path, rec.Code)
		}
		if loc := rec.Header().Get("Location"); loc != "/login" {
			t.Fatalf("path=%s location=%q", path, loc)
		}
	}
}

func TestUIDashboardScreensRenderForAuthenticatedUser(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-a")
	cases := []struct {
		path    string
		markers []string
	}{
		{path: "/", markers: []string{`class="skip-link"`, `href="#main"`, `id="main"`, `Panel`, `Ingresaste como`}},
		{path: "/intents", markers: []string{`class="skip-link"`, `id="main"`, `Cobros`, `<label for="monto">`, `name="csrf_token"`}},
		{path: "/review", markers: []string{`class="skip-link"`, `id="main"`, `Revisar transferencias`, `Motivo (obligatorio)`, `name="csrf_token"`}},
		{path: "/verifier", markers: []string{`class="skip-link"`, `id="main"`, `Verificador de comprobantes`, `<label for="payment_intent_id">`, `name="csrf_token"`}},
		{path: "/onboarding", markers: []string{`class="skip-link"`, `id="main"`, `Onboarding`, `Paso 1: Tu negocio`, `name="csrf_token"`}},
		{path: "/keys", markers: []string{`class="skip-link"`, `id="main"`, `Llaves API`, `<label for="name">`, `name="csrf_token"`}},
		{path: "/webhooks", markers: []string{`class="skip-link"`, `id="main"`, `Webhooks`, `<label for="url">`, `name="csrf_token"`}},
		{path: "/audit", markers: []string{`class="skip-link"`, `id="main"`, `Registro de auditoría`}},
		{path: "/team", markers: []string{`class="skip-link"`, `id="main"`, `Equipo`, `<label for="invite_email">`, `name="csrf_token"`}},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("path=%s status=%d body=%s", tc.path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, want := range tc.markers {
			if !strings.Contains(body, want) {
				t.Fatalf("path=%s missing %q", tc.path, want)
			}
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("path=%s missing CSP", tc.path)
		}
	}
}

func TestUIDashboardRoleRestrictions(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")

	// cashier should not access admin-only pages
	cashierCookie, cashierCSRF := uiLogin(t, fake, "key-cashier")
	for _, path := range []string{"/keys", "/audit"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cookie", cashierCookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cashier GET %s status=%d", path, rec.Code)
		}
	}
	// cashier should not reconcile review
	form := "csrf_token=" + cashierCSRF + "&_csrf=" + cashierCSRF + "&action=reconcile&intent_id=i&inbound_id=m&reason=r"
	req := httptest.NewRequest(http.MethodPost, "/review", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cashierCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cashier reconcile status=%d body=%s", rec.Code, rec.Body.String())
	}

	// viewer without webhooks:manage scope should not access webhooks
	viewerCookie, _ := uiLogin(t, fake, "key-read")
	req = httptest.NewRequest(http.MethodGet, "/webhooks", nil)
	req.Header.Set("Cookie", viewerCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /webhooks status=%d", rec.Code)
	}

	// The role matrix governs the UI: a VIEWER cannot manage webhooks even
	// when the session carries a webhooks:manage scope.
	whCookie, _ := uiLogin(t, fake, "key-webhooks")
	req = httptest.NewRequest(http.MethodGet, "/webhooks", nil)
	req.Header.Set("Cookie", whCookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer with webhooks scope GET /webhooks status=%d, want 403", rec.Code)
	}

	// owner can access admin pages
	ownerCookie, _ := uiLogin(t, fake, "key-owner")
	for _, path := range []string{"/keys", "/audit", "/webhooks"} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cookie", ownerCookie)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("owner GET %s status=%d", path, rec.Code)
		}
	}
}

func TestUIDashboardPostRoutesRequireCSRF(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-a")

	cases := []struct {
		path string
		body string
	}{
		{path: "/intents", body: "base_amount_cents=100&expires_in_seconds=3600&idempotency_key=k"},
		{path: "/review", body: "action=reconcile&intent_id=i&inbound_id=m&reason=r"},
		{path: "/verifier", body: "payment_intent_id=i&amount_cents=1&payer_name=p&transfer_at=2026-01-01T00:00:00Z"},
		{path: "/onboarding", body: "action=verify_account&account_id=a"},
		{path: "/keys", body: "action=create&name=n"},
		{path: "/webhooks", body: "url=https://example.com&secret=secret12345678901234567890123456789012&event_types=payment_intent.matched"},
		{path: "/logout", body: ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("path=%s status=%d body=%s", tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestUIIntentsSSETenantIsolation(t *testing.T) {
	fake := newFakeStore()
	// add intent for tenant B
	fake.intents["bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"] = domain.PaymentIntent{
		ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", TenantID: "22222222-2222-4222-8222-222222222222",
		ExpectedAmountCents: 999999, Status: "PENDING",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	cookieA, _ := uiLogin(t, fake, "key-a")

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/intents/events", nil).WithContext(ctx)
	req.Header.Set("Cookie", cookieA)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		handler.ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("SSE handler did not stop on context cancel")
	}
	body := rec.Body.String()
	if !strings.Contains(body, "event: intents") {
		t.Fatalf("missing intents event: %s", body)
	}
	if strings.Contains(body, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb") || strings.Contains(body, "999999") {
		t.Fatalf("tenant A SSE leaked tenant B data: %s", body)
	}
	if !strings.Contains(body, "33333333-3333-4333-8333-333333333333") {
		t.Fatalf("tenant A SSE missing own intent: %s", body)
	}
}

func TestUIIntentsSSERequiresAuthentication(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/intents/events", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestPublicPaymentSSENoPayerLeak(t *testing.T) {
	fake := newFakeStore()
	token := "safe-sse-token"
	fake.publicPayments[token] = domain.PublicPayment{
		Intent: domain.PaymentIntent{
			ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
			ExpectedAmountCents: 100001, Status: "PAID",
			CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), GraceUntil: time.Now().Add(2 * time.Hour),
			MatchedMessageID: "secret-msg", ReviewReason: "secret-reason",
		},
		Bank: "BANCOLOMBIA", AccountLast4: "4321", BankKey: "3000000000",
	}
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
		t.Fatal("SSE handler did not stop")
	}
	body := rec.Body.String()
	for _, leak := range []string{"secret-msg", "secret-reason", "payer", "Payer", "raw_message", "tenant_id"} {
		if strings.Contains(body, leak) {
			t.Fatalf("SSE leaked %q: %s", leak, body)
		}
	}
	if !strings.Contains(body, `"status":"paid"`) {
		t.Fatalf("missing status: %s", body)
	}
}

func TestUIAccessibilityBasicsPresent(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, fake, "key-a")
	pages := []string{"/", "/intents", "/review", "/verifier", "/onboarding", "/keys", "/webhooks", "/audit", "/team"}
	for _, path := range pages {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("path=%s status=%d", path, rec.Code)
		}
		body := rec.Body.String()
		for _, want := range []string{`lang="es-CO"`, `name="viewport"`, `class="skip-link"`, `id="main"`, `tabindex="-1"`} {
			if !strings.Contains(body, want) {
				t.Fatalf("path=%s missing a11y marker %q", path, want)
			}
		}
	}
}

func TestUIDashboardWriteActionsRequireIntentsWriteScope(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")

	// VIEWER is read-only even if the session carries an intents:write scope.
	readCookie, readCSRF := uiLogin(t, fake, "key-read")
	for _, tc := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "intents",
			path: "/intents",
			body: "csrf_token=" + readCSRF + "&_csrf=" + readCSRF + "&base_amount_cents=100001&expires_in_seconds=3600&idempotency_key=ui-readonly-intent",
		},
		{
			name: "verifier",
			path: "/verifier",
			body: "csrf_token=" + readCSRF + "&_csrf=" + readCSRF + "&payment_intent_id=33333333-3333-4333-8333-333333333333&amount_cents=100001&payer_name=Test&transfer_at=2026-01-01T00:00:00Z",
		},
	} {
		t.Run("read_only_forbidden_"+tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cookie", readCookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
		})
	}

	// authorized write session: CASHIER can create intents and use the verifier
	writeCookie, writeCSRF := uiLogin(t, fake, "key-cashier")

	intentsForm := "csrf_token=" + writeCSRF + "&_csrf=" + writeCSRF + "&base_amount_cents=100001&expires_in_seconds=3600&idempotency_key=ui-write-intent"
	intentsReq := httptest.NewRequest(http.MethodPost, "/intents", strings.NewReader(intentsForm))
	intentsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	intentsReq.Header.Set("Cookie", writeCookie)
	intentsRec := httptest.NewRecorder()
	handler.ServeHTTP(intentsRec, intentsReq)
	if intentsRec.Code != http.StatusOK {
		t.Fatalf("intents write status=%d body=%s", intentsRec.Code, intentsRec.Body.String())
	}
	if !strings.Contains(intentsRec.Body.String(), "Tu cobro está listo") {
		t.Fatalf("intents write body missing result: %s", intentsRec.Body.String())
	}

	verifierForm := "csrf_token=" + writeCSRF + "&_csrf=" + writeCSRF + "&payment_intent_id=33333333-3333-4333-8333-333333333333&amount_cents=100001&payer_name=Test&transfer_at=2026-01-01T00:00:00Z"
	verifierReq := httptest.NewRequest(http.MethodPost, "/verifier", strings.NewReader(verifierForm))
	verifierReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verifierReq.Header.Set("Cookie", writeCookie)
	verifierRec := httptest.NewRecorder()
	handler.ServeHTTP(verifierRec, verifierReq)
	if verifierRec.Code != http.StatusOK {
		t.Fatalf("verifier write status=%d body=%s", verifierRec.Code, verifierRec.Body.String())
	}
	if !strings.Contains(verifierRec.Body.String(), "VERIFICADO") {
		t.Fatalf("verifier write body missing result: %s", verifierRec.Body.String())
	}
}
