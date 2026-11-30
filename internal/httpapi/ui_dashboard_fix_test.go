package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pagos/internal/domain"
)

func uiLogin(t *testing.T, handler http.Handler, apiKey string) (string, string) {
	t.Helper()
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := get.Body.String()
	idx := strings.Index(body, `name="csrf_token" value="`)
	if idx < 0 {
		t.Fatal("csrf token missing on login page")
	}
	token := body[idx+len(`name="csrf_token" value="`):]
	token = token[:strings.Index(token, `"`)]
	cookie := get.Header().Get("Set-Cookie")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+token+"&api_key="+apiKey))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d body=%s", rec.Code, rec.Body.String())
	}
	sessionCookie := rec.Header().Get("Set-Cookie")
	// fetch home to obtain session CSRF token
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeReq.Header.Set("Cookie", sessionCookie)
	homeRec := httptest.NewRecorder()
	handler.ServeHTTP(homeRec, homeReq)
	homeBody := homeRec.Body.String()
	hIdx := strings.Index(homeBody, `name="csrf_token" value="`)
	csrf := ""
	if hIdx >= 0 {
		csrf = homeBody[hIdx+len(`name="csrf_token" value="`):]
		csrf = csrf[:strings.Index(csrf, `"`)]
	}
	return sessionCookie, csrf
}

func TestUIAccountVerificationRoleRestriction(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")

	// cashier should be forbidden
	cookie, csrf := uiLogin(t, handler, "key-cashier")
	form := "csrf_token=" + csrf + "&_csrf=" + csrf + "&action=verify_account&account_id=15151515-1515-4151-8151-151515151515"
	req := httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cashier verify_account status=%d body=%s", rec.Code, rec.Body.String())
	}

	// owner should succeed (redirect)
	cookie, csrf = uiLogin(t, handler, "key-owner")
	form = "csrf_token=" + csrf + "&_csrf=" + csrf + "&action=verify_account&account_id=15151515-1515-4151-8151-151515151515"
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("owner verify_account status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestUIKeyScopeDefaults(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, csrf := uiLogin(t, handler, "key-a")

	// default when empty
	form := "csrf_token=" + csrf + "&_csrf=" + csrf + "&action=create&name=defaultkey"
	req := httptest.NewRequest(http.MethodPost, "/keys", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusSeeOther {
		t.Fatalf("default create status=%d body=%s", rec.Code, rec.Body.String())
	}
	// find created key scopes in fake store
	var defaultScopes []domain.Scope
	for _, k := range fake.apiKeys["11111111-1111-4111-8111-111111111111"] {
		if k.Name == "defaultkey" {
			defaultScopes = k.Scopes
		}
	}
	if len(defaultScopes) != 1 || defaultScopes[0] != domain.ScopeIntentsRead {
		t.Fatalf("default scopes=%v", defaultScopes)
	}

	// provided scopes preserved without default append
	form = "csrf_token=" + csrf + "&_csrf=" + csrf + "&action=create&name=customkey&scopes=intents:write"
	req = httptest.NewRequest(http.MethodPost, "/keys", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusSeeOther {
		t.Fatalf("custom create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var customScopes []domain.Scope
	for _, k := range fake.apiKeys["11111111-1111-4111-8111-111111111111"] {
		if k.Name == "customkey" {
			customScopes = k.Scopes
		}
	}
	if len(customScopes) != 1 || customScopes[0] != domain.ScopeIntentsWrite {
		t.Fatalf("custom scopes=%v", customScopes)
	}
}

func TestUIDashboardSecurityHeaders(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	cookie, _ := uiLogin(t, handler, "key-a")
	for _, path := range []string{"/", "/onboarding", "/keys"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("path=%s missing CSP", path)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("path=%s missing nosniff", path)
		}
	}
}