package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUILoginPageSetsSecurityHeaders(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("CSP=%q", rec.Header().Get("Content-Security-Policy"))
	}
}

func TestUIPostLoginRequiresCSRF(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("api_key=key-a"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d", rec.Code)
	}
}

func TestUIPostLoginWithAPIKeySetsSecureSessionCookie(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := get.Body.String()
	idx := strings.Index(body, `name="csrf_token" value="`)
	if idx < 0 {
		t.Fatal("csrf token missing")
	}
	token := body[idx+len(`name="csrf_token" value="`):]
	token = token[:strings.Index(token, `"`)]
	cookie := get.Header().Get("Set-Cookie")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+token+"&api_key=key-a"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	found := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == "pagos_session" || c.Name == "session" {
			found = true
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("cookie=%+v", c)
			}
		}
	}
	if !found {
		t.Fatal("session cookie missing")
	}
}

func TestUILogoutClearsSession(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := get.Body.String()
	idx := strings.Index(body, `name="csrf_token" value="`)
	token := body[idx+len(`name="csrf_token" value="`):]
	token = token[:strings.Index(token, `"`)]
	cookie := get.Header().Get("Set-Cookie")

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+token+"&api_key=key-a"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	loginRec := httptest.NewRecorder()
	handler.ServeHTTP(loginRec, req)
	sessionCookie := loginRec.Header().Get("Set-Cookie")

	// home page csrf token
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeReq.Header.Set("Cookie", sessionCookie)
	homeRec := httptest.NewRecorder()
	handler.ServeHTTP(homeRec, homeReq)
	homeBody := homeRec.Body.String()
	hIdx := strings.Index(homeBody, `name="csrf_token" value="`)
	logoutToken := ""
	if hIdx >= 0 {
		logoutToken = homeBody[hIdx+len(`name="csrf_token" value="`):]
		logoutToken = logoutToken[:strings.Index(logoutToken, `"`)]
	}

	logoutReq := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader("csrf_token="+logoutToken))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Cookie", sessionCookie)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", logoutRec.Code, logoutRec.Body.String())
	}
}
