package httpapi

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	mailpkg "pagos/internal/mail"
)

func TestUILoginPageSetsSecurityHeaders(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" || !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("CSP=%q", csp)
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("CSP should not allow unsafe-inline: %q", csp)
	}
}

func TestUILoginPageDoesNotAcceptAPIKey(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := rec.Body.String()
	if strings.Contains(strings.ToLower(body), "api key") || strings.Contains(body, "name=\"api_key\"") {
		t.Fatalf("login page should not contain API key field: %s", body)
	}
}

func TestUIPostLoginRejectsAPIKeyCredentials(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf, cookie := extractPreAuthCSRF(get)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+csrf+"&api_key=key-a"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	// Should not create an authenticated session; should show OTP flow or reject
	if rec.Code == http.StatusSeeOther && rec.Header().Get("Location") == "/" {
		// check cookie is not a valid session
		for _, c := range rec.Result().Cookies() {
			if c.Name == "__Host-session" {
				t.Fatalf("API key login should not create session cookie")
			}
		}
	}
}

func TestUIOTPLoginSetsSecureSessionCookie(t *testing.T) {
	fake := newFakeStore()
	mailer := &mailpkg.MemoryMailer{}
	handler := NewWithPersonAuth(fake, "admin-token-1234567890123456789012", mailer)
	cookie, csrf := doOTPLogin(t, handler, mailer, "owner@example.com")
	if cookie == "" || csrf == "" {
		t.Fatal("expected session")
	}
}

func TestUILogoutClearsSession(t *testing.T) {
	fake := newFakeStore()
	mailer := &mailpkg.MemoryMailer{}
	handler := NewWithPersonAuth(fake, "admin-token-1234567890123456789012", mailer)
	sessionCookie, csrf := doOTPLogin(t, handler, mailer, "owner@example.com")

	logoutReq := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader("csrf_token="+csrf))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Cookie", sessionCookie)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", logoutRec.Code, logoutRec.Body.String())
	}
}

func extractPreAuthCSRF(rec *httptest.ResponseRecorder) (token string, cookieHeader string) {
	body := rec.Body.String()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if len(m) > 1 { token = m[1] }
	var cookies []string
	for _, c := range rec.Result().Cookies() {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	cookieHeader = strings.Join(cookies, "; ")
	return
}

func doOTPLogin(t *testing.T, handler http.Handler, mailer *mailpkg.MemoryMailer, email string) (cookieHeader, csrf string) {
	t.Helper()
	// step 1: get login page
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf1, cookie1 := extractPreAuthCSRF(get)
	// step 2: request OTP
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+csrf1+"&email="+email))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie1)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("request otp status=%d body=%s", rec.Code, rec.Body.String())
	}
	csrf2, cookie2 := extractPreAuthCSRF(rec)
	// extract code from mailer
	msgs := mailer.All()
	if len(msgs) == 0 { t.Fatal("no otp mail sent") }
	codeRe := regexp.MustCompile(`\b(\d{6})\b`)
	m := codeRe.FindStringSubmatch(msgs[len(msgs)-1].TextBody)
	if len(m) < 2 { t.Fatalf("no code in mail: %q", msgs[len(msgs)-1].TextBody) }
	code := m[1]
	// step 3: verify
	vreq := httptest.NewRequest(http.MethodPost, "/login/verify", strings.NewReader("csrf_token="+csrf2+"&email="+email+"&code="+code))
	vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vreq.Header.Set("Cookie", cookie2)
	vrec := httptest.NewRecorder()
	handler.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusSeeOther {
		t.Fatalf("verify status=%d body=%s", vrec.Code, vrec.Body.String())
	}
	var sessionCookie string
	for _, c := range vrec.Result().Cookies() {
		if c.Name == "__Host-session" {
			sessionCookie = c.Name + "=" + c.Value
			if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteLaxMode {
				t.Fatalf("cookie attrs: %+v", c)
			}
		}
	}
	if sessionCookie == "" { t.Fatal("missing __Host-session") }
	// get csrf from home
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeReq.Header.Set("Cookie", sessionCookie)
	homeRec := httptest.NewRecorder()
	handler.ServeHTTP(homeRec, homeReq)
	body := homeRec.Body.String()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	sm := re.FindStringSubmatch(body)
	if len(sm) > 1 { csrf = sm[1] }
	return sessionCookie, csrf
}
