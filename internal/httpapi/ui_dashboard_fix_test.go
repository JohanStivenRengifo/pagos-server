package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
)

func uiLogin(t *testing.T, fake *fakeStore, key string) (string, string) {
	t.Helper()
	type info struct {
		tenantID string
		userID   string
		role     domain.Role
		scopes   []domain.Scope
		email    string
	}
	m := map[string]info{
		"key-a":        {tenantID: "11111111-1111-4111-8111-111111111111", role: domain.RoleAdmin, scopes: []domain.Scope{domain.ScopeAdmin, domain.ScopeIntentsRead, domain.ScopeIntentsWrite}, email: "a@example.com"},
		"key-b":        {tenantID: "22222222-2222-4222-8222-222222222222", role: domain.RoleAdmin, scopes: []domain.Scope{domain.ScopeAdmin, domain.ScopeIntentsRead, domain.ScopeIntentsWrite}, email: "b@example.com"},
		"key-read":     {tenantID: "11111111-1111-4111-8111-111111111111", role: domain.RoleViewer, scopes: []domain.Scope{domain.ScopeIntentsRead}, email: "read@example.com"},
		"key-write":    {tenantID: "11111111-1111-4111-8111-111111111111", role: domain.RoleViewer, scopes: []domain.Scope{domain.ScopeIntentsWrite}, email: "write@example.com"},
		"key-webhooks": {tenantID: "11111111-1111-4111-8111-111111111111", role: domain.RoleViewer, scopes: []domain.Scope{domain.ScopeWebhooksManage}, email: "wh@example.com"},
		"key-cashier":  {tenantID: "11111111-1111-4111-8111-111111111111", userID: "99999999-9999-4999-8999-999999999999", role: domain.RoleCashier, scopes: []domain.Scope{domain.ScopeAdmin}, email: "cashier@example.com"},
		"key-viewer":   {tenantID: "11111111-1111-4111-8111-111111111111", userID: "88888888-8888-4888-8888-888888888888", role: domain.RoleViewer, scopes: []domain.Scope{domain.ScopeIntentsRead}, email: "viewer@example.com"},
		"key-owner":    {tenantID: "11111111-1111-4111-8111-111111111111", userID: "11111111-1111-4111-8111-111111111112", role: domain.RoleOwner, scopes: []domain.Scope{domain.ScopeAdmin}, email: "owner@example.com"},
		"key-admin":    {tenantID: "11111111-1111-4111-8111-111111111111", userID: "acacacac-acac-4cac-8cac-acacacacacac", role: domain.RoleAdmin, scopes: []domain.Scope{domain.ScopeAdmin}, email: "admin@example.com"},
	}
	i, ok := m[key]
	if !ok {
		t.Fatalf("unknown key %q", key)
	}
	raw := "session-token-" + key
	csrf := "csrf-token-" + key
	now := time.Now().UTC()
	sess := domain.PersonSession{
		Email: i.email, ActiveTenantID: i.tenantID, ActiveUserID: i.userID, ActiveRole: i.role, ActiveScopes: i.scopes,
		CSRFToken: csrf, CreatedAt: now, LastActivityAt: now,
		InactivityExpiresAt: now.Add(7 * 24 * time.Hour), AbsoluteExpiresAt: now.Add(30 * 24 * time.Hour),
	}
	fake.seedPersonSession(sess, raw)
	return domain.SessionCookieName + "=" + raw, csrf
}

func TestUIAccountVerificationRoleRestriction(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")

	// cashier should be forbidden
	cookie, csrf := uiLogin(t, fake, "key-cashier")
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
	cookie, csrf = uiLogin(t, fake, "key-owner")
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
	cookie, csrf := uiLogin(t, fake, "key-a")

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
	cookie, _ := uiLogin(t, fake, "key-a")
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
