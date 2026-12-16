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

type roleSession struct {
	role   domain.Role
	cookie string
	csrf   string
}

func matrixSessions(t *testing.T) (map[domain.Role]roleSession, http.Handler) {
	t.Helper()
	repo, handler, _, admin := setupAuthTest(t)
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, "matrix-owner@example.com")
	sessions := make(map[domain.Role]roleSession)
	for _, role := range []domain.Role{domain.RoleOwner, domain.RoleAdmin, domain.RoleCashier, domain.RoleViewer} {
		cookie, csrf := seedUISession(t, repo, tenantID, strings.ToLower(string(role))+"-matrix@example.com", role)
		sessions[role] = roleSession{role: role, cookie: cookie, csrf: csrf}
	}
	return sessions, handler
}

func TestDashboardCapabilityMatrixByScreenAndAction(t *testing.T) {
	sessions, handler := matrixSessions(t)
	roles := []domain.Role{domain.RoleOwner, domain.RoleAdmin, domain.RoleCashier, domain.RoleViewer}
	all := map[domain.Role]bool{domain.RoleOwner: true, domain.RoleAdmin: true, domain.RoleCashier: true, domain.RoleViewer: true}
	admins := map[domain.Role]bool{domain.RoleOwner: true, domain.RoleAdmin: true}
	staff := map[domain.Role]bool{domain.RoleOwner: true, domain.RoleAdmin: true, domain.RoleCashier: true}

	screens := []struct {
		path    string
		allowed map[domain.Role]bool
	}{
		{"/intents", all},
		{"/verifier", staff},
		{"/review", admins},
		{"/onboarding", admins},
		{"/keys", admins},
		{"/webhooks", admins},
		{"/audit", admins},
		{"/team", admins},
	}
	for _, screen := range screens {
		for _, role := range roles {
			req := httptest.NewRequest(http.MethodGet, screen.path, nil)
			req.Header.Set("Cookie", sessions[role].cookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			want := http.StatusForbidden
			if screen.allowed[role] {
				want = http.StatusOK
			}
			if rec.Code != want {
				t.Errorf("GET %s as %s = %d, want %d", screen.path, role, rec.Code, want)
			}
		}
	}

	actions := []struct {
		name       string
		path       string
		body       string
		capability domain.Capability
	}{
		{"create_intent", "/intents", "base_amount_cents=100001&expires_in_seconds=3600&idempotency_key=matrix-%s", domain.CapIntentsCreate},
		{"verifier", "/verifier", "payment_intent_id=33333333-3333-4333-8333-333333333333&amount_cents=100001&payer_name=Test&transfer_at=2026-01-01T00:00:00Z", domain.CapVerifierUse},
		{"reconcile", "/review", "action=reconcile&intent_id=33333333-3333-4333-8333-333333333333&inbound_id=44444444-4444-4444-8444-444444444444&reason=matrix", domain.CapReviewReconcile},
		{"onboarding", "/onboarding", "action=save_business&business_name=Matriz&document_type=NIT&document_number=900123456", domain.CapSettingsManage},
		{"keys", "/keys", "action=create&name=matrix-%s", domain.CapKeysManage},
		{"webhooks", "/webhooks", "url=https://example.com/hook&secret=0123456789abcdef0123456789abcdef&event_types=payment_intent.matched", domain.CapWebhooksManage},
		{"team_invite", "/team", "action=invite&email=invitado-%s@example.com&role=VIEWER", domain.CapTeamManage},
	}
	for _, action := range actions {
		for _, role := range roles {
			allowed := domain.RoleCan(role, action.capability)
			body := strings.ReplaceAll(action.body, "%s", strings.ToLower(string(role)))
			form := "csrf_token=" + sessions[role].csrf + "&_csrf=" + sessions[role].csrf + "&" + body
			req := httptest.NewRequest(http.MethodPost, action.path, strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Cookie", sessions[role].cookie)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if !allowed && rec.Code != http.StatusForbidden {
				t.Errorf("POST %s (%s) as %s = %d, want 403 body=%s", action.path, action.name, role, rec.Code, rec.Body.String())
			}
			if allowed && rec.Code == http.StatusForbidden {
				t.Errorf("POST %s (%s) as %s = 403, want allowed (body=%s)", action.path, action.name, role, rec.Body.String())
			}
		}
	}
}

func TestDashboardHidesUnauthorizedControls(t *testing.T) {
	sessions, handler := matrixSessions(t)
	home := func(role domain.Role) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Cookie", sessions[role].cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET / as %s = %d", role, rec.Code)
		}
		return rec.Body.String()
	}
	hiddenFor := map[domain.Role][]string{
		domain.RoleOwner:   {},
		domain.RoleAdmin:   {},
		domain.RoleCashier: {"/review", "/onboarding", "/keys", "/webhooks", "/audit", "/team"},
		domain.RoleViewer:  {"/review", "/onboarding", "/keys", "/webhooks", "/audit", "/team", "/verifier"},
	}
	for role, hidden := range hiddenFor {
		body := home(role)
		for _, link := range hidden {
			if strings.Contains(body, `href="`+link+`"`) {
				t.Errorf("%s home shows unauthorized link %s", role, link)
			}
		}
		for _, link := range []string{"/intents", "/sessions"} {
			if !strings.Contains(body, `href="`+link+`"`) {
				t.Errorf("%s home missing allowed link %s", role, link)
			}
		}
	}

	intents := func(role domain.Role) string {
		req := httptest.NewRequest(http.MethodGet, "/intents", nil)
		req.Header.Set("Cookie", sessions[role].cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	if body := intents(domain.RoleViewer); strings.Contains(body, `id="base_amount_cents"`) || strings.Contains(body, "Revocar link") {
		t.Errorf("viewer sees intent creation/revocation controls: %s", body)
	}
	if body := intents(domain.RoleCashier); !strings.Contains(body, `id="base_amount_cents"`) {
		t.Errorf("cashier should see the intent creation form")
	}
	if body := intents(domain.RoleAdmin); !strings.Contains(body, `id="base_amount_cents"`) {
		t.Errorf("admin should see the intent creation form")
	}

	team := func(role domain.Role) string {
		req := httptest.NewRequest(http.MethodGet, "/team", nil)
		req.Header.Set("Cookie", sessions[role].cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /team as %s = %d", role, rec.Code)
		}
		return rec.Body.String()
	}
	if body := team(domain.RoleAdmin); strings.Contains(body, `value="OWNER"`) {
		t.Error("admin team page offers the OWNER role")
	}
	if body := team(domain.RoleOwner); !strings.Contains(body, `value="OWNER"`) {
		t.Error("owner team page should offer the OWNER role")
	}
}

func TestOnboardingEventsRequireSettingsCapability(t *testing.T) {
	sessions, handler := matrixSessions(t)
	for _, role := range []domain.Role{domain.RoleOwner, domain.RoleAdmin, domain.RoleCashier, domain.RoleViewer} {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		req := httptest.NewRequest(http.MethodGet, "/onboarding/events", nil).WithContext(ctx)
		req.Header.Set("Cookie", sessions[role].cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		cancel()
		allowed := domain.RoleCan(role, domain.CapSettingsManage)
		if !allowed && rec.Code != http.StatusForbidden {
			t.Errorf("GET /onboarding/events as %s = %d, want 403", role, rec.Code)
		}
		if allowed && rec.Code != http.StatusOK {
			t.Errorf("GET /onboarding/events as %s = %d, want 200 stream", role, rec.Code)
		}
	}
}
