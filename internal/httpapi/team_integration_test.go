package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	mailpkg "pagos/internal/mail"
	"pagos/internal/store"
)

var invitationTokenPattern = regexp.MustCompile(`token=([0-9a-f]{64})`)

func postTeamForm(t *testing.T, handler http.Handler, cookie, csrf string, values url.Values) *httptest.ResponseRecorder {
	t.Helper()
	values.Set("csrf_token", csrf)
	values.Set("_csrf", csrf)
	req := httptest.NewRequest(http.MethodPost, "/team", strings.NewReader(values.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func membershipForUser(t *testing.T, repo *store.Store, tenantID, userID string) domain.Membership {
	t.Helper()
	memberships, err := repo.ListMemberships(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	for _, membership := range memberships {
		if membership.UserID == userID {
			return membership
		}
	}
	t.Fatalf("no membership for user %s in %s", userID, tenantID)
	return domain.Membership{}
}

func TestTeamInvitationEndToEnd(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	ctx := context.Background()
	ownerEmail := "owner-invite@example.com"
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, ownerEmail)
	ownerCookie, ownerCSRF := seedUISession(t, repo, tenantID, ownerEmail, domain.RoleOwner)
	invitee := fmt.Sprintf("invitado-%d@example.com", time.Now().UnixNano())

	rec := postTeamForm(t, handler, ownerCookie, ownerCSRF, url.Values{
		"action": {"invite"}, "email": {invitee}, "role": {"CASHIER"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Invitación enviada") {
		t.Fatalf("invite = %d %s", rec.Code, rec.Body.String())
	}
	if err := mailpkg.NewWorker(repo, mailer).RunOnce(ctx); err != nil {
		t.Fatalf("mail worker: %v", err)
	}
	messages := mailer.All()
	if len(messages) == 0 {
		t.Fatal("invitation mail was not queued")
	}
	match := invitationTokenPattern.FindStringSubmatch(messages[len(messages)-1].TextBody)
	if len(match) < 2 {
		t.Fatalf("no invitation token in mail: %s", messages[len(messages)-1].TextBody)
	}
	token := match[1]

	// The public link shows the invitation and offers an OTP for the invited email.
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/team/accept?token="+token, nil))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), invitee) || !strings.Contains(get.Body.String(), "Enviar código") {
		t.Fatalf("accept page = %d %s", get.Code, get.Body.String())
	}
	csrf, cookies := extractCSRFAndCookies(t, get)

	postAccept := func(csrf, cookie string, values url.Values) *httptest.ResponseRecorder {
		values.Set("csrf_token", csrf)
		values.Set("_csrf", csrf)
		values.Set("token", token)
		req := httptest.NewRequest(http.MethodPost, "/team/accept", strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	requested := postAccept(csrf, cookies, url.Values{"action": {"request_code"}})
	if requested.Code != http.StatusOK || !strings.Contains(requested.Body.String(), `name="code"`) {
		t.Fatalf("request code = %d %s", requested.Code, requested.Body.String())
	}
	csrf2, cookies2 := extractCSRFAndCookies(t, requested)
	messages = mailer.All()
	codeMatch := regexp.MustCompile(`\b(\d{6})\b`).FindStringSubmatch(messages[len(messages)-1].TextBody)
	if len(codeMatch) < 2 {
		t.Fatalf("no OTP in mail: %s", messages[len(messages)-1].TextBody)
	}
	verified := postAccept(csrf2, cookies2, url.Values{"action": {"verify_code"}, "code": {codeMatch[1]}})
	if verified.Code != http.StatusSeeOther || verified.Header().Get("Location") != "/sessions" {
		t.Fatalf("verify = %d %q %s", verified.Code, verified.Header().Get("Location"), verified.Body.String())
	}
	var sessionCookie string
	for _, cookie := range verified.Result().Cookies() {
		if cookie.Name == domain.SessionCookieName {
			sessionCookie = cookie.Name + "=" + cookie.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("accepting the invitation did not create a session")
	}

	memberships, err := repo.FindUserMembershipsByEmail(ctx, invitee)
	if err != nil || len(memberships) != 1 || memberships[0].TenantID != tenantID || memberships[0].Role != domain.RoleCashier {
		t.Fatalf("invitee memberships = %+v, %v", memberships, err)
	}

	// Single use: the link is dead after acceptance.
	reuse := httptest.NewRecorder()
	handler.ServeHTTP(reuse, httptest.NewRequest(http.MethodGet, "/team/accept?token="+token, nil))
	if reuse.Code != http.StatusOK || !strings.Contains(reuse.Body.String(), "no es válida") {
		t.Fatalf("reused invitation page = %d %s", reuse.Code, reuse.Body.String())
	}

	// The invited CASHIER can see cobros but not admin screens once the business is active.
	sessionsPage := httptest.NewRecorder()
	sessionsReq := httptest.NewRequest(http.MethodGet, "/sessions", nil)
	sessionsReq.Header.Set("Cookie", sessionCookie)
	handler.ServeHTTP(sessionsPage, sessionsReq)
	csrf3, _ := extractCSRFAndCookies(t, sessionsPage)
	selectReq := httptest.NewRequest(http.MethodPost, "/sessions/select-business", strings.NewReader("csrf_token="+url.QueryEscape(csrf3)+"&tenant_id="+url.QueryEscape(tenantID)))
	selectReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	selectReq.Header.Set("Cookie", sessionCookie)
	selectRec := httptest.NewRecorder()
	handler.ServeHTTP(selectRec, selectReq)
	if selectRec.Code != http.StatusSeeOther {
		t.Fatalf("select business = %d %s", selectRec.Code, selectRec.Body.String())
	}
	for _, cookie := range selectRec.Result().Cookies() {
		if cookie.Name == domain.SessionCookieName {
			sessionCookie = cookie.Name + "=" + cookie.Value
		}
	}
	getIntents := httptest.NewRecorder()
	intentsReq := httptest.NewRequest(http.MethodGet, "/intents", nil)
	intentsReq.Header.Set("Cookie", sessionCookie)
	handler.ServeHTTP(getIntents, intentsReq)
	if getIntents.Code != http.StatusOK {
		t.Fatalf("cashier GET /intents = %d", getIntents.Code)
	}
	getKeys := httptest.NewRecorder()
	keysReq := httptest.NewRequest(http.MethodGet, "/keys", nil)
	keysReq.Header.Set("Cookie", sessionCookie)
	handler.ServeHTTP(getKeys, keysReq)
	if getKeys.Code != http.StatusForbidden {
		t.Fatalf("cashier GET /keys = %d, want 403", getKeys.Code)
	}
}

func TestTeamInviteValidationAndRoleRestriction(t *testing.T) {
	repo, handler, _, admin := setupAuthTest(t)
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, "owner-invite2@example.com")
	ownerCookie, ownerCSRF := seedUISession(t, repo, tenantID, "owner-invite2@example.com", domain.RoleOwner)

	rec := postTeamForm(t, handler, ownerCookie, ownerCSRF, url.Values{
		"action": {"invite"}, "email": {"nuevo-owner@example.com"}, "role": {"OWNER"},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "ADMIN, CASHIER o VIEWER") {
		t.Fatalf("OWNER invitation = %d %s", rec.Code, rec.Body.String())
	}

	viewerCookie, viewerCSRF := seedUISession(t, repo, tenantID, "viewer-invite@example.com", domain.RoleViewer)
	rec = postTeamForm(t, handler, viewerCookie, viewerCSRF, url.Values{
		"action": {"invite"}, "email": {"otro@example.com"}, "role": {"VIEWER"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer invite = %d, want 403", rec.Code)
	}
}

func TestLastOwnerGuardThroughTeamUI(t *testing.T) {
	repo, handler, _, admin := setupAuthTest(t)
	ctx := context.Background()
	ownerEmail := "owner-last@example.com"
	tenantID, _ := createTenantAndOwner(t, repo, handler, admin, ownerEmail)
	ownerCookie, ownerCSRF := seedUISession(t, repo, tenantID, ownerEmail, domain.RoleOwner)

	memberships, err := repo.FindUserMembershipsByEmail(ctx, ownerEmail)
	if err != nil || len(memberships) != 1 {
		t.Fatalf("owner memberships = %+v, %v", memberships, err)
	}
	ownerMembership := membershipForUser(t, repo, tenantID, memberships[0].UserID)

	page := httptest.NewRecorder()
	pageReq := httptest.NewRequest(http.MethodGet, "/team", nil)
	pageReq.Header.Set("Cookie", ownerCookie)
	handler.ServeHTTP(page, pageReq)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Último OWNER") {
		t.Fatalf("team page = %d, last-owner control not handled: %s", page.Code, page.Body.String())
	}

	for _, values := range []url.Values{
		{"action": {"change_role"}, "membership_id": {ownerMembership.ID}, "role": {"VIEWER"}},
		{"action": {"revoke"}, "membership_id": {ownerMembership.ID}},
	} {
		rec := postTeamForm(t, handler, ownerCookie, ownerCSRF, values)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "último OWNER") {
			t.Fatalf("%s last owner = %d %s", values.Get("action"), rec.Code, rec.Body.String())
		}
	}

	secondCookie, secondCSRF := seedUISession(t, repo, tenantID, "owner-second@example.com", domain.RoleOwner)
	rec := postTeamForm(t, handler, ownerCookie, ownerCSRF, url.Values{
		"action": {"change_role"}, "membership_id": {ownerMembership.ID}, "role": {"ADMIN"},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Rol actualizado") {
		t.Fatalf("demote with two owners = %d %s", rec.Code, rec.Body.String())
	}

	secondMemberships, err := repo.FindUserMembershipsByEmail(ctx, "owner-second@example.com")
	if err != nil || len(secondMemberships) != 1 {
		t.Fatalf("second owner memberships = %+v, %v", secondMemberships, err)
	}
	secondMembership := membershipForUser(t, repo, tenantID, secondMemberships[0].UserID)
	rec = postTeamForm(t, handler, secondCookie, secondCSRF, url.Values{
		"action": {"revoke"}, "membership_id": {secondMembership.ID},
	})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "último OWNER") {
		t.Fatalf("revoke last owner = %d %s", rec.Code, rec.Body.String())
	}
}

func TestMembershipAndInvitationAPIWithRealStore(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	ctx := context.Background()
	tenantID, bootstrap := createTenantAndOwner(t, repo, handler, admin, "owner-api-team@example.com")

	ownerMemberships, err := repo.FindUserMembershipsByEmail(ctx, "owner-api-team@example.com")
	if err != nil || len(ownerMemberships) != 1 {
		t.Fatalf("owner memberships = %+v, %v", ownerMemberships, err)
	}
	ownerMembership := membershipForUser(t, repo, tenantID, ownerMemberships[0].UserID)

	// The only OWNER cannot be demoted or removed through the API.
	if response := request(t, handler, http.MethodPatch, "/v1/memberships/"+ownerMembership.ID, bootstrap, `{"role":"VIEWER"}`); response.Code != http.StatusConflict {
		t.Fatalf("demote last owner API = %d %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodDelete, "/v1/memberships/"+ownerMembership.ID, bootstrap, ""); response.Code != http.StatusConflict {
		t.Fatalf("remove last owner API = %d %s", response.Code, response.Body.String())
	}

	adminUser := createHTTPUser(t, handler, bootstrap, "api-admin-team@example.com")
	createHTTPMembership(t, handler, bootstrap, adminUser.ID, "ADMIN")
	adminKey := createHTTPAPIKey(t, handler, bootstrap, "api-admin-team-key", `["admin"]`, adminUser.ID)
	adminMembership := membershipForUser(t, repo, tenantID, adminUser.ID)
	if response := request(t, handler, http.MethodPatch, "/v1/memberships/"+adminMembership.ID, adminKey.Secret, `{"role":"OWNER"}`); response.Code != http.StatusForbidden {
		t.Fatalf("admin assigns OWNER = %d %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodPatch, "/v1/memberships/"+adminMembership.ID, bootstrap, `{"role":"OWNER"}`); response.Code != http.StatusOK {
		t.Fatalf("owner assigns OWNER = %d %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodDelete, "/v1/memberships/"+adminMembership.ID, bootstrap, ""); response.Code != http.StatusNoContent {
		t.Fatalf("remove second owner = %d %s", response.Code, response.Body.String())
	}

	invitee := fmt.Sprintf("api-invitado-%d@example.com", time.Now().UnixNano())
	inviterUser := createHTTPUser(t, handler, bootstrap, "api-inviter@example.com")
	createHTTPMembership(t, handler, bootstrap, inviterUser.ID, "ADMIN")
	inviterKey := createHTTPAPIKey(t, handler, bootstrap, "api-inviter-key", `["admin"]`, inviterUser.ID)
	response := request(t, handler, http.MethodPost, "/v1/invitations", inviterKey.Secret, fmt.Sprintf(`{"email":%q,"role":"CASHIER"}`, invitee))
	if response.Code != http.StatusCreated {
		t.Fatalf("create invitation API = %d %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodPost, "/v1/invitations", inviterKey.Secret, fmt.Sprintf(`{"email":%q,"role":"OWNER"}`, invitee)); response.Code != http.StatusBadRequest {
		t.Fatalf("OWNER invitation API = %d %s", response.Code, response.Body.String())
	}
	if err := mailpkg.NewWorker(repo, mailer).RunOnce(ctx); err != nil {
		t.Fatalf("mail worker: %v", err)
	}
	foundInviteMail := false
	for _, message := range mailer.All() {
		if message.To == invitee && invitationTokenPattern.MatchString(message.TextBody) {
			foundInviteMail = true
		}
	}
	if !foundInviteMail {
		t.Fatal("invitation API did not queue the invitation mail")
	}
	listed := request(t, handler, http.MethodGet, "/v1/invitations", inviterKey.Secret, "")
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), invitee) {
		t.Fatalf("list invitations API = %d %s", listed.Code, listed.Body.String())
	}
	var invitationList struct {
		Items []invitationResponse `json:"items"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &invitationList); err != nil || len(invitationList.Items) != 1 {
		t.Fatalf("invitation list = %+v, %v", invitationList, err)
	}
	if response := request(t, handler, http.MethodDelete, "/v1/invitations/"+invitationList.Items[0].ID, inviterKey.Secret, ""); response.Code != http.StatusNoContent {
		t.Fatalf("revoke invitation API = %d %s", response.Code, response.Body.String())
	}
	listed = request(t, handler, http.MethodGet, "/v1/invitations", inviterKey.Secret, "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), invitee) {
		t.Fatalf("invitations after revoke = %d %s", listed.Code, listed.Body.String())
	}
}
