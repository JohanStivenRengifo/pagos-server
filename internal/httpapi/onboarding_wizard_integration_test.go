package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/inbound"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func seedUISession(t *testing.T, repo *store.Store, tenantID, email string, role domain.Role) (cookie string, csrf string) {
	t.Helper()
	raw := fmt.Sprintf("raw-session-%d-%s", time.Now().UnixNano(), role)
	hash := sha256.Sum256([]byte(raw))
	csrf = fmt.Sprintf("csrf-%d-abcdefghijklmnopqrstuvwx", time.Now().UnixNano())
	now := time.Now().UTC()
	scopes := []domain.Scope{domain.ScopeIntentsRead, domain.ScopeIntentsWrite}
	if role == domain.RoleOwner || role == domain.RoleAdmin {
		scopes = append(scopes, domain.ScopeAdmin, domain.ScopeWebhooksManage)
	}
	user, err := repo.CreateUser(context.Background(), store.NewUser{TenantID: tenantID, Email: email, DisplayName: string(role)})
	if err != nil {
		users, lerr := repo.ListUsers(context.Background(), tenantID)
		if lerr != nil {
			t.Fatalf("ListTenantUsers: %v", lerr)
		}
		for _, u := range users {
			if strings.EqualFold(u.Email, email) {
				user = u
				err = nil
				break
			}
		}
		if err != nil {
			t.Fatalf("CreateUser: %v", err)
		}
	}
	if _, err := repo.CreateMembership(context.Background(), store.NewMembership{TenantID: tenantID, UserID: user.ID, Role: role}); err != nil {
		if !errors.Is(err, store.ErrMembershipExists) && !strings.Contains(strings.ToLower(err.Error()), "already exists") {
			t.Fatalf("CreateMembership: %v", err)
		}
	}
	sess := domain.PersonSession{
		Email: email, ActiveTenantID: tenantID, ActiveUserID: user.ID, ActiveRole: role, ActiveScopes: scopes,
		CSRFToken: csrf, CreatedAt: now, LastActivityAt: now,
		InactivityExpiresAt: now.Add(7 * 24 * time.Hour), AbsoluteExpiresAt: now.Add(30 * 24 * time.Hour),
	}
	if _, err := repo.CreatePersonSession(context.Background(), sess, hash); err != nil {
		t.Fatalf("CreatePersonSession: %v", err)
	}
	cookie = domain.SessionCookieName + "=" + raw
	return cookie, csrf
}

func TestOnboardingWizardEndToEndWithRealStore(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	schema := fmt.Sprintf("wizard_e2e_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	sep := "?"
	if strings.Contains(databaseURL, "?") {
		sep = "&"
	}
	repo, err := store.New(ctx, databaseURL+sep+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	admin := "wizard-admin-token-12345678901234567890"
	handler := New(repo, admin)

	// Create tenant via admin API
	resp := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"wizard@example.com","account_suffix":"1111","account_key":"3000000000","inbound_domain":"in.example.com","email_provider":"GMAIL"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create tenant: %d %s", resp.Code, resp.Body.String())
	}
	var tenant tenantResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}

	cookie, csrf := seedUISession(t, repo, tenant.ID, "owner@example.com", domain.RoleOwner)

	// GET onboarding - should be step 1
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /onboarding: %d %s", getRec.Code, getRec.Body.String())
	}
	body := getRec.Body.String()
	if !strings.Contains(body, "Tu negocio") || !strings.Contains(body, "Paso 1") {
		t.Fatalf("missing step 1: %s", body)
	}

	// Step 1: save business
	form := url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_business"}, "business_name": {"Panadería La 7"}, "document_type": {"NIT"}, "document_number": {"900123456-1"}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save_business: %d %s", rec.Code, rec.Body.String())
	}

	// Logo upload is validated and re-encoded to PNG before storage.
	var logo bytes.Buffer
	if err := jpeg.Encode(&logo, image.NewRGBA(image.Rect(0, 0, 6, 6)), nil); err != nil {
		t.Fatal(err)
	}
	var multipartBody bytes.Buffer
	mw := multipart.NewWriter(&multipartBody)
	for _, field := range [][2]string{
		{"csrf_token", csrf}, {"_csrf", csrf}, {"action", "save_business"},
		{"business_name", "Panadería La 7"}, {"document_type", "NIT"}, {"document_number", "900123456-1"},
	} {
		if err := mw.WriteField(field[0], field[1]); err != nil {
			t.Fatal(err)
		}
	}
	logoPart, err := mw.CreateFormFile("logo", "logo.jpg")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logoPart.Write(logo.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPost, "/onboarding", &multipartBody)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Cookie", cookie)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save_business with logo: %d %s", rec.Code, rec.Body.String())
	}
	branding, hasBranding, err := repo.TenantBranding(ctx, tenant.ID)
	if err != nil || !hasBranding || branding.LogoContentType != "image/png" || !bytes.HasPrefix(branding.LogoData, []byte("\x89PNG")) {
		t.Fatalf("logo not re-encoded to png: type=%q bytes=%d err=%v", branding.LogoContentType, len(branding.LogoData), err)
	}

	// Resume after "leaving" - new GET should be step 2
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "Paso 2") || !strings.Contains(getRec.Body.String(), "cuenta Bancolombia") {
		t.Fatalf("should resume at step 2: %s", getRec.Body.String())
	}

	// Step 2: save account
	form = url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_account"}, "last4": {"1111"}, "breb_key_type": {"CELULAR"}, "breb_key": {"3001234567"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save_account: %d %s", rec.Code, rec.Body.String())
	}

	// Step 3: risky provider requires ack
	form = url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_provider"}, "provider": {"OUTLOOK"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("outlook without ack should fail: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "riesgo") {
		t.Fatalf("should show risk message: %s", rec.Body.String())
	}

	// Step 3: acknowledge risk
	form = url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_provider"}, "provider": {"OUTLOOK"}, "acknowledge_risk": {"1"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save_provider ack: %d %s", rec.Code, rec.Body.String())
	}
	riskedTenant, found, err := repo.TenantByID(ctx, tenant.ID)
	if err != nil || !found || riskedTenant.InboundRisk != domain.InboundRiskDKIMBodyModified {
		t.Fatalf("inbound risk = %q, found=%v, err=%v; want %s", riskedTenant.InboundRisk, found, err, domain.InboundRiskDKIMBodyModified)
	}

	// Step 4: page shows inbound address and gmail code text
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	body = getRec.Body.String()
	if !strings.Contains(body, "Código de confirmación de Gmail") {
		t.Fatalf("missing gmail confirmation text: %s", body)
	}
	if !strings.Contains(body, "from:(notificacionesbancolombia.com)") {
		t.Fatalf("missing filter text: %s", body)
	}
	if !strings.Contains(body, "Pega este código en Gmail") {
		t.Fatalf("missing paste code text: %s", body)
	}

	// Invalid Gmail confirmation (bad DKIM) - should be discarded and audited
	badGmail := testutil.SignDKIM(t, "attacker.com", "forwarding-noreply@google.com", tenant.InboundAddress,
		time.Now().UTC().Format(http.TimeFormat), "<bad-gmail@google.com>", "Gmail Forwarding Confirmation",
		"Your confirmation code is 99999999.", []string{"from", "to", "date", "message-id"})
	if err := inbound.NewService(repo, badGmail.LookupTXT).Ingest(ctx, tenant.ID, badGmail.Raw); err != nil {
		t.Fatalf("bad gmail ingest: %v", err)
	}
	// Code should not be stored
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/v1/gmail-confirmation", nil)
	getReq.Header.Set("Authorization", "Bearer "+tenant.APIKey)
	handler.ServeHTTP(getRec, getReq)
	if strings.Contains(getRec.Body.String(), "99999999") {
		t.Fatalf("invalid gmail code should not be stored: %s", getRec.Body.String())
	}
	audits, err := repo.ListAudit(ctx, tenant.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, entry := range audits {
		if entry.Action == "onboarding.gmail_confirmation.rejected" {
			audited = true
			break
		}
	}
	if !audited {
		t.Fatal("invalid gmail confirmation was not audited")
	}

	// Valid Gmail confirmation
	goodGmail := testutil.SignDKIM(t, "google.com", "forwarding-noreply@google.com", tenant.InboundAddress,
		time.Now().UTC().Format(http.TimeFormat), "<good-gmail@google.com>", "Gmail Forwarding Confirmation",
		"Your confirmation code is 12345678.", []string{"from", "to", "date", "message-id"})
	if err := inbound.NewService(repo, goodGmail.LookupTXT).Ingest(ctx, tenant.ID, goodGmail.Raw); err != nil {
		t.Fatalf("good gmail ingest: %v", err)
	}
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/v1/gmail-confirmation", nil)
	getReq.Header.Set("Authorization", "Bearer "+tenant.APIKey)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "12345678") {
		t.Fatalf("valid gmail code missing: %s", getRec.Body.String())
	}

	// Advance to step 5
	form = url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"advance_gmail"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("advance_gmail: %d %s", rec.Code, rec.Body.String())
	}

	// Step 5: start verification
	form = url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"start_verification"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK && rec.Code != http.StatusSeeOther {
		t.Fatalf("start_verification: %d %s", rec.Code, rec.Body.String())
	}

	// Read page - should show amount in $1.001-$1.099 range
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	body = getRec.Body.String()
	if !strings.Contains(body, "Paso 5") {
		t.Fatalf("should be at step 5: %s", body)
	}

	// Find the active challenge amount from DB
	accounts, err := repo.ListTenantAccounts(ctx, tenant.ID)
	if err != nil || len(accounts) == 0 {
		t.Fatalf("accounts: %v %v", accounts, err)
	}
	ch, found, err := repo.LatestActiveVerificationChallenge(ctx, tenant.ID, accounts[0].ID)
	if err != nil || !found {
		t.Fatalf("challenge: %v %v", found, err)
	}
	if ch.AmountCents < 100100 || ch.AmountCents > 109900 {
		t.Fatalf("amount out of range: %d", ch.AmountCents)
	}

	// Simulate an authentic transfer matching amount, last4 and the registered key.
	now := time.Now().UTC().In(time.FixedZone("Bogota", -5*60*60)).Add(time.Minute)
	pesos := ch.AmountCents / 100
	amt := fmt.Sprintf("%d,%03d.%02d", pesos/1000, pesos%1000, ch.AmountCents%100)
	msgBody := fmt.Sprintf(`<html><body><b>Bancolombia: Johan, recibiste una transferencia de PAGADOR UNO EJEMPLO por $%s en tu cuenta *1111 conectada a la llave 3001234567 el %s a las %s. Con llaves es de una y gratis.</b></body></html>`,
		amt, now.Format("02/01/06"), now.Format("15:04"))
	match := testutil.SignDKIMWithContentType(t, "notificacionesbancolombia.com", "alertasynotificaciones@ayn.notificacionesbancolombia.com", tenant.RegisteredEmail, time.Now().UTC().Format(http.TimeFormat), "<wizard-verify-match@example.com>", "Bancolombia", msgBody, "text/html; charset=UTF-8", []string{"from", "to", "date", "message-id"})
	if err := inbound.NewService(repo, match.LookupTXT).Ingest(ctx, tenant.ID, match.Raw); err != nil {
		t.Fatalf("verify ingest: %v", err)
	}

	// Account should be verified
	accounts, _ = repo.ListTenantAccounts(ctx, tenant.ID)
	if len(accounts) == 0 || !accounts[0].Verified {
		t.Fatalf("account not verified: %+v", accounts)
	}

	// GET should show verified and CTA
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	body = getRec.Body.String()
	if !strings.Contains(body, "verificada") {
		t.Fatalf("missing verified: %s", body)
	}
	if !strings.Contains(body, "Crear mi primer cobro") {
		t.Fatalf("missing CTA: %s", body)
	}

	// Finish the wizard: the completed state is persisted and the panel renders.
	form = url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"complete_onboarding"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/intents" {
		t.Fatalf("complete_onboarding: %d location=%q body=%s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	wizard, found, err := repo.GetOnboardingWizard(ctx, tenant.ID)
	if err != nil || !found || wizard.CompletedAt == nil {
		t.Fatalf("wizard not completed: %+v found=%v err=%v", wizard, found, err)
	}
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	body = getRec.Body.String()
	if !strings.Contains(body, "Onboarding completado") {
		t.Fatalf("missing completed panel: %s", body)
	}
	if strings.Contains(body, "Paso 5: Prueba de verificación") {
		t.Fatalf("completed wizard still renders the step panel: %s", body)
	}
}

func TestOnboardingWizardResumeAfterNewSession(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	schema := fmt.Sprintf("wizard_resume_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	sep := "?"
	if strings.Contains(databaseURL, "?") {
		sep = "&"
	}
	repo, err := store.New(ctx, databaseURL+sep+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	handler := New(repo, "wizard-admin-token-12345678901234567890")
	resp := request(t, handler, http.MethodPost, "/v1/admin/tenants", "wizard-admin-token-12345678901234567890",
		`{"registered_email":"resume@example.com","account_suffix":"2222","account_key":"3000000002","inbound_domain":"in.example.com","email_provider":"GMAIL"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create: %d", resp.Code)
	}
	var tenant tenantResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := seedUISession(t, repo, tenant.ID, "owner@example.com", domain.RoleOwner)
	form := url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_business"}, "business_name": {"Negocio"}, "document_type": {"CEDULA"}, "document_number": {"12345678"}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}

	// New session (simulates close session / login again)
	cookie2, _ := seedUISession(t, repo, tenant.ID, "owner@example.com", domain.RoleOwner)
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie2)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "Paso 2") {
		t.Fatalf("should resume at step 2 after new session: %s", getRec.Body.String())
	}
}

func TestOnboardingWizardDiagnosisScenarios(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	schema := fmt.Sprintf("wizard_diag_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	sep := "?"
	if strings.Contains(databaseURL, "?") {
		sep = "&"
	}
	repo, err := store.New(ctx, databaseURL+sep+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	admin := "wizard-admin-token-12345678901234567890"
	handler := New(repo, admin)
	resp := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"diag@example.com","account_suffix":"3333","account_key":"3000000003","inbound_domain":"in.example.com","email_provider":"GMAIL"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create: %d", resp.Code)
	}
	var tenant tenantResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	cookie, csrf := seedUISession(t, repo, tenant.ID, "owner@example.com", domain.RoleOwner)

	// Move to step 5 quickly
	post := func(vals url.Values) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		handler.ServeHTTP(rec, req)
		return rec
	}
	post(url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_business"}, "business_name": {"N"}, "document_type": {"NIT"}, "document_number": {"900123456"}})
	post(url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_account"}, "last4": {"3333"}, "breb_key_type": {"CELULAR"}, "breb_key": {"3001234567"}})
	post(url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"save_provider"}, "provider": {"GMAIL"}})
	post(url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"advance_gmail"}})

	// Mail that arrived before the attempt started must not count for its diagnosis.
	old := testutil.SignDKIM(t, "attacker.com", "forwarding-noreply@google.com", tenant.InboundAddress,
		time.Now().UTC().Format(http.TimeFormat), "<old-diag@google.com>", "Gmail Forwarding Confirmation", "code 11111111", []string{"from", "to", "date", "message-id"})
	if err := inbound.NewService(repo, old.LookupTXT).Ingest(ctx, tenant.ID, old.Raw); err != nil {
		t.Fatalf("old ingest: %v", err)
	}
	post(url.Values{"csrf_token": {csrf}, "_csrf": {csrf}, "action": {"start_verification"}})

	// No mail arrived since the attempt started, even though an older mail exists
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "No ha llegado ningún correo") {
		t.Fatalf("no-mail diagnosis missing: %s", getRec.Body.String())
	}

	// DKIM failed diagnosis: send a gmail confirmation with invalid DKIM (wrong signer)
	bad := testutil.SignDKIM(t, "attacker.com", "forwarding-noreply@google.com", tenant.InboundAddress,
		time.Now().UTC().Format(http.TimeFormat), "<bad-diag@google.com>", "Gmail Forwarding Confirmation", "code 12345678", []string{"from", "to", "date", "message-id"})
	_ = inbound.NewService(repo, bad.LookupTXT).Ingest(ctx, tenant.ID, bad.Raw)
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "falló la verificación DKIM") {
		t.Fatalf("dkim diagnosis missing: %s", getRec.Body.String())
	}

	// Account mismatch diagnosis: authentic message for wrong account
	now := time.Now().UTC().In(time.FixedZone("Bogota", -5*60*60)).Add(2 * time.Minute)
	amt := "1.00"
	msgBody := fmt.Sprintf(`<html><body><b>Bancolombia: Johan, recibiste una transferencia de X por $%s en tu cuenta *9999 conectada a la llave 3999999999 el %s a las %s. Con llaves es de una y gratis.</b></body></html>`, amt, now.Format("02/01/06"), now.Format("15:04"))
	mismatch := testutil.SignDKIMWithContentType(t, "notificacionesbancolombia.com", "alertasynotificaciones@ayn.notificacionesbancolombia.com", tenant.RegisteredEmail, time.Now().UTC().Format(http.TimeFormat), "<mismatch-diag@example.com>", "Bancolombia", msgBody, "text/html; charset=UTF-8", []string{"from", "to", "date", "message-id"})
	_ = inbound.NewService(repo, mismatch.LookupTXT).Ingest(ctx, tenant.ID, mismatch.Raw)
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "no coincide con la cuenta registrada") {
		t.Fatalf("account mismatch diagnosis missing: %s", getRec.Body.String())
	}

	// Timeout diagnosis: expire the pending challenge; the page should say the window ran out.
	tx, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SET LOCAL search_path TO `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE account_verification_challenges SET expires_at=created_at + (now() - created_at)/2 WHERE tenant_id=$1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	getRec = httptest.NewRecorder()
	getReq = httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cookie)
	handler.ServeHTTP(getRec, getReq)
	if !strings.Contains(getRec.Body.String(), "Se agotó el tiempo de la prueba") {
		t.Fatalf("timeout diagnosis missing: %s", getRec.Body.String())
	}
}

func TestOnboardingWizardRoleRestrictions(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	schema := fmt.Sprintf("wizard_roles_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	sep := "?"
	if strings.Contains(databaseURL, "?") {
		sep = "&"
	}
	repo, err := store.New(ctx, databaseURL+sep+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	admin := "wizard-admin-token-12345678901234567890"
	handler := New(repo, admin)
	resp := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"roles@example.com","account_suffix":"4444","account_key":"3000000004","inbound_domain":"in.example.com","email_provider":"GMAIL"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create: %d", resp.Code)
	}
	var tenant tenantResponse
	if err := json.Unmarshal(resp.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}

	cashierCookie, cashierCSRF := seedUISession(t, repo, tenant.ID, "cashier@example.com", domain.RoleCashier)
	// Onboarding includes bank accounts and business settings: ADMIN/OWNER only.
	getRec := httptest.NewRecorder()
	getReq := httptest.NewRequest(http.MethodGet, "/onboarding", nil)
	getReq.Header.Set("Cookie", cashierCookie)
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusForbidden {
		t.Fatalf("cashier GET /onboarding = %d, want 403", getRec.Code)
	}
	form := url.Values{"csrf_token": {cashierCSRF}, "_csrf": {cashierCSRF}, "action": {"save_business"}, "business_name": {"X"}, "document_type": {"NIT"}, "document_number": {"900123456"}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cashierCookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cashier should be forbidden: %d %s", rec.Code, rec.Body.String())
	}

	ownerCookie, ownerCSRF := seedUISession(t, repo, tenant.ID, "owner@example.com", domain.RoleOwner)
	form = url.Values{"csrf_token": {ownerCSRF}, "_csrf": {ownerCSRF}, "action": {"save_business"}, "business_name": {"Negocio"}, "document_type": {"NIT"}, "document_number": {"900123456"}}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/onboarding", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", ownerCookie)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("owner save_business = %d %s, want redirect", rec.Code, rec.Body.String())
	}
}
