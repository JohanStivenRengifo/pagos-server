package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mailpkg "pagos/internal/mail"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func setupAuthTest(t *testing.T) (*store.Store, http.Handler, *mailpkg.MemoryMailer, string) {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(adminPool.Close)
	schema := fmt.Sprintf("httpapi_auth_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`) })
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	testURL := databaseURL + separator + "search_path=" + schema
	repo, err := store.New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	admin := "auth-integration-admin-token-1234567890"
	mailer := &mailpkg.MemoryMailer{}
	handler := NewWithPersonAuth(repo, admin, mailer)
	return repo, handler, mailer, admin
}

func createTenantAndOwner(t *testing.T, repo *store.Store, handler http.Handler, adminToken, email string) (tenantID, bootstrapKey string) {
	t.Helper()
	resp := request(t, handler, http.MethodPost, "/v1/admin/tenants", adminToken,
		`{"registered_email":"`+email+`","account_suffix":"4321","account_key":"3000000000","inbound_domain":"in.example.com"}`)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create tenant status=%d body=%s", resp.Code, resp.Body.String())
	}
	// parse tenant id and api key
	body := resp.Body.String()
	tenantID = jsonStringField(t, body, "id")
	bootstrapKey = jsonStringField(t, body, "api_key")
	// create user+membership
	userResp := request(t, handler, http.MethodPost, "/v1/users", bootstrapKey, `{"email":"`+email+`","display_name":"Owner"}`)
	if userResp.Code != http.StatusCreated {
		t.Fatalf("create user status=%d body=%s", userResp.Code, userResp.Body.String())
	}
	userID := jsonStringField(t, userResp.Body.String(), "id")
	memResp := request(t, handler, http.MethodPost, "/v1/memberships", bootstrapKey, `{"user_id":"`+userID+`","role":"OWNER"}`)
	if memResp.Code != http.StatusCreated {
		t.Fatalf("create membership status=%d body=%s", memResp.Code, memResp.Body.String())
	}
	return tenantID, bootstrapKey
}

func jsonStringField(t *testing.T, body, field string) string {
	t.Helper()
	re := regexp.MustCompile(`"` + regexp.QuoteMeta(field) + `"\s*:\s*"([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if len(m) < 2 {
		t.Fatalf("field %q not found in %s", field, body)
	}
	return m[1]
}

func extractCSRFAndCookies(t *testing.T, rec *httptest.ResponseRecorder) (csrf string, cookieHeader string) {
	t.Helper()
	body := rec.Body.String()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(body)
	if len(m) > 1 {
		csrf = m[1]
	}
	var cookies []string
	for _, c := range rec.Result().Cookies() {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	cookieHeader = strings.Join(cookies, "; ")
	return
}

func otpLoginReal(t *testing.T, handler http.Handler, mailer *mailpkg.MemoryMailer, email string) (sessionCookie, csrf string) {
	t.Helper()
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf1, cookie1 := extractCSRFAndCookies(t, get)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf1)+"&email="+url.QueryEscape(email)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie1)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("request otp status=%d body=%s", rec.Code, rec.Body.String())
	}
	csrf2, cookie2 := extractCSRFAndCookies(t, rec)
	msgs := mailer.All()
	if len(msgs) == 0 {
		t.Fatal("no otp mail sent")
	}
	codeRe := regexp.MustCompile(`\b(\d{6})\b`)
	m := codeRe.FindStringSubmatch(msgs[len(msgs)-1].TextBody)
	if len(m) < 2 {
		t.Fatalf("no code in mail: %q", msgs[len(msgs)-1].TextBody)
	}
	code := m[1]
	vreq := httptest.NewRequest(http.MethodPost, "/login/verify", strings.NewReader("csrf_token="+url.QueryEscape(csrf2)+"&email="+url.QueryEscape(email)+"&code="+code))
	vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vreq.Header.Set("Cookie", cookie2)
	vrec := httptest.NewRecorder()
	handler.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusSeeOther {
		t.Fatalf("verify status=%d body=%s", vrec.Code, vrec.Body.String())
	}
	for _, c := range vrec.Result().Cookies() {
		if c.Name == "__Host-session" {
			sessionCookie = c.Name + "=" + c.Value
		}
	}
	if sessionCookie == "" {
		t.Fatal("missing __Host-session")
	}
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeReq.Header.Set("Cookie", sessionCookie)
	homeRec := httptest.NewRecorder()
	handler.ServeHTTP(homeRec, homeReq)
	csrf, _ = extractCSRFAndCookies(t, homeRec)
	return sessionCookie, csrf
}

func TestAuthOTPExpirySingleUseAttemptsAndRateLimit(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	email := "owner@example.com"
	createTenantAndOwner(t, repo, handler, admin, email)

	// rate limit: 5/hr
	for i := 0; i < 5; i++ {
		get := httptest.NewRecorder()
		handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
		csrf, cookie := extractCSRFAndCookies(t, get)
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf)+"&email="+url.QueryEscape(email)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	countAfter5 := len(mailer.All())
	// 6th request should be rate limited (no additional mail sent)
	{
		get := httptest.NewRecorder()
		handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
		csrf, cookie := extractCSRFAndCookies(t, get)
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf)+"&email="+url.QueryEscape(email)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("6th request status=%d body=%s", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "rate") || strings.Contains(strings.ToLower(rec.Body.String()), "límite") {
			// no enumeration/rate-limit disclosure desired; message should be generic
			t.Fatalf("response should not disclose rate limit: %s", rec.Body.String())
		}
	}
	if len(mailer.All()) != countAfter5 {
		t.Fatalf("rate limited request should not send mail: got %d want %d", len(mailer.All()), countAfter5)
	}

	// get a fresh code by directly creating challenge through new email? easier: use a different email tenant for single-use/expiry/attempts
	email2 := "owner2@example.com"
	createTenantAndOwner(t, repo, handler, admin, email2)
	mailer2 := &mailpkg.MemoryMailer{}
	handler2 := NewWithPersonAuth(repo, admin, mailer2)

	// request code
	get := httptest.NewRecorder()
	handler2.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf1, cookie1 := extractCSRFAndCookies(t, get)
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf1)+"&email="+url.QueryEscape(email2)))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie1)
	rec := httptest.NewRecorder()
	handler2.ServeHTTP(rec, req)
	csrf2, cookie2 := extractCSRFAndCookies(t, rec)
	msgs := mailer2.All()
	if len(msgs) == 0 { t.Fatal("no mail") }
	codeRe := regexp.MustCompile(`\b(\d{6})\b`)
	code := codeRe.FindStringSubmatch(msgs[0].TextBody)[1]

	// wrong attempts up to max
	for i := 0; i < 5; i++ {
		vreq := httptest.NewRequest(http.MethodPost, "/login/verify", strings.NewReader("csrf_token="+url.QueryEscape(csrf2)+"&email="+url.QueryEscape(email2)+"&code=000000"))
		vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		vreq.Header.Set("Cookie", cookie2)
		vrec := httptest.NewRecorder()
		handler2.ServeHTTP(vrec, vreq)
		if vrec.Code != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d status=%d body=%s", i, vrec.Code, vrec.Body.String())
		}
		csrf2, cookie2 = extractCSRFAndCookies(t, vrec)
	}
	// 6th with correct code should fail (consumed/maxed)
	{
		vreq := httptest.NewRequest(http.MethodPost, "/login/verify", strings.NewReader("csrf_token="+url.QueryEscape(csrf2)+"&email="+url.QueryEscape(email2)+"&code="+code))
		vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		vreq.Header.Set("Cookie", cookie2)
		vrec := httptest.NewRecorder()
		handler2.ServeHTTP(vrec, vreq)
		if vrec.Code != http.StatusUnauthorized {
			t.Fatalf("after max attempts status=%d body=%s", vrec.Code, vrec.Body.String())
		}
	}

	// single use: request new code, verify once ok, second should fail
	email3 := "owner3@example.com"
	createTenantAndOwner(t, repo, handler, admin, email3)
	mailer3 := &mailpkg.MemoryMailer{}
	handler3 := NewWithPersonAuth(repo, admin, mailer3)
	// login once
	_, _ = otpLoginReal(t, handler3, mailer3, email3)
	// get the code that was used - it's the last message
	msgs3 := mailer3.All()
	code3 := codeRe.FindStringSubmatch(msgs3[len(msgs3)-1].TextBody)[1]
	// try to reuse same code
	get3 := httptest.NewRecorder()
	handler3.ServeHTTP(get3, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf3, cookie3 := extractCSRFAndCookies(t, get3)
	vreq := httptest.NewRequest(http.MethodPost, "/login/verify", strings.NewReader("csrf_token="+url.QueryEscape(csrf3)+"&email="+url.QueryEscape(email3)+"&code="+code3))
	vreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vreq.Header.Set("Cookie", cookie3)
	vrec := httptest.NewRecorder()
	handler3.ServeHTTP(vrec, vreq)
	if vrec.Code != http.StatusUnauthorized {
		t.Fatalf("reused code status=%d body=%s", vrec.Code, vrec.Body.String())
	}

	// expiry
	email4 := "owner4@example.com"
	createTenantAndOwner(t, repo, handler, admin, email4)
	mailer4 := &mailpkg.MemoryMailer{}
	handler4 := NewWithPersonAuth(repo, admin, mailer4)
	// request code at "now"
	// expire it in DB
	get4 := httptest.NewRecorder()
	handler4.ServeHTTP(get4, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf4, cookie4 := extractCSRFAndCookies(t, get4)
	r4 := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf4)+"&email="+url.QueryEscape(email4)))
	r4.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r4.Header.Set("Cookie", cookie4)
	rec4 := httptest.NewRecorder()
	handler4.ServeHTTP(rec4, r4)
	csrf4b, cookie4b := extractCSRFAndCookies(t, rec4)
	msgs4 := mailer4.All()
	code4 := codeRe.FindStringSubmatch(msgs4[0].TextBody)[1]
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil { t.Fatal(err) }
	defer adminPool.Close()
	var schema string
	row := adminPool.QueryRow(ctx, `SELECT table_schema FROM information_schema.tables WHERE table_name='otp_challenges' AND table_schema LIKE 'httpapi_auth_%' ORDER BY table_schema DESC LIMIT 1`)
	if err := row.Scan(&schema); err != nil { t.Fatalf("find schema: %v", err) }
	_, err = adminPool.Exec(ctx, fmt.Sprintf(`UPDATE %s.otp_challenges SET created_at = now() - interval '20 minutes', expires_at = now() - interval '10 minutes' WHERE email=$1`, pgx.Identifier{schema}.Sanitize()), email4)
	if err != nil { t.Fatalf("expire: %v", err) }
	vreq4 := httptest.NewRequest(http.MethodPost, "/login/verify", strings.NewReader("csrf_token="+url.QueryEscape(csrf4b)+"&email="+url.QueryEscape(email4)+"&code="+code4))
	vreq4.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vreq4.Header.Set("Cookie", cookie4b)
	vrec4 := httptest.NewRecorder()
	handler4.ServeHTTP(vrec4, vreq4)
	if vrec4.Code != http.StatusUnauthorized {
		t.Fatalf("expired code status=%d body=%s", vrec4.Code, vrec4.Body.String())
	}
}

func TestAuthNoEnumeration(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	emailExists := "exists@example.com"
	createTenantAndOwner(t, repo, handler, admin, emailExists)

	getResp := func(email string) (int, string) {
		get := httptest.NewRecorder()
		handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
		csrf, cookie := extractCSRFAndCookies(t, get)
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf)+"&email="+url.QueryEscape(email)))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Cookie", cookie)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	code1, body1 := getResp(emailExists)
	code2, body2 := getResp("noexiste@example.com")
	if code1 != http.StatusOK || code2 != http.StatusOK {
		t.Fatalf("codes %d %d", code1, code2)
	}
	// Both should show same generic success message
	if !strings.Contains(body1, "Si el correo es válido") || !strings.Contains(body2, "Si el correo es válido") {
		t.Fatalf("no enumeration bodies:\n%s\n---\n%s", body1, body2)
	}
	_ = mailer
}

func TestAuthCSRFRejectsPostWithoutToken(t *testing.T) {
	_, handler, _, _ := setupAuthTest(t)
	// POST /login without CSRF
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("email=test@example.com"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestAuthSessionSurvivesRestartAndLogoutAll(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	email := "owner@example.com"
	createTenantAndOwner(t, repo, handler, admin, email)

	cookie1, csrf1 := otpLoginReal(t, handler, mailer, email)
	// "restart": new handler over same store
	handler2 := NewWithPersonAuth(repo, admin, mailer)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cookie", cookie1)
	rec := httptest.NewRecorder()
	handler2.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("after restart status=%d body=%s", rec.Code, rec.Body.String())
	}

	// create a second session
	cookie2, _ := otpLoginReal(t, handler2, mailer, email)

	// logout all from session1
	// need current csrf for cookie1 on handler2
	home := httptest.NewRequest(http.MethodGet, "/", nil)
	home.Header.Set("Cookie", cookie1)
	homeRec := httptest.NewRecorder()
	handler2.ServeHTTP(homeRec, home)
	csrf1b, _ := extractCSRFAndCookies(t, homeRec)
	if csrf1b == "" { csrf1b = csrf1 }
	logoutReq := httptest.NewRequest(http.MethodPost, "/logout/all", strings.NewReader("csrf_token="+url.QueryEscape(csrf1b)))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Cookie", cookie1)
	logoutRec := httptest.NewRecorder()
	handler2.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther {
		t.Fatalf("logout all status=%d body=%s", logoutRec.Code, logoutRec.Body.String())
	}

	// both cookies should be invalid now
	for i, c := range []string{cookie1, cookie2} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Cookie", c)
		rr := httptest.NewRecorder()
		handler2.ServeHTTP(rr, r)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("session %d after logout all status=%d", i, rr.Code)
		}
		if loc := rr.Header().Get("Location"); loc != "/login" {
			t.Fatalf("session %d redirect=%q", i, loc)
		}
	}
}

func TestAuthUIRejectsAPIKeyLogin(t *testing.T) {
	_, handler, _, _ := setupAuthTest(t)
	// get page
	get := httptest.NewRecorder()
	handler.ServeHTTP(get, httptest.NewRequest(http.MethodGet, "/login", nil))
	csrf, cookie := extractCSRFAndCookies(t, get)
	body := get.Body.String()
	if strings.Contains(strings.ToLower(body), "api key") || strings.Contains(body, `name="api_key"`) {
		t.Fatalf("login page should not have api key field: %s", body)
	}
	// post api_key
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("csrf_token="+url.QueryEscape(csrf)+"&api_key=some-key"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", cookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	// should not create a session
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-session" {
			t.Fatalf("should not create session via api key")
		}
	}
}

func TestAuthSelectBusinessPreservesAbsoluteExpiry(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	email := "multi@example.com"
	tenant1, _ := createTenantAndOwner(t, repo, handler, admin, email)
	resp2 := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"other@example.com","account_suffix":"1234","account_key":"3000000001","inbound_domain":"in2.example.com"}`)
	if resp2.Code != http.StatusCreated { t.Fatalf("tenant2 status=%d body=%s", resp2.Code, resp2.Body.String()) }
	tenant2 := jsonStringField(t, resp2.Body.String(), "id")
	bootstrap2 := jsonStringField(t, resp2.Body.String(), "api_key")
	userResp := request(t, handler, http.MethodPost, "/v1/users", bootstrap2, `{"email":"`+email+`","display_name":"Multi"}`)
	if userResp.Code != http.StatusCreated { t.Fatalf("user2 status=%d body=%s", userResp.Code, userResp.Body.String()) }
	user2ID := jsonStringField(t, userResp.Body.String(), "id")
	memResp := request(t, handler, http.MethodPost, "/v1/memberships", bootstrap2, `{"user_id":"`+user2ID+`","role":"OWNER"}`)
	if memResp.Code != http.StatusCreated { t.Fatalf("mem2 status=%d body=%s", memResp.Code, memResp.Body.String()) }

	sessionCookie, csrf := otpLoginReal(t, handler, mailer, email)
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil { t.Fatal(err) }
	defer adminPool.Close()
	var schema string
	row := adminPool.QueryRow(ctx, `SELECT table_schema FROM information_schema.tables WHERE table_name='person_sessions' AND table_schema LIKE 'httpapi_auth_%' ORDER BY table_schema DESC LIMIT 1`)
	if err := row.Scan(&schema); err != nil { t.Fatalf("find schema: %v", err) }
	var beforeAbs time.Time
	if err := adminPool.QueryRow(ctx, fmt.Sprintf(`SELECT absolute_expires_at FROM %s.person_sessions WHERE email=$1 ORDER BY created_at DESC LIMIT 1`, pgx.Identifier{schema}.Sanitize()), email).Scan(&beforeAbs); err != nil {
		t.Fatalf("before abs: %v", err)
	}
	form := "csrf_token=" + url.QueryEscape(csrf) + "&tenant_id=" + url.QueryEscape(tenant2)
	req := httptest.NewRequest(http.MethodPost, "/sessions/select-business", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", sessionCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther { t.Fatalf("select business status=%d body=%s", rec.Code, rec.Body.String()) }
	var afterAbs time.Time
	if err := adminPool.QueryRow(ctx, fmt.Sprintf(`SELECT absolute_expires_at FROM %s.person_sessions WHERE email=$1 ORDER BY last_activity_at DESC LIMIT 1`, pgx.Identifier{schema}.Sanitize()), email).Scan(&afterAbs); err != nil {
		t.Fatalf("after abs: %v", err)
	}
	if !afterAbs.Equal(beforeAbs) { t.Fatalf("absolute expiry extended: before=%s after=%s", beforeAbs, afterAbs) }
	_ = tenant1
}

func TestAuthLogoutAllWithoutActiveTenantAuditsMemberships(t *testing.T) {
	repo, handler, mailer, admin := setupAuthTest(t)
	email := "multi2@example.com"
	createTenantAndOwner(t, repo, handler, admin, email)
	resp2 := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"other2@example.com","account_suffix":"5678","account_key":"3000000002","inbound_domain":"in3.example.com"}`)
	if resp2.Code != http.StatusCreated { t.Fatalf("tenant2 status=%d body=%s", resp2.Code, resp2.Body.String()) }
	bootstrap2 := jsonStringField(t, resp2.Body.String(), "api_key")
	userResp := request(t, handler, http.MethodPost, "/v1/users", bootstrap2, `{"email":"`+email+`","display_name":"Multi2"}`)
	if userResp.Code != http.StatusCreated { t.Fatalf("user2 status=%d", userResp.Code) }
	user2ID := jsonStringField(t, userResp.Body.String(), "id")
	memResp := request(t, handler, http.MethodPost, "/v1/memberships", bootstrap2, `{"user_id":"`+user2ID+`","role":"OWNER"}`)
	if memResp.Code != http.StatusCreated { t.Fatalf("mem2 status=%d", memResp.Code) }

	sessionCookie, _ := otpLoginReal(t, handler, mailer, email)
	home := httptest.NewRequest(http.MethodGet, "/sessions", nil)
	home.Header.Set("Cookie", sessionCookie)
	homeRec := httptest.NewRecorder()
	handler.ServeHTTP(homeRec, home)
	csrf, _ := extractCSRFAndCookies(t, homeRec)
	logoutReq := httptest.NewRequest(http.MethodPost, "/logout/all", strings.NewReader("csrf_token="+url.QueryEscape(csrf)))
	logoutReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	logoutReq.Header.Set("Cookie", sessionCookie)
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusSeeOther { t.Fatalf("logout all status=%d body=%s", logoutRec.Code, logoutRec.Body.String()) }

	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, os.Getenv("TEST_DATABASE_URL"))
	if err != nil { t.Fatal(err) }
	defer adminPool.Close()
	var schema string
	row := adminPool.QueryRow(ctx, `SELECT table_schema FROM information_schema.tables WHERE table_name='audit_log' AND table_schema LIKE 'httpapi_auth_%' ORDER BY table_schema DESC LIMIT 1`)
	if err := row.Scan(&schema); err != nil { t.Fatalf("find schema: %v", err) }
	var count int
	if err := adminPool.QueryRow(ctx, fmt.Sprintf(`SELECT COUNT(*) FROM %s.audit_log WHERE action='auth.logout_all'`, pgx.Identifier{schema}.Sanitize())).Scan(&count); err != nil { t.Fatalf("count audits: %v", err) }
	if count < 2 {
		ms, mErr := repo.FindUserMembershipsByEmail(ctx, email)
		rows, _ := adminPool.Query(ctx, fmt.Sprintf(`SELECT action, target_type FROM %s.audit_log ORDER BY created_at`, pgx.Identifier{schema}.Sanitize()))
		var acts []string
		if rows != nil { for rows.Next() { var a,b string; _=rows.Scan(&a,&b); acts=append(acts,a) }; rows.Close() }
		t.Fatalf("expected logout_all audited in both tenant memberships, got %d; memberships=%d err=%v actions=%v", count, len(ms), mErr, acts)
	}
}
