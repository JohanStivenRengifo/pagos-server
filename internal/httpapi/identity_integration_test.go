package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestHTTPIdentityLifecycleWithRealStore(t *testing.T) {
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
	schema := fmt.Sprintf("httpapi_identity_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	testURL := databaseURL + separator + "search_path=" + schema
	repo, err := store.New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	admin := "identity-integration-admin-token-1234567890"
	handler := New(repo, admin)

	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"identity-http@example.com","account_suffix":"4321","account_key":"3000000000","inbound_domain":"in.example.com"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("create tenant status = %d, body=%s", response.Code, response.Body.String())
	}
	var tenant tenantResponse
	if err := json.Unmarshal(response.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	bootstrap := tenant.APIKey

	owner := createHTTPUser(t, handler, bootstrap, "owner-http@example.com")
	createHTTPMembership(t, handler, bootstrap, owner.ID, "OWNER")
	cashier := createHTTPUser(t, handler, bootstrap, "cashier-http@example.com")
	createHTTPMembership(t, handler, bootstrap, cashier.ID, "CASHIER")

	ownerKey := createHTTPAPIKey(t, handler, bootstrap, "owner-key", `["admin"]`, owner.ID)
	cashierKey := createHTTPAPIKey(t, handler, bootstrap, "cashier-key", `["admin"]`, cashier.ID)
	if response := request(t, handler, http.MethodPost, "/v1/users", cashierKey.Secret,
		`{"email":"denied-http@example.com","display_name":"Denied"}`); response.Code != http.StatusForbidden {
		t.Fatalf("cashier user administration status = %d, body=%s", response.Code, response.Body.String())
	}
	createdByOwner := createHTTPUser(t, handler, ownerKey.Secret, "owner-created-http@example.com")
	createHTTPMembership(t, handler, ownerKey.Secret, createdByOwner.ID, "VIEWER")

	readKey := createHTTPAPIKey(t, handler, ownerKey.Secret, "read-key", `["intents:read"]`, owner.ID)
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000}`))
	req.Header.Set("Authorization", "Bearer "+readKey.Secret)
	req.Header.Set("Idempotency-Key", "identity-http-order")
	req.Header.Set("Content-Type", "application/json")
	writeRecorder := httptest.NewRecorder()
	handler.ServeHTTP(writeRecorder, req)
	if writeRecorder.Code != http.StatusForbidden {
		t.Fatalf("read key create intent status = %d, body=%s", writeRecorder.Code, writeRecorder.Body.String())
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", readKey.Secret, ""); response.Code != http.StatusOK {
		t.Fatalf("read key list intents status = %d, body=%s", response.Code, response.Body.String())
	}

	response = request(t, handler, http.MethodPost, "/v1/api-keys/"+readKey.ID+"/rotate", ownerKey.Secret, "")
	if response.Code != http.StatusCreated {
		t.Fatalf("rotate status = %d, body=%s", response.Code, response.Body.String())
	}
	var rotated apiKeyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.Secret == readKey.Secret || rotated.ID == readKey.ID {
		t.Fatalf("rotation reused old credentials: old=%+v new=%+v", readKey, rotated)
	}
	for _, secret := range []string{readKey.Secret, rotated.Secret} {
		if response := request(t, handler, http.MethodGet, "/v1/payment-intents", secret, ""); response.Code != http.StatusOK {
			t.Fatalf("overlap key list status = %d, body=%s", response.Code, response.Body.String())
		}
	}
	if response := request(t, handler, http.MethodDelete, "/v1/api-keys/"+rotated.ID, ownerKey.Secret, ""); response.Code != http.StatusNoContent {
		t.Fatalf("revoke status = %d, body=%s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", rotated.Secret, ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key status = %d, body=%s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", readKey.Secret, ""); response.Code != http.StatusOK {
		t.Fatalf("old key after revoke status = %d, body=%s", response.Code, response.Body.String())
	}

	response = request(t, handler, http.MethodGet, "/v1/api-keys", ownerKey.Secret, "")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"secret"`) || strings.Contains(response.Body.String(), "key_hash") {
		t.Fatalf("list keys status=%d body=%s", response.Code, response.Body.String())
	}
	var listed struct {
		Items []apiKeyResponse `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	var sawLastUsed, sawRevoked bool
	for _, key := range listed.Items {
		if key.ID == readKey.ID && key.LastUsedAt != nil {
			sawLastUsed = true
		}
		if key.ID == rotated.ID && key.RevokedAt != nil {
			sawRevoked = true
		}
	}
	if !sawLastUsed || !sawRevoked {
		t.Fatalf("key metadata missing last_used_at/revoked_at: %+v", listed.Items)
	}
	response = request(t, handler, http.MethodGet, "/v1/audit?limit=100&offset=0", ownerKey.Secret, "")
	if response.Code != http.StatusOK {
		t.Fatalf("audit status = %d, body=%s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), bootstrap) || strings.Contains(response.Body.String(), readKey.Secret) || strings.Contains(response.Body.String(), rotated.Secret) {
		t.Fatalf("audit response contains an API key secret: %s", response.Body.String())
	}
	var audit struct {
		Items []auditResponse `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	actions := make(map[string]bool)
	var sawActorAndIP bool
	for _, entry := range audit.Items {
		actions[entry.Action] = true
		if entry.ActorKeyID == ownerKey.ID && entry.ActorUserID == owner.ID && entry.IP == "192.0.2.1" {
			sawActorAndIP = true
		}
		if strings.Contains(entry.TargetID, bootstrap) || strings.Contains(entry.TargetID, readKey.Secret) || strings.Contains(entry.TargetID, rotated.Secret) {
			t.Fatalf("audit target contains a secret: %+v", entry)
		}
	}
	if !sawActorAndIP {
		t.Fatal("audit entries do not record the authenticated user, key and client IP")
	}
	for _, action := range []string{"user.create", "membership.create", "api_key.create", "api_key.rotate", "api_key.revoke"} {
		if !actions[action] {
			t.Errorf("missing audit action %q in %+v", action, audit.Items)
		}
	}
}

func createHTTPUser(t *testing.T, handler http.Handler, token, email string) userResponse {
	t.Helper()
	body := fmt.Sprintf(`{"email":%q,"display_name":"HTTP User"}`, email)
	response := request(t, handler, http.MethodPost, "/v1/users", token, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create user status = %d, body=%s", response.Code, response.Body.String())
	}
	var user userResponse
	if err := json.Unmarshal(response.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	return user
}

func createHTTPMembership(t *testing.T, handler http.Handler, token, userID, role string) {
	t.Helper()
	body := fmt.Sprintf(`{"user_id":%q,"role":%q}`, userID, role)
	response := request(t, handler, http.MethodPost, "/v1/memberships", token, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create membership status = %d, body=%s", response.Code, response.Body.String())
	}
}

func createHTTPAPIKey(t *testing.T, handler http.Handler, token, name, scopes, userID string) apiKeyResponse {
	t.Helper()
	body := fmt.Sprintf(`{"name":%q,"scopes":%s,"created_by_user_id":%q}`, name, scopes, userID)
	response := request(t, handler, http.MethodPost, "/v1/api-keys", token, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create API key status = %d, body=%s", response.Code, response.Body.String())
	}
	var key apiKeyResponse
	if err := json.Unmarshal(response.Body.Bytes(), &key); err != nil {
		t.Fatal(err)
	}
	if key.Secret == "" {
		t.Fatalf("created API key omitted its one-time secret: %+v", key)
	}
	return key
}
