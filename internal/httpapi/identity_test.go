package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func (f *fakeStore) ResolveAPIKey(_ context.Context, key string) (domain.APIKeyResolution, bool, error) {
	resolution, ok := f.resolutions[key]
	if !ok || f.revoked[resolution.KeyID] {
		return domain.APIKeyResolution{}, false, nil
	}
	return resolution, true, nil
}

func (f *fakeStore) CreateUser(_ context.Context, input domain.NewUser) (domain.User, error) {
	user := domain.User{
		ID:       fmt.Sprintf("55555555-5555-4555-8555-%012d", len(f.users[input.TenantID])+1),
		TenantID: input.TenantID, Email: strings.ToLower(strings.TrimSpace(input.Email)),
		DisplayName: input.DisplayName, CreatedAt: time.Now().UTC(),
	}
	f.users[input.TenantID] = append(f.users[input.TenantID], user)
	return user, nil
}

func (f *fakeStore) ListUsers(_ context.Context, tenantID string) ([]domain.User, error) {
	return f.users[tenantID], nil
}

func (f *fakeStore) CreateMembership(_ context.Context, input domain.NewMembership) (domain.Membership, error) {
	membership := domain.Membership{
		ID:       fmt.Sprintf("66666666-6666-4666-8666-%012d", len(f.memberships[input.TenantID])+1),
		TenantID: input.TenantID, UserID: input.UserID, Role: input.Role, CreatedAt: time.Now().UTC(),
	}
	f.memberships[input.TenantID] = append(f.memberships[input.TenantID], membership)
	return membership, nil
}

func (f *fakeStore) ListMemberships(_ context.Context, tenantID string) ([]domain.Membership, error) {
	return f.memberships[tenantID], nil
}

func (f *fakeStore) CreateAPIKey(_ context.Context, input domain.NewAPIKey) (domain.CreatedAPIKey, error) {
	n := len(f.apiKeys[input.TenantID]) + 1
	key := domain.APIKey{
		ID: fmt.Sprintf("33333333-3333-4333-8333-%012d", n), TenantID: input.TenantID,
		Name: input.Name, Prefix: fmt.Sprintf("pag_%08x", n), Scopes: input.Scopes,
		CreatedByUserID: input.CreatedByUserID, CreatedAt: time.Now().UTC(),
	}
	f.apiKeys[input.TenantID] = append(f.apiKeys[input.TenantID], key)
	secret := fmt.Sprintf("created-secret-%d", n)
	f.resolutions[secret] = domain.APIKeyResolution{Tenant: store.Tenant{ID: input.TenantID, Status: domain.TenantActive}, KeyID: key.ID, Scopes: key.Scopes, UserID: key.CreatedByUserID}
	return domain.CreatedAPIKey{APIKey: key, Secret: secret}, nil
}

func (f *fakeStore) ListAPIKeys(_ context.Context, tenantID string) ([]domain.APIKey, error) {
	return f.apiKeys[tenantID], nil
}

func (f *fakeStore) RotateAPIKey(_ context.Context, tenantID, keyID string) (domain.CreatedAPIKey, error) {
	for _, key := range f.apiKeys[tenantID] {
		if key.ID != keyID {
			continue
		}
		n := len(f.apiKeys[tenantID]) + 1
		rotated := key
		rotated.ID = fmt.Sprintf("44444444-4444-4444-8444-%012d", n)
		rotated.Prefix = fmt.Sprintf("pag_%08x", n)
		rotated.CreatedAt = time.Now().UTC()
		f.apiKeys[tenantID] = append(f.apiKeys[tenantID], rotated)
		secret := fmt.Sprintf("rotated-secret-%d", n)
		f.resolutions[secret] = domain.APIKeyResolution{Tenant: store.Tenant{ID: tenantID, Status: domain.TenantActive}, KeyID: rotated.ID, Scopes: rotated.Scopes, UserID: rotated.CreatedByUserID}
		return domain.CreatedAPIKey{APIKey: rotated, Secret: secret}, nil
	}
	return domain.CreatedAPIKey{}, store.ErrAPIKeyNotFound
}

func (f *fakeStore) RevokeAPIKey(_ context.Context, tenantID, keyID string) error {
	for _, key := range f.apiKeys[tenantID] {
		if key.ID == keyID {
			f.revoked[keyID] = true
			return nil
		}
	}
	return store.ErrAPIKeyNotFound
}

func (f *fakeStore) AppendAudit(_ context.Context, entry domain.AuditEntry) error {
	f.audit[entry.TenantID] = append(f.audit[entry.TenantID], entry)
	return nil
}

func (f *fakeStore) ListAudit(_ context.Context, tenantID string, limit, offset int) ([]domain.AuditEntry, error) {
	entries := f.audit[tenantID]
	if offset > len(entries) {
		return []domain.AuditEntry{}, nil
	}
	end := offset + limit
	if end > len(entries) {
		end = len(entries)
	}
	return entries[offset:end], nil
}

func TestTenantRoutesEnforceScopes(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")

	postIntent := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Idempotency-Key", "scope-order")
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	if got := postIntent("key-read").Code; got != http.StatusForbidden {
		t.Fatalf("read-only key create intent status = %d, want 403", got)
	}
	if got := postIntent("key-write").Code; got != http.StatusCreated {
		t.Fatalf("write key create intent status = %d, want 201", got)
	}
	for _, path := range []string{"/v1/payment-intents", "/v1/inbound-messages", "/v1/gmail-confirmation"} {
		if got := request(t, handler, http.MethodGet, path, "key-write", "").Code; got != http.StatusForbidden {
			t.Fatalf("write-only key GET %s status = %d, want 403", path, got)
		}
		if got := request(t, handler, http.MethodGet, path, "key-read", "").Code; got != http.StatusOK {
			t.Fatalf("read key GET %s status = %d, want 200", path, got)
		}
	}
}

func TestAPIKeyManagementRequiresAdminScope(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/api-keys", "key-read", "").Code; got != http.StatusForbidden {
		t.Fatalf("read key list API keys status = %d, want 403", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/api-keys", "key-cashier", "").Code; got != http.StatusForbidden {
		t.Fatalf("cashier list API keys status = %d, want 403", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/api-keys", "key-orphan", "").Code; got != http.StatusForbidden {
		t.Fatalf("user-bound key without a membership status = %d, want 403", got)
	}
	response := request(t, handler, http.MethodGet, "/v1/api-keys", "key-a", "")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "secret") || strings.Contains(response.Body.String(), "key_hash") {
		t.Fatalf("admin list API keys status=%d body=%s", response.Code, response.Body.String())
	}
	if got := request(t, handler, http.MethodPost, "/v1/api-keys", "key-read", `{"name":"ci","scopes":["intents:read"]}`).Code; got != http.StatusForbidden {
		t.Fatalf("read key create API key status = %d, want 403", got)
	}
	response = request(t, handler, http.MethodPost, "/v1/api-keys", "key-a", `{"name":"ci","scopes":["intents:read"]}`)
	if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create API key status=%d body=%s", response.Code, response.Body.String())
	}
	var created struct {
		ID     string   `json:"id"`
		Secret string   `json:"secret"`
		Prefix string   `json:"prefix"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.Secret == "" || !strings.HasPrefix(created.Prefix, "pag_") || len(created.Scopes) != 1 || created.Scopes[0] != "intents:read" {
		t.Fatalf("created API key payload = %+v", created)
	}
	if got := request(t, handler, http.MethodPost, "/v1/api-keys", "key-a", `{"name":"bad","scopes":["intents:delete"]}`).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid scope status = %d, want 400", got)
	}
}

func TestAPIKeyRotationAndRevocationRoutes(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	response := request(t, handler, http.MethodPost, "/v1/api-keys", "key-a", `{"name":"ci","scopes":["intents:read"]}`)
	var created struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	response = request(t, handler, http.MethodPost, "/v1/api-keys/"+created.ID+"/rotate", "key-a", "")
	if response.Code != http.StatusCreated {
		t.Fatalf("rotate status = %d, body=%s", response.Code, response.Body.String())
	}
	var rotated struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.Secret == created.Secret || rotated.ID == created.ID {
		t.Fatalf("rotation reused old credentials: created=%+v rotated=%+v", created, rotated)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", created.Secret, "").Code; got != http.StatusOK {
		t.Fatalf("old key after rotation status = %d, want 200", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", rotated.Secret, "").Code; got != http.StatusOK {
		t.Fatalf("new key after rotation status = %d, want 200", got)
	}
	if got := request(t, handler, http.MethodDelete, "/v1/api-keys/"+rotated.ID, "key-a", "").Code; got != http.StatusNoContent {
		t.Fatalf("revoke status = %d, want 204", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", rotated.Secret, "").Code; got != http.StatusUnauthorized {
		t.Fatalf("revoked key status = %d, want 401", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", created.Secret, "").Code; got != http.StatusOK {
		t.Fatalf("old key after revoking replacement status = %d, want 200", got)
	}
}

func TestUserAndMembershipAdministrationRequiresOwnerOrAdminRole(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	userBody := `{"email":"new@example.com","display_name":"New User"}`
	if got := request(t, handler, http.MethodPost, "/v1/users", "key-cashier", userBody).Code; got != http.StatusForbidden {
		t.Fatalf("cashier create user status = %d, want 403", got)
	}
	response := request(t, handler, http.MethodPost, "/v1/users", "key-owner", userBody)
	if response.Code != http.StatusCreated {
		t.Fatalf("owner create user status = %d, body=%s", response.Code, response.Body.String())
	}
	var user struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &user); err != nil {
		t.Fatal(err)
	}
	membershipBody := fmt.Sprintf(`{"user_id":%q,"role":"CASHIER"}`, user.ID)
	if got := request(t, handler, http.MethodPost, "/v1/memberships", "key-cashier", membershipBody).Code; got != http.StatusForbidden {
		t.Fatalf("cashier create membership status = %d, want 403", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/memberships", "key-owner", membershipBody).Code; got != http.StatusCreated {
		t.Fatalf("owner create membership status = %d, want 201", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/memberships", "key-owner", fmt.Sprintf(`{"user_id":%q,"role":"SUPERUSER"}`, user.ID)).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid role status = %d, want 400", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/users", "key-read", "").Code; got != http.StatusForbidden {
		t.Fatalf("read key list users status = %d, want 403", got)
	}
}

func TestAuditEndpointRequiresAdminScope(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/audit?limit=10&offset=0", "key-read", "").Code; got != http.StatusForbidden {
		t.Fatalf("read key audit status = %d, want 403", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/audit?limit=10&offset=0", "key-a", "").Code; got != http.StatusOK {
		t.Fatalf("admin audit status = %d, want 200", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/audit?limit=0", "key-a", "").Code; got != http.StatusBadRequest {
		t.Fatalf("invalid audit pagination status = %d, want 400", got)
	}
}

func TestIdentityRoutesReturnNotFoundForMissingRecords(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	missing := "77777777-7777-4777-8777-777777777777"
	if response := request(t, handler, http.MethodDelete, "/v1/api-keys/"+missing, "key-a", ""); response.Code != http.StatusNotFound {
		t.Fatalf("missing revoke status = %d, body=%s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodPost, "/v1/api-keys/"+missing+"/rotate", "key-a", ""); response.Code != http.StatusNotFound {
		t.Fatalf("missing rotate status = %d, body=%s", response.Code, response.Body.String())
	}
}
