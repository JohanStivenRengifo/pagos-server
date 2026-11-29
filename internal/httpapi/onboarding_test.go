package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func (f *fakeStore) ListTenantAccounts(_ context.Context, tenantID string) ([]domain.TenantAccount, error) {
	return f.accounts[tenantID], nil
}

func (f *fakeStore) UpdateTenantLifecycle(_ context.Context, tenantID string, input domain.TenantLifecycleUpdate) (domain.Tenant, error) {
	if input.Status == nil && input.Plan == nil && input.APIRateLimit == nil && input.APIRateWindowSeconds == nil {
		return domain.Tenant{}, store.ErrInvalidInput
	}
	f.lifecycleInput = input
	tenant := f.tenants[tenantID]
	if input.Status != nil {
		tenant.Status = *input.Status
	}
	if input.Plan != nil {
		tenant.Plan = *input.Plan
	}
	if input.APIRateLimit != nil {
		tenant.APIRateLimit = *input.APIRateLimit
	}
	if input.APIRateWindowSeconds != nil {
		tenant.APIRateWindowSeconds = *input.APIRateWindowSeconds
	}
	f.lifecycleTenant = tenant
	return tenant, nil
}

func (f *fakeStore) RotateInboundAddress(_ context.Context, _ string, overlapSeconds int64) (string, error) {
	f.rotationOverlap = overlapSeconds
	if f.rotatedAddress == "" {
		f.rotatedAddress = "t_newsecret@in.example.com"
	}
	return f.rotatedAddress, nil
}

func (f *fakeStore) CreateAccountVerificationChallenge(_ context.Context, tenantID, accountID string, _, _ int64) (domain.VerificationChallenge, error) {
	for _, account := range f.accounts[tenantID] {
		if account.ID != accountID {
			continue
		}
		f.challengeTenant = tenantID
		f.challengeAccount = accountID
		f.challenge = domain.VerificationChallenge{
			ID: "16161616-1616-4616-8616-161616161616", TenantID: tenantID, AccountID: accountID,
			AmountCents: 4321, ExpiresAt: time.Now().Add(15 * time.Minute),
		}
		return f.challenge, nil
	}
	return domain.VerificationChallenge{}, store.ErrTenantAccountNotFound
}

func TestSuspendedTenantAPIReturns403BeforeHandlers(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	requests := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/v1/payment-intents", ""},
		{http.MethodPost, "/v1/payment-intents", `{"base_amount_cents":100000}`},
		{http.MethodGet, "/v1/api-keys", ""},
		{http.MethodPost, "/v1/accounts/15151515-1515-4151-8151-151515151515/verification-challenge", ""},
	}
	for _, tt := range requests {
		req := httptestRequest(t, handler, tt.method, tt.path, "key-suspended", tt.body)
		if req.Code != http.StatusForbidden || !strings.Contains(req.Body.String(), "tenant") {
			t.Fatalf("%s %s status=%d body=%s", tt.method, tt.path, req.Code, req.Body.String())
		}
	}
	if fake.lastIntentTenant != "" || fake.challengeTenant != "" {
		t.Fatalf("suspended request reached handlers: intent=%q challenge=%q", fake.lastIntentTenant, fake.challengeTenant)
	}
}

func TestAdminCanUpdateTenantLifecycleAndQuotas(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin)
	body := `{"status":"SUSPENDED","plan":"PRO","api_rate_limit":120,"api_rate_window_seconds":30}`
	response := request(t, handler, http.MethodPatch, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111", admin, body)
	if response.Code != http.StatusOK {
		t.Fatalf("lifecycle status=%d body=%s", response.Code, response.Body.String())
	}
	var payload tenantResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Status != domain.TenantSuspended || payload.Plan != "PRO" || payload.APIRateLimit != 120 || payload.APIRateWindowSeconds != 30 {
		t.Fatalf("lifecycle payload = %+v", payload)
	}
	if fake.lifecycleInput.Status == nil || *fake.lifecycleInput.Status != domain.TenantSuspended {
		t.Fatalf("lifecycle input = %+v", fake.lifecycleInput)
	}
	if response := request(t, handler, http.MethodPatch, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111", admin, `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("empty lifecycle status=%d", response.Code)
	}
}

func TestAdminCanRotateTenantInboundAddress(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin)
	response := request(t, handler, http.MethodPost, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111/inbound-address/rotate", admin, `{"overlap_seconds":60}`)
	if response.Code != http.StatusCreated || fake.rotationOverlap != 60 || !strings.Contains(response.Body.String(), "t_newsecret@in.example.com") {
		t.Fatalf("rotate status=%d overlap=%d body=%s", response.Code, fake.rotationOverlap, response.Body.String())
	}
}

func TestTenantAccountVerificationChallengeIsScoped(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	response := request(t, handler, http.MethodPost, "/v1/accounts/15151515-1515-4151-8151-151515151515/verification-challenge", "key-a", "")
	if response.Code != http.StatusCreated || fake.challengeTenant != "11111111-1111-4111-8111-111111111111" || fake.challengeAccount != "15151515-1515-4151-8151-151515151515" {
		t.Fatalf("challenge status=%d tenant=%q account=%q body=%s", response.Code, fake.challengeTenant, fake.challengeAccount, response.Body.String())
	}
	var payload verificationChallengeResponse
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.AmountCents != 4321 {
		t.Fatalf("challenge amount = %d", payload.AmountCents)
	}
	if response := request(t, handler, http.MethodPost, "/v1/accounts/15151515-1515-4151-8151-151515151515/verification-challenge", "key-b", ""); response.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant challenge status=%d", response.Code)
	}
}

func TestAccountsEndpointExposesVerificationOnlyToOwnerTenant(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	response := request(t, handler, http.MethodGet, "/v1/accounts", "key-a", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"verified":true`) {
		t.Fatalf("accounts status=%d body=%s", response.Code, response.Body.String())
	}
	response = request(t, handler, http.MethodGet, "/v1/accounts", "key-b", "")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), `"verified":true`) {
		t.Fatalf("other accounts status=%d body=%s", response.Code, response.Body.String())
	}
}

func httptestRequest(t *testing.T, handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost && path == "/v1/payment-intents" {
		req.Header.Set("Idempotency-Key", "suspended-order")
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}
