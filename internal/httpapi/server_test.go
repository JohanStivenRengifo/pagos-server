package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/store"
)

type fakeStore struct {
	pingErr          error
	tenants          map[string]store.Tenant
	created          store.CreatedTenant
	createErr        error
	intents          map[string]store.PaymentIntent
	createIntentErr  error
	lastIntentTenant string
	inbound          map[string]store.InboundMessage
	gmailCode        string
	gmailOK          bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		tenants: map[string]store.Tenant{
			"key-a": {ID: "tenant-a", RegisteredEmail: "a@example.com", AccountSuffix: "4321"},
			"key-b": {ID: "tenant-b", RegisteredEmail: "b@example.com", AccountSuffix: "9876"},
		},
		intents: map[string]store.PaymentIntent{
			"intent-a": {ID: "intent-a", TenantID: "tenant-a", ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)},
		},
		inbound: map[string]store.InboundMessage{
			"message-a": {ID: "message-a", TenantID: "tenant-a", Source: "bancolombia", Status: "REVIEW", RawMessage: []byte("raw-a"), ReceivedAt: time.Now()},
		},
		gmailCode: "12345678",
		gmailOK:   true,
	}
}

func (f *fakeStore) Ping(context.Context) error { return f.pingErr }

func (f *fakeStore) TenantByAPIKey(_ context.Context, key string) (store.Tenant, bool, error) {
	tenant, ok := f.tenants[key]
	return tenant, ok, nil
}

func (f *fakeStore) CreateTenant(_ context.Context, input store.NewTenant) (store.CreatedTenant, error) {
	f.created = store.CreatedTenant{Tenant: store.Tenant{ID: "tenant-new", RegisteredEmail: input.RegisteredEmail, AccountSuffix: input.AccountSuffix}, InboundAddress: "t_secret@in.example.com", APIKey: "new-key"}
	return f.created, f.createErr
}

func (f *fakeStore) CreatePaymentIntent(_ context.Context, tenantID, _ string, _ int64, _ time.Duration) (store.PaymentIntent, error) {
	f.lastIntentTenant = tenantID
	if f.createIntentErr != nil {
		return store.PaymentIntent{}, f.createIntentErr
	}
	return store.PaymentIntent{ID: "intent-new", TenantID: tenantID, ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}, nil
}

func (f *fakeStore) GetPaymentIntent(_ context.Context, tenantID, id string) (store.PaymentIntent, bool, error) {
	intent, ok := f.intents[id]
	if !ok || intent.TenantID != tenantID {
		return store.PaymentIntent{}, false, nil
	}
	return intent, true, nil
}

func (f *fakeStore) ListPaymentIntents(_ context.Context, tenantID string, _, _ int) ([]store.PaymentIntent, error) {
	var result []store.PaymentIntent
	for _, intent := range f.intents {
		if intent.TenantID == tenantID {
			result = append(result, intent)
		}
	}
	return result, nil
}

func (f *fakeStore) GetInboundMessage(_ context.Context, tenantID, id string) (store.InboundMessage, bool, error) {
	message, ok := f.inbound[id]
	if !ok || message.TenantID != tenantID {
		return store.InboundMessage{}, false, nil
	}
	return message, true, nil
}

func (f *fakeStore) ListInboundMessages(_ context.Context, tenantID, _ string, _, _ int) ([]store.InboundMessage, error) {
	var result []store.InboundMessage
	for _, message := range f.inbound {
		if message.TenantID == tenantID {
			result = append(result, message)
		}
	}
	return result, nil
}

func (f *fakeStore) LatestGmailConfirmation(_ context.Context, tenantID string, _ time.Time) (string, bool, error) {
	return f.gmailCode, f.gmailOK && tenantID == "tenant-a", nil
}

func request(t *testing.T, handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestHealthChecksDatabase(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/health", "", "").Code; got != http.StatusOK {
		t.Fatalf("health status = %d", got)
	}
	fake.pingErr = errors.New("database down")
	if got := request(t, handler, http.MethodGet, "/v1/health", "", "").Code; got != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy status = %d", got)
	}
}

func TestAdminCreationRequiresAdminToken(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin)
	body := `{"registered_email":"new@example.com","account_suffix":"4321","inbound_domain":"in.example.com"}`
	if got := request(t, handler, http.MethodPost, "/v1/admin/tenants", "", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("missing admin token status = %d", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/admin/tenants", "wrong", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("wrong admin token status = %d", got)
	}
	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create tenant status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["inbound_address"] != "t_secret@in.example.com" || payload["api_key"] != "new-key" {
		t.Fatalf("create tenant payload = %+v", payload)
	}
}

func TestTenantEndpointsRequireAPIKey(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", "", "").Code; got != http.StatusUnauthorized {
		t.Fatalf("missing API key status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", "wrong", "").Code; got != http.StatusUnauthorized {
		t.Fatalf("wrong API key status = %d", got)
	}
}

func TestCreatePaymentIntentRequiresIdempotencyKey(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000,"expires_in_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key status = %d", response.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000,"expires_in_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "order-1")
	req.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusCreated || fake.lastIntentTenant != "tenant-a" {
		t.Fatalf("create intent status=%d tenant=%q body=%s", response.Code, fake.lastIntentTenant, response.Body.String())
	}
}

func TestCreatePaymentIntentMapsExhaustionToConflict(t *testing.T) {
	fake := newFakeStore()
	fake.createIntentErr = store.ErrNoUniqueAmount
	handler := New(fake, "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000,"expires_in_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "order-1")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusConflict {
		t.Fatalf("exhaustion status = %d", response.Code)
	}
}

func TestTenantCannotReadAnotherTenantsRecords(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents/intent-a", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("cross-tenant intent status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/inbound-messages/message-a", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("cross-tenant message status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents/intent-a", "key-a", "").Code; got != http.StatusOK {
		t.Fatalf("own intent status = %d", got)
	}
}

func TestInboundListOmitsRawEmailButDetailIncludesIt(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	list := request(t, handler, http.MethodGet, "/v1/inbound-messages", "key-a", "")
	if list.Code != http.StatusOK {
		t.Fatalf("list status = %d", list.Code)
	}
	if strings.Contains(list.Body.String(), "raw_message") || strings.Contains(list.Body.String(), "cmF3LWE") {
		t.Fatalf("list response contains raw email: %s", list.Body.String())
	}
	detail := request(t, handler, http.MethodGet, "/v1/inbound-messages/message-a", "key-a", "")
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "raw_message") || !strings.Contains(detail.Body.String(), "cmF3LWE") {
		t.Fatalf("detail response missing raw email: status=%d body=%s", detail.Code, detail.Body.String())
	}
}

func TestGmailConfirmationIsTenantScoped(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/gmail-confirmation", "key-a", "").Code; got != http.StatusOK {
		t.Fatalf("own Gmail code status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/gmail-confirmation", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("other tenant Gmail code status = %d", got)
	}
}

func TestHandlersRejectMalformedOversizedAndUnknownJSON(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	for _, body := range []string{`{`, `{"base_amount_cents":1,"expires_in_seconds":3600,"unknown":true}`, strings.Repeat("x", 16<<10)} {
		req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer key-a")
		req.Header.Set("Idempotency-Key", "order-1")
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid body status = %d, size=%d", response.Code, len(body))
		}
	}
}
