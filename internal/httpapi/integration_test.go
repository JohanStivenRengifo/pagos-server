package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/observability"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestHTTPIntegrationWithRealStore(t *testing.T) {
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
	schema := fmt.Sprintf("httpapi_test_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+schema+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	testURL := databaseURL + separator + "search_path=" + schema
	cfg, err := pgxpool.ParseConfig(testURL)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo, err := store.New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	metrics := observability.NewMailMetrics()
	admin := "integration-admin-token-1234567890"
	handler := New(repo, admin, metrics)

	if response := request(t, handler, http.MethodGet, "/v1/health", "", ""); response.Code != http.StatusOK {
		t.Fatalf("health status = %d", response.Code)
	}
	if response := request(t, handler, http.MethodGet, "/v1/admin/mail-metrics", admin, ""); response.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", response.Code)
	}

	createBody := `{"registered_email":"integration@example.com","account_suffix":"1111","account_key":"3000000000","inbound_domain":"in.example.com","email_provider":"OUTLOOK","intent_ttl_seconds":1800,"grace_window_seconds":3600}`
	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin, createBody)
	if response.Code != http.StatusCreated {
		t.Fatalf("create tenant status = %d, body=%s", response.Code, response.Body.String())
	}
	var tenant tenantResponse
	if err := json.Unmarshal(response.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	if tenant.APIKey == "" || tenant.InboundAddress == "" || !tenant.OutlookWarning || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("tenant response = %+v cache=%q", tenant, response.Header().Get("Cache-Control"))
	}

	policyBody := `{"policies":[{"from_domain":"ayn.notificacionesbancolombia.com","dkim_domain":"notificacionesbancolombia.com"}]}`
	if response := request(t, handler, http.MethodPut, "/v1/admin/tenants/"+tenant.ID+"/mail-policy", admin, policyBody); response.Code != http.StatusOK {
		t.Fatalf("update policy status = %d, body=%s", response.Code, response.Body.String())
	}
	storedTenant, ok, err := repo.TenantByID(ctx, tenant.ID)
	if err != nil || !ok || len(storedTenant.MailPolicies) != 1 {
		t.Fatalf("stored policy = %+v, %v, %v", storedTenant, ok, err)
	}

	intentBody := `{"base_amount_cents":100000}`
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(intentBody))
	req.Header.Set("Authorization", "Bearer "+tenant.APIKey)
	req.Header.Set("Idempotency-Key", "integration-order")
	req.Header.Set("Content-Type", "application/json")
	intentRecorder := httptest.NewRecorder()
	handler.ServeHTTP(intentRecorder, req)
	if intentRecorder.Code != http.StatusCreated {
		t.Fatalf("create intent status = %d, body=%s", intentRecorder.Code, intentRecorder.Body.String())
	}
	var intent paymentIntentResponse
	if err := json.Unmarshal(intentRecorder.Body.Bytes(), &intent); err != nil {
		t.Fatal(err)
	}
	if intent.ExpectedAmountCents != 100001 || intent.ExpiresAt.Sub(intent.CreatedAt) < 1799*time.Second || intent.GraceUntil.Sub(intent.ExpiresAt) < 3599*time.Second {
		t.Fatalf("intent windows = %+v", intent)
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", tenant.APIKey, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), intent.ID) {
		t.Fatalf("list intents status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents/"+intent.ID, tenant.APIKey, ""); response.Code != http.StatusOK {
		t.Fatalf("get intent status = %d", response.Code)
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents/not-a-uuid", tenant.APIKey, ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid UUID status = %d", response.Code)
	}

	hash := sha256.Sum256([]byte("integration review body"))
	if err := repo.RecordReview(ctx, store.ReviewMessage{
		TenantID: tenant.ID, Source: "bancolombia", MessageID: "<integration-review@example.com>",
		BodyHash: hash, Status: "REVIEW", Reason: "integration", Raw: []byte("integration raw email"),
	}); err != nil {
		t.Fatal(err)
	}
	listResponse := request(t, handler, http.MethodGet, "/v1/inbound-messages?status=REVIEW", tenant.APIKey, "")
	if listResponse.Code != http.StatusOK || strings.Contains(listResponse.Body.String(), "raw_message") {
		t.Fatalf("list inbound status=%d body=%s", listResponse.Code, listResponse.Body.String())
	}
	var list struct {
		Items []inboundMessageResponse `json:"items"`
	}
	if err := json.Unmarshal(listResponse.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("inbound items = %+v", list.Items)
	}
	if response := request(t, handler, http.MethodGet, "/v1/inbound-messages/"+list.Items[0].ID, tenant.APIKey, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "raw_message") {
		t.Fatalf("get inbound status=%d body=%s", response.Code, response.Body.String())
	}

	if err := repo.SaveGmailConfirmation(ctx, tenant.ID, "12345678", time.Now()); err != nil {
		t.Fatal(err)
	}
	if response := request(t, handler, http.MethodGet, "/v1/gmail-confirmation", tenant.APIKey, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "12345678") {
		t.Fatalf("gmail confirmation status=%d body=%s", response.Code, response.Body.String())
	}
}
