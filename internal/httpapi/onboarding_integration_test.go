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
	"pagos/internal/domain"
	"pagos/internal/inbound"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestHTTPPhaseOneLifecycleWithRealStoreAndSignedA1(t *testing.T) {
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
	schema := fmt.Sprintf("httpapi_onboarding_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	repo, err := store.New(ctx, databaseURL+separator+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	admin := "onboarding-integration-admin-token-1234567890"
	handler := New(repo, admin)

	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin,
		`{"registered_email":"onboarding@example.com","account_suffix":"1111","account_key":"3000000000","inbound_domain":"in.example.com","email_provider":"GMAIL"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("create tenant status=%d body=%s", response.Code, response.Body.String())
	}
	var tenant tenantResponse
	if err := json.Unmarshal(response.Body.Bytes(), &tenant); err != nil {
		t.Fatal(err)
	}
	if tenant.Status != domain.TenantActive || tenant.APIKey == "" || tenant.InboundAddress == "" {
		t.Fatalf("created tenant = %+v", tenant)
	}
	accounts := getHTTPAccounts(t, handler, tenant.APIKey)
	if len(accounts) != 1 || accounts[0].Verified {
		t.Fatalf("initial accounts = %+v", accounts)
	}
	accountID := accounts[0].ID

	gmail := testutil.SignDKIM(t, "google.com", "forwarding-noreply@google.com", tenant.InboundAddress,
		time.Now().UTC().Format(http.TimeFormat), "<onboarding-gmail@google.com>", "Gmail Forwarding Confirmation",
		"Your confirmation code is 12345678.", []string{"from", "to", "date", "message-id"})
	if err := inbound.NewService(repo, gmail.LookupTXT).Ingest(ctx, tenant.ID, gmail.Raw); err != nil {
		t.Fatalf("Gmail confirmation ingest: %v", err)
	}
	response = request(t, handler, http.MethodGet, "/v1/gmail-confirmation", tenant.APIKey, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "12345678") {
		t.Fatalf("Gmail confirmation status=%d body=%s", response.Code, response.Body.String())
	}

	response = request(t, handler, http.MethodPost, "/v1/accounts/"+accountID+"/verification-challenge", tenant.APIKey, "")
	if response.Code != http.StatusCreated {
		t.Fatalf("challenge status=%d body=%s", response.Code, response.Body.String())
	}
	var challenge verificationChallengeResponse
	if err := json.Unmarshal(response.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	if challenge.AmountCents < 100 || challenge.AmountCents > 9999 {
		t.Fatalf("challenge amount = %d, want configured default range", challenge.AmountCents)
	}

	wrong := signedA1Transfer(t, tenant.RegisteredEmail, challenge.AmountCents+1, "<onboarding-wrong@example.com>")
	if err := inbound.NewService(repo, wrong.LookupTXT).Ingest(ctx, tenant.ID, wrong.Raw); err != nil {
		t.Fatalf("wrong verification ingest: %v", err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "ACCOUNT_UNVERIFIED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("unverified messages = %+v, %v", messages, err)
	}
	if accounts = getHTTPAccounts(t, handler, tenant.APIKey); len(accounts) != 1 || accounts[0].Verified {
		t.Fatalf("account after wrong verification = %+v", accounts)
	}

	verification := signedA1Transfer(t, tenant.RegisteredEmail, challenge.AmountCents, "<onboarding-verification@example.com>")
	if err := inbound.NewService(repo, verification.LookupTXT).Ingest(ctx, tenant.ID, verification.Raw); err != nil {
		t.Fatalf("verification ingest: %v", err)
	}
	messages, err = repo.ListInboundMessages(ctx, tenant.ID, "ACCOUNT_VERIFIED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("verification messages = %+v, %v", messages, err)
	}
	if accounts = getHTTPAccounts(t, handler, tenant.APIKey); len(accounts) != 1 || !accounts[0].Verified {
		t.Fatalf("account after verification = %+v", accounts)
	}

	response = request(t, handler, http.MethodPost, "/v1/webhooks", tenant.APIKey,
		`{"url":"https://example.com/phase1-webhook","secret":"01234567890123456789012345678901","event_types":["payment_intent.matched"]}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("create webhook status=%d body=%s", response.Code, response.Body.String())
	}
	var endpoint struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &endpoint); err != nil {
		t.Fatal(err)
	}
	if endpoint.ID == "" {
		t.Fatal("created webhook has no ID")
	}

	intent := createHTTPIntent(t, handler, tenant.APIKey, "onboarding-order", challenge.AmountCents+10000)
	if intent.ExpectedAmountCents != challenge.AmountCents+10001 {
		t.Fatalf("intent amount = %d, want %d", intent.ExpectedAmountCents, challenge.AmountCents+10001)
	}
	payment := signedA1Transfer(t, tenant.RegisteredEmail, intent.ExpectedAmountCents, "<onboarding-payment@example.com>")
	if err := inbound.NewService(repo, payment.LookupTXT).Ingest(ctx, tenant.ID, payment.Raw); err != nil {
		t.Fatalf("payment ingest: %v", err)
	}
	response = request(t, handler, http.MethodGet, "/v1/payment-intents/"+intent.ID, tenant.APIKey, "")
	if response.Code != http.StatusOK {
		t.Fatalf("get paid intent status=%d body=%s", response.Code, response.Body.String())
	}
	var paid paymentIntentResponse
	if err := json.Unmarshal(response.Body.Bytes(), &paid); err != nil {
		t.Fatal(err)
	}
	if paid.Status != "PAID" {
		messages, _ := repo.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
		t.Fatalf("paid intent = %+v; inbound = %+v", paid, messages)
	}
	messages, err = repo.ListInboundMessages(ctx, tenant.ID, "MATCHED", 10, 0)
	if err != nil || len(messages) != 1 || messages[0].MatchedPaymentIntentID != intent.ID {
		t.Fatalf("matched messages = %+v, %v", messages, err)
	}

	events, err := repo.ListWebhookEvents(ctx, tenant.ID, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	var event domain.WebhookEvent
	matchedEvents := 0
	for _, candidate := range events {
		if candidate.Type == domain.WebhookEventMatched {
			event = candidate
			matchedEvents++
		}
	}
	if matchedEvents != 1 {
		t.Fatalf("matched outbox event count = %d, events = %+v", matchedEvents, events)
	}
	if event.TenantID != tenant.ID || event.EventID == "" || event.Status != domain.WebhookEventPending ||
		event.OccurredAt.IsZero() || event.Attempts != 0 || event.LastAttemptAt != nil || event.LastError != "" {
		t.Fatalf("matched outbox event = %+v", event)
	}
	var payload struct {
		PaymentIntentID string    `json:"payment_intent_id"`
		AmountCents     int64     `json:"amount_cents"`
		PaidAt          time.Time `json:"paid_at"`
	}
	if err := json.Unmarshal(event.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.PaymentIntentID != intent.ID || payload.AmountCents != intent.ExpectedAmountCents || payload.PaidAt.IsZero() {
		t.Fatalf("matched outbox payload = %+v", payload)
	}
	response = request(t, handler, http.MethodGet, "/v1/webhook-events?status=PENDING", tenant.APIKey, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), event.EventID) {
		t.Fatalf("list outbox events status=%d body=%s", response.Code, response.Body.String())
	}
	claims, err := repo.ClaimWebhookDeliveries(ctx, tenant.ID, time.Now(), time.Minute, 10)
	if err != nil || len(claims) != 1 {
		t.Fatalf("outbox delivery claims = %+v, %v", claims, err)
	}
	if claims[0].EventID != event.EventID || claims[0].EndpointID != endpoint.ID || claims[0].Type != domain.WebhookEventMatched ||
		claims[0].Generation != 1 || claims[0].Attempts != 0 {
		t.Fatalf("matched outbox delivery = %+v", claims[0])
	}

	suspendedIntent := createHTTPIntent(t, handler, tenant.APIKey, "onboarding-suspended-order", 200000)
	response = request(t, handler, http.MethodPost, "/v1/admin/tenants/"+tenant.ID+"/inbound-address/rotate", admin, `{"overlap_seconds":0}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("rotate address status=%d body=%s", response.Code, response.Body.String())
	}
	var rotated struct {
		InboundAddress string `json:"inbound_address"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.InboundAddress == "" || rotated.InboundAddress == tenant.InboundAddress {
		t.Fatalf("rotated address = %q", rotated.InboundAddress)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, tenant.InboundAddress); err != nil || ok {
		t.Fatalf("old address after rotation = %v, %v", ok, err)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, rotated.InboundAddress); err != nil || !ok {
		t.Fatalf("new address after rotation = %v, %v", ok, err)
	}

	response = request(t, handler, http.MethodPatch, "/v1/admin/tenants/"+tenant.ID, admin, `{"status":"SUSPENDED"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("suspend status=%d body=%s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents/"+intent.ID, tenant.APIKey, ""); response.Code != http.StatusForbidden {
		t.Fatalf("suspended API status=%d body=%s", response.Code, response.Body.String())
	}
	suspendedMail := signedA1Transfer(t, tenant.RegisteredEmail, suspendedIntent.ExpectedAmountCents, "<onboarding-suspended@example.com>")
	if err := inbound.NewService(repo, suspendedMail.LookupTXT).Ingest(ctx, tenant.ID, suspendedMail.Raw); err != nil {
		t.Fatalf("suspended mail ingest: %v", err)
	}
	messages, err = repo.ListInboundMessages(ctx, tenant.ID, "TENANT_SUSPENDED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("suspended messages = %+v, %v", messages, err)
	}
	stillPending, ok, err := repo.GetPaymentIntent(ctx, tenant.ID, suspendedIntent.ID)
	if err != nil || !ok || stillPending.Status != "PENDING" {
		t.Fatalf("suspended intent = %+v, %v, %v", stillPending, ok, err)
	}
}

func getHTTPAccounts(t *testing.T, handler http.Handler, token string) []tenantAccountResponse {
	t.Helper()
	response := request(t, handler, http.MethodGet, "/v1/accounts", token, "")
	if response.Code != http.StatusOK {
		t.Fatalf("list accounts status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Items []tenantAccountResponse `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	return payload.Items
}

func createHTTPIntent(t *testing.T, handler http.Handler, token, idempotencyKey string, amount int64) paymentIntentResponse {
	t.Helper()
	body := fmt.Sprintf(`{"base_amount_cents":%d}`, amount)
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", idempotencyKey)
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusCreated {
		t.Fatalf("create intent status=%d body=%s", response.Code, response.Body.String())
	}
	var intent paymentIntentResponse
	if err := json.Unmarshal(response.Body.Bytes(), &intent); err != nil {
		t.Fatal(err)
	}
	return intent
}

func signedA1Transfer(t *testing.T, to string, amountCents int64, messageID string) testutil.SignedFixture {
	t.Helper()
	now := time.Now().UTC()
	bogota := now.In(time.FixedZone("Bogota", -5*60*60))
	amount := fmt.Sprintf("%d.%02d", amountCents/100, amountCents%100)
	// A1 has minute precision, so the next minute avoids a same-minute fixture racing intent creation.
	paymentTime := bogota.Add(time.Minute)
	body := fmt.Sprintf(`<html><body><b>Bancolombia: Johan, recibiste una transferencia de PAGADOR UNO EJEMPLO por $%s en tu cuenta *1111 conectada a la llave 3000000000 el %s a las %s. Con llaves es de una y gratis.</b></body></html>`,
		amount, paymentTime.Format("02/01/06"), paymentTime.Format("15:04"))
	return testutil.SignDKIMWithContentType(t, "notificacionesbancolombia.com",
		"alertasynotificaciones@ayn.notificacionesbancolombia.com", to, now.Format(http.TimeFormat), messageID,
		"Bancolombia", body, "text/html; charset=UTF-8", []string{"from", "to", "date", "message-id"})
}
