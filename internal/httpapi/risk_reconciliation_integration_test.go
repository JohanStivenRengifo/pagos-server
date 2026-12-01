package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestHTTPRiskReviewAndManualReconciliationWithRealStore(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	basePool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer basePool.Close()
	schema := fmt.Sprintf("httpapi_risk_reconciliation_%d", time.Now().UnixNano())
	if _, err := basePool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer basePool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	testURL := databaseURL + separator + "search_path=" + schema
	cfg, err := pgxpool.ParseConfig(testURL)
	if err != nil {
		t.Fatal(err)
	}
	adminPool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	if err := store.Migrate(ctx, adminPool); err != nil {
		t.Fatal(err)
	}
	repo, err := store.New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	handler := New(repo, "risk-reconciliation-admin-token-1234567890")

	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "risk-http@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	adminUser := createHTTPUser(t, handler, tenant.APIKey, "risk-admin@example.com")
	createHTTPMembership(t, handler, tenant.APIKey, adminUser.ID, "ADMIN")
	cashierUser := createHTTPUser(t, handler, tenant.APIKey, "risk-cashier@example.com")
	createHTTPMembership(t, handler, tenant.APIKey, cashierUser.ID, "CASHIER")
	adminKey := createHTTPAPIKey(t, handler, tenant.APIKey, "risk-admin-key", `["admin"]`, adminUser.ID)
	cashierKey := createHTTPAPIKey(t, handler, tenant.APIKey, "risk-cashier-key", `["admin"]`, cashierUser.ID)
	writeKey := createHTTPAPIKey(t, handler, tenant.APIKey, "risk-write-key", `["intents:write"]`, adminUser.ID)

	policyBody := strings.Replace(validRiskPolicyJSON, `"review_threshold":50`, `"review_threshold":40`, 1)
	if response := request(t, handler, http.MethodPut, "/v1/risk-policy", writeKey.Secret, policyBody); response.Code != http.StatusForbidden {
		t.Fatalf("write-key risk policy update status = %d, body = %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodPut, "/v1/risk-policy", cashierKey.Secret, policyBody); response.Code != http.StatusForbidden {
		t.Fatalf("cashier risk policy update status = %d, body = %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodPut, "/v1/risk-policy", adminKey.Secret, policyBody); response.Code != http.StatusOK {
		t.Fatalf("admin risk policy update status = %d, body = %s", response.Code, response.Body.String())
	}

	tx, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.ID); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE tenant_accounts SET verified=true, verified_at=now() WHERE tenant_id=$1`, tenant.ID); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	body := []byte("authentic transfer for risk and manual reconciliation")
	messageID := "<risk-http-transfer@example.com>"
	ingested, err := repo.IngestBankMessage(ctx, store.BankMessage{
		TenantID: tenant.ID, Source: "bancolombia", ParserVersion: "bancolombia/recibida-llave/v1",
		MessageID: messageID, DKIMDomain: "notificacionesbancolombia.com", BodyHash: sha256.Sum256(body),
		SignedHeaders: []string{"From", "To", "Date", "Message-ID"},
		FromAddress:   "alertasynotificaciones@notificacionesbancolombia.com", ToAddresses: []string{tenant.RegisteredEmail},
		Payment: domain.ParsedTransfer{
			PayerName: "risk-http", AmountCents: 100001, AccountSuffix: "4321", AccountKey: "3000000000",
			Date: now.Add(-time.Minute), MessageID: messageID, NormalizedBody: body, Classification: domain.ReceivedTransfer,
		},
		Raw: append([]byte("From: bank\r\nTo: tenant@example.com\r\n\r\n"), body...),
	})
	if err != nil || ingested.Status != "UNMATCHED" {
		t.Fatalf("ingest authentic transfer = %+v, %v", ingested, err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "UNMATCHED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("unmatched messages = %+v, %v", messages, err)
	}
	transferID := messages[0].ID
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "risk-http-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = adminPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.ID); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE payment_intents SET created_at=$3 WHERE tenant_id=$1 AND id=$2`, tenant.ID, intent.ID, now.Add(-2*time.Minute)); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	verification := postHTTPVerification(t, handler, writeKey.Secret, intent.ID, 100001, "RISK HTTP", now.Add(-time.Minute), nil)
	if verification.Status != domain.VerificationVerified || verification.Risk == nil || verification.Risk.Score != 40 ||
		!verification.Risk.ReviewRequired || len(verification.Risk.TriggeredRules) != 1 ||
		verification.Risk.TriggeredRules[0].RuleID != domain.RiskRuleSelfTransfer {
		t.Fatalf("real-store risk verification = %+v", verification)
	}
	intentResponse := request(t, handler, http.MethodGet, "/v1/payment-intents/"+intent.ID, adminKey.Secret, "")
	if intentResponse.Code != http.StatusOK || !strings.Contains(intentResponse.Body.String(), `"review_required":true`) {
		t.Fatalf("reviewed intent response = %d %s", intentResponse.Code, intentResponse.Body.String())
	}

	reconcilePath := "/v1/payment-intents/" + intent.ID + "/reconciliations"
	reconcileBody := fmt.Sprintf(`{"inbound_message_id":%q,"reason":"Administrator verified authentic bank evidence"}`, transferID)
	if response := request(t, handler, http.MethodPost, reconcilePath, cashierKey.Secret, reconcileBody); response.Code != http.StatusForbidden {
		t.Fatalf("cashier reconciliation status = %d, body = %s", response.Code, response.Body.String())
	}
	if response := request(t, handler, http.MethodPost, reconcilePath, writeKey.Secret, reconcileBody); response.Code != http.StatusForbidden {
		t.Fatalf("write-key reconciliation status = %d, body = %s", response.Code, response.Body.String())
	}
	storedIntent, ok, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || !ok || storedIntent.Status != "PENDING" {
		t.Fatalf("denied reconciliation changed intent: %+v, %v, %v", storedIntent, ok, err)
	}
	response := request(t, handler, http.MethodPost, reconcilePath, adminKey.Secret, reconcileBody)
	if response.Code != http.StatusOK {
		t.Fatalf("admin reconciliation status = %d, body = %s", response.Code, response.Body.String())
	}
	var reconciliation domain.ReconciliationResult
	if err := json.Unmarshal(response.Body.Bytes(), &reconciliation); err != nil {
		t.Fatal(err)
	}
	if reconciliation.PaymentIntentID != intent.ID || reconciliation.InboundMessageID != transferID || reconciliation.Status != "MATCHED" {
		t.Fatalf("reconciliation response = %+v", reconciliation)
	}
	storedIntent, ok, err = repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || !ok || storedIntent.Status != "PAID" || storedIntent.MatchedMessageID != transferID || storedIntent.ReviewRequired {
		t.Fatalf("manually reconciled intent = %+v, %v, %v", storedIntent, ok, err)
	}

	auditHTTPResponse := request(t, handler, http.MethodGet, "/v1/audit?limit=100&offset=0", adminKey.Secret, "")
	if auditHTTPResponse.Code != http.StatusOK {
		t.Fatalf("audit status = %d, body = %s", auditHTTPResponse.Code, auditHTTPResponse.Body.String())
	}
	var audit struct {
		Items []auditResponse `json:"items"`
	}
	if err := json.Unmarshal(auditHTTPResponse.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range audit.Items {
		if entry.Action == "payment_intent.reconcile" && entry.TargetID == intent.ID &&
			entry.ActorUserID == adminUser.ID && entry.ActorKeyID == adminKey.ID && entry.IP == "192.0.2.1" &&
			entry.Diff["reason"] == "Administrator verified authentic bank evidence" {
			found = true
		}
	}
	if !found {
		t.Fatalf("manual reconciliation audit entry missing: %+v", audit.Items)
	}
}
