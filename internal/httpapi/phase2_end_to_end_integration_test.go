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

	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestHTTPPhaseTwoReceiptReuseAndRiskPersistenceWithRealStore(t *testing.T) {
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
	schema := fmt.Sprintf("httpapi_phase2_reuse_%d", time.Now().UnixNano())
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
	repo, err := store.New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	handler := NewWithVerificationWindow(repo, "phase2-reuse-admin-token-1234567890", 100, 9999, 15*time.Minute)

	now := time.Now().UTC()
	tenant, firstIntent := newHTTPVerificationFixture(t, ctx, repo, pool, "phase2-reuse", 620001, "Juan Garcia", now)
	imageBytes := verificationImage(t)

	first := postHTTPVerification(t, handler, tenant.APIKey, firstIntent.ID, 620001, "Juan Garcia", now, imageBytes)
	if first.Status != domain.VerificationVerified || first.ReviewRequired {
		t.Fatalf("first verification = %+v", first)
	}

	// Expire the first intent so the second transfer cannot auto-match it.
	if _, err := pool.Exec(ctx, `UPDATE payment_intents SET status='EXPIRED' WHERE tenant_id=$1 AND id=$2`, tenant.ID, firstIntent.ID); err != nil {
		t.Fatal(err)
	}
	// Second transfer and intent in same tenant.
	body := []byte("second authentic transfer for receipt reuse")
	messageID := "<phase2-reuse-second@example.com>"
	ingested, err := repo.IngestBankMessage(ctx, store.BankMessage{
		TenantID: tenant.ID, Source: "bancolombia", ParserVersion: "bancolombia/recibida-llave/v1",
		MessageID: messageID, DKIMDomain: "notificacionesbancolombia.com", BodyHash: sha256.Sum256(body),
		SignedHeaders: []string{"from", "to", "date", "message-id"},
		FromAddress:   "alertasynotificaciones@notificacionesbancolombia.com", ToAddresses: []string{tenant.RegisteredEmail},
		Payment: domain.ParsedTransfer{
			PayerName: "Juan Garcia", AmountCents: 620001, AccountSuffix: "4321", AccountKey: "3000000000",
			Date: now, MessageID: messageID, NormalizedBody: body, Classification: domain.ReceivedTransfer,
		},
		Raw: append([]byte("From: bank\r\nTo: tenant@example.com\r\n\r\n"), body...),
	})
	if err != nil || ingested.Status != "UNMATCHED" {
		t.Fatalf("ingest second transfer = %+v, %v", ingested, err)
	}
	secondIntent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "phase2-reuse-second", 620000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE payment_intents SET created_at=$3 WHERE tenant_id=$1 AND id=$2`, tenant.ID, secondIntent.ID, now.Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}

	second := postHTTPVerification(t, handler, tenant.APIKey, secondIntent.ID, 620001, "Juan Garcia", now, imageBytes)
	if second.Status != domain.VerificationVerified || !second.ReviewRequired || second.Reason != domain.VerificationReasonReceiptReused {
		t.Fatalf("receipt reuse verification = %+v", second)
	}
	if second.Risk == nil || second.Risk.Score != 35 || len(second.Risk.TriggeredRules) != 1 ||
		second.Risk.TriggeredRules[0].RuleID != domain.RiskRuleReceiptReused {
		t.Fatalf("receipt reuse risk = %+v", second.Risk)
	}

	// Verify immutable persistence in risk_assessments.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	var triggered []byte
	var score, threshold int
	var reviewRequired bool
	var explanation string
	if err := tx.QueryRow(ctx, `
		SELECT triggered_rules, score, threshold, review_required, explanation
		FROM risk_assessments WHERE tenant_id=$1 AND verification_request_id=$2`, tenant.ID, second.ID).
		Scan(&triggered, &score, &threshold, &reviewRequired, &explanation); err != nil {
		t.Fatal(err)
	}
	if score != 35 || threshold != 50 || reviewRequired || explanation == "" {
		t.Fatalf("persisted risk = score %d threshold %d review %t explanation %q", score, threshold, reviewRequired, explanation)
	}
	if !strings.Contains(string(triggered), "RECEIPT_REUSED") {
		t.Fatalf("persisted triggered rules = %s", triggered)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPFraudSignalThresholdWithRealStore(t *testing.T) {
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
	schema := fmt.Sprintf("httpapi_phase2_signals_%d", time.Now().UnixNano())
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
	repo, err := store.New(ctx, testURL, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	handler := New(repo, "phase2-signals-admin-token-1234567890")

	// Enable global network.
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = 0x5a
	}
	if _, err := pool.Exec(ctx, `
		UPDATE fraud_signal_network_config
		SET enabled=true, hmac_salt=$1, terms_version=$2, updated_at=now()
		WHERE singleton`, salt, "2026-11-30"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `
			UPDATE fraud_signal_network_config
			SET enabled=false, hmac_salt=NULL, terms_version=$1, updated_at=now()
			WHERE singleton`, "2026-11-30")
	})

	const termsVersion = "2026-11-30"
	reporters := make([]struct {
		tenantID       string
		apiKey         string
		verificationID string
	}, 3)
	verifications := make([]string, 3)
	for i := 0; i < 3; i++ {
		tenant, err := repo.CreateTenant(ctx, store.NewTenant{
			RegisteredEmail: fmt.Sprintf("signal-http-%d@example.com", i), AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, fmt.Sprintf("signal-http-%d", i), 100001, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		verification, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
			PaymentIntentID: intent.ID, AmountCents: 100001, PayerName: "Test Payer", TransferAt: time.Now().UTC(),
		}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
		if err != nil {
			t.Fatal(err)
		}
		reporters[i].tenantID = tenant.ID
		reporters[i].apiKey = tenant.APIKey
		reporters[i].verificationID = verification.ID
		verifications[i] = verification.ID

		if response := request(t, handler, http.MethodPut, "/v1/fraud-signals/consent", tenant.APIKey, `{"terms_version":"`+termsVersion+`"}`); response.Code != http.StatusOK {
			t.Fatalf("consent status = %d, body=%s", response.Code, response.Body.String())
		}
	}

	observerTenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "signal-http-observer@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	observerIntent, err := repo.CreatePaymentIntent(ctx, observerTenant.ID, "signal-http-observer", 100001, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	observerVerification, err := repo.CreateVerification(ctx, observerTenant.ID, domain.VerificationRequest{
		PaymentIntentID: observerIntent.ID, AmountCents: 100001, PayerName: "Test Payer", TransferAt: time.Now().UTC(),
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil {
		t.Fatal(err)
	}
	if response := request(t, handler, http.MethodPut, "/v1/fraud-signals/consent", observerTenant.APIKey, `{"terms_version":"`+termsVersion+`"}`); response.Code != http.StatusOK {
		t.Fatalf("observer consent status = %d, body=%s", response.Code, response.Body.String())
	}

	identifier := "+57 (300) 123-4567"
	for i := 0; i < 2; i++ {
		body := fmt.Sprintf(`{"verification_request_id":%q,"kind":"PHONE","identifier":%q}`, verifications[i], identifier)
		if response := request(t, handler, http.MethodPost, "/v1/fraud-signals", reporters[i].apiKey, body); response.Code != http.StatusCreated {
			t.Fatalf("report status = %d, body=%s", response.Code, response.Body.String())
		}
		lookupBody := `{"kind":"PHONE","identifier":"+573001234567"}`
		response := request(t, handler, http.MethodPost, "/v1/fraud-signals/lookup", observerTenant.APIKey, lookupBody)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"visible":false`) {
			t.Fatalf("lookup with %d reporters = %d %s", i+1, response.Code, response.Body.String())
		}
	}
	// Third reporter makes it visible.
	body := fmt.Sprintf(`{"verification_request_id":%q,"kind":"PHONE","identifier":%q}`, verifications[2], identifier)
	if response := request(t, handler, http.MethodPost, "/v1/fraud-signals", reporters[2].apiKey, body); response.Code != http.StatusCreated {
		t.Fatalf("third report status = %d, body=%s", response.Code, response.Body.String())
	}
	response := request(t, handler, http.MethodPost, "/v1/fraud-signals/lookup", observerTenant.APIKey, `{"kind":"PHONE","identifier":"+573001234567"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("visible lookup status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["visible"] != true {
		t.Fatalf("visible lookup payload = %+v", payload)
	}
	signal, _ := payload["signal"].(map[string]any)
	if v, ok := signal["reporting_tenants"].(float64); !ok || int(v) != 3 {
		t.Fatalf("reporting_tenants = %v, want 3", signal["reporting_tenants"])
	}
	_ = observerVerification
}
