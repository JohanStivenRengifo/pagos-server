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

func TestHTTPVerificationsWithRealStoreReturnAllStatuses(t *testing.T) {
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
	schema := fmt.Sprintf("httpapi_verifications_%d", time.Now().UnixNano())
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
	handler := NewWithVerificationWindow(repo, "verification-admin-token-1234567890", 100, 9999, 15*time.Minute)
	now := time.Now().UTC()

	verifiedTenant, verifiedIntent := newHTTPVerificationFixture(t, ctx, repo, pool, "http-verified", 110001, "Juan García", now)
	verified := postHTTPVerification(t, handler, verifiedTenant.APIKey, verifiedIntent.ID, 110001, "GARCIA, JUAN", now, verificationImage(t))
	if verified.Status != domain.VerificationVerified || verified.MatchedTransferID == "" {
		t.Fatalf("VERIFIED response = %+v", verified)
	}
	var receiptCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM receipt_hashes WHERE tenant_id=$1`, verifiedTenant.ID).Scan(&receiptCount); err != nil || receiptCount != 1 {
		t.Fatalf("stored receipt hashes = %d, %v", receiptCount, err)
	}
	alreadyUsed := postHTTPVerification(t, handler, verifiedTenant.APIKey, verifiedIntent.ID, 110001, "Juan Garcia", now, nil)
	if alreadyUsed.Status != domain.VerificationAlreadyUsed {
		t.Fatalf("ALREADY_USED response = %+v", alreadyUsed)
	}

	waitingTenant, waitingIntent := newHTTPVerificationOrder(t, ctx, repo, "http-waiting", 120001)
	pending := postHTTPVerification(t, handler, waitingTenant.APIKey, waitingIntent.ID, 120001, "Juan Garcia", now, nil)
	if pending.Status != domain.VerificationPending {
		t.Fatalf("PENDING response = %+v", pending)
	}
	notFound := postHTTPVerification(t, handler, waitingTenant.APIKey, waitingIntent.ID, 120001, "Juan Garcia", now.Add(-16*time.Minute), nil)
	if notFound.Status != domain.VerificationNotFound {
		t.Fatalf("NOT_FOUND response = %+v", notFound)
	}

	mismatchTenant, mismatchIntent := newHTTPVerificationFixture(t, ctx, repo, pool, "http-mismatch", 130001, "Otra Persona", now.Add(-16*time.Minute))
	mismatch := postHTTPVerification(t, handler, mismatchTenant.APIKey, mismatchIntent.ID, 130001, "Juan Garcia", now, nil)
	if mismatch.Status != domain.VerificationMismatch || len(mismatch.MismatchFields) != 2 {
		t.Fatalf("MISMATCH response = %+v", mismatch)
	}
}

func postHTTPVerification(t *testing.T, handler http.Handler, apiKey, intentID string, amount int64, payer string, at time.Time, image []byte) verificationResponse {
	t.Helper()
	response := request(t, handler, http.MethodPost, "/v1/verifications", apiKey, verificationRequestBody(t, intentID, amount, payer, at, image))
	if response.Code != http.StatusCreated {
		t.Fatalf("verification HTTP status = %d, body = %s", response.Code, response.Body.String())
	}
	var result verificationResponse
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func newHTTPVerificationOrder(t *testing.T, ctx context.Context, repo *store.Store, label string, amount int64) (store.CreatedTenant, store.PaymentIntent) {
	t.Helper()
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: label + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, label, amount-1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tenant, intent
}

func newHTTPVerificationFixture(t *testing.T, ctx context.Context, repo *store.Store, admin *pgxpool.Pool, label string, amount int64, payer string, at time.Time) (store.CreatedTenant, store.PaymentIntent) {
	t.Helper()
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: label + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := admin.Begin(ctx)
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
	body := []byte(fmt.Sprintf("authentic transfer %s amount %d", label, amount))
	messageID := "<" + label + "@example.com>"
	result, err := repo.IngestBankMessage(ctx, store.BankMessage{
		TenantID: tenant.ID, Source: "bancolombia", ParserVersion: "bancolombia/recibida-llave/v1",
		MessageID: messageID, DKIMDomain: "notificacionesbancolombia.com", BodyHash: sha256.Sum256(body),
		SignedHeaders: []string{"from", "to", "date", "message-id"},
		FromAddress:   "alertasynotificaciones@notificacionesbancolombia.com", ToAddresses: []string{tenant.RegisteredEmail},
		Payment: domain.ParsedTransfer{
			PayerName: payer, AmountCents: amount, AccountSuffix: "4321", AccountKey: "3000000000",
			Date: at, MessageID: messageID, NormalizedBody: body, Classification: domain.ReceivedTransfer,
		},
		Raw: append([]byte("From: bank\r\nTo: tenant@example.com\r\n\r\n"), body...),
	})
	if err != nil || result.Status != "UNMATCHED" {
		t.Fatalf("IngestBankMessage() = %+v, %v", result, err)
	}
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, label, amount-1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.ID); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE payment_intents SET created_at=$3 WHERE tenant_id=$1 AND id=$2`, tenant.ID, intent.ID, at.Truncate(time.Second)); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return tenant, intent
}
