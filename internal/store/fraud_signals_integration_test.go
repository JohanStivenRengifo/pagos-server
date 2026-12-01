package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

const testFraudSignalTermsVersion = "2026-11-30"

func TestFraudSignalNetworkDefaultsOffAndRequiresConsent(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenantID, verificationID := newFraudSignalFixture(t, repo, "signal-default", "+573001234567")

	status, err := repo.GetFraudSignalStatus(ctx, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if status.Enabled || status.TermsVersion != testFraudSignalTermsVersion || status.Consent.Accepted {
		t.Fatalf("default network status = %+v, want disabled with current terms and no consent", status)
	}
	var enabled bool
	var salt []byte
	if err := repo.pool.QueryRow(ctx, `SELECT enabled, hmac_salt FROM fraud_signal_network_config WHERE singleton`).Scan(&enabled, &salt); err != nil {
		t.Fatal(err)
	}
	if enabled || len(salt) != 0 {
		t.Fatalf("default global config enabled=%t salt bytes=%d, want false/0", enabled, len(salt))
	}

	if _, err := repo.AcceptFraudSignalTerms(ctx, tenantID, testFraudSignalTermsVersion); err != nil {
		t.Fatalf("accept terms while globally disabled: %v", err)
	}
	_, err = repo.ReportFraudSignal(ctx, tenantID, domain.FraudSignalReport{
		VerificationRequestID: verificationID, Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	})
	if !errors.Is(err, ErrFraudSignalDisabled) {
		t.Fatalf("ReportFraudSignal() error = %v, want disabled", err)
	}
}

func TestFraudSignalConsentRequiresCurrentTermsAndIsAudited(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	enableTestFraudNetwork(t, repo.pool)
	tenantID, verificationID := newFraudSignalFixture(t, repo, "signal-consent", "+573001234567")

	_, err := repo.ReportFraudSignal(ctx, tenantID, domain.FraudSignalReport{
		VerificationRequestID: verificationID, Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	})
	if !errors.Is(err, ErrFraudSignalConsentRequired) {
		t.Fatalf("ReportFraudSignal() error = %v, want consent required", err)
	}
	if _, err := repo.AcceptFraudSignalTerms(ctx, tenantID, "outdated-terms"); !errors.Is(err, ErrFraudSignalTermsMismatch) {
		t.Fatalf("AcceptFraudSignalTerms() error = %v, want terms mismatch", err)
	}
	consent, err := repo.AcceptFraudSignalTerms(ctx, tenantID, testFraudSignalTermsVersion)
	if err != nil || !consent.Accepted || consent.TermsVersion != testFraudSignalTermsVersion || consent.AcceptedAt.IsZero() || consent.WithdrawnAt != nil {
		t.Fatalf("accepted consent = %+v, %v", consent, err)
	}
	if err := repo.WithdrawFraudSignalConsent(ctx, tenantID, "customer requested withdrawal"); err != nil {
		t.Fatal(err)
	}
	status, err := repo.GetFraudSignalStatus(ctx, tenantID)
	if err != nil || status.Consent.Accepted || status.Consent.WithdrawnAt == nil {
		t.Fatalf("withdrawn status = %+v, %v", status, err)
	}
	entries, err := repo.ListAudit(ctx, tenantID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertFraudAuditActions(t, entries, "fraud_signal.consent.accept", "fraud_signal.consent.withdraw")
}

func TestFraudSignalsBecomeVisibleAtThreeOtherTenantsAndHideWhenDisabled(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	enableTestFraudNetwork(t, repo.pool)
	reporters := make([]string, 3)
	verifications := make([]string, 3)
	for i := range reporters {
		reporters[i], verifications[i] = newFraudSignalFixture(t, repo, fmt.Sprintf("signal-threshold-%d", i), "+573001234567")
		acceptTestFraudTerms(t, repo, reporters[i])
	}
	observer, _ := newFraudSignalFixture(t, repo, "signal-observer", "+573009876543")
	acceptTestFraudTerms(t, repo, observer)
	now := time.Now().UTC()

	var first domain.FraudSignal
	for i := range reporters {
		report, err := repo.ReportFraudSignal(ctx, reporters[i], domain.FraudSignalReport{
			VerificationRequestID: verifications[i], Kind: domain.FraudSignalPhone, Identifier: "+57 (300) 123-4567",
		})
		if err != nil {
			t.Fatal(err)
		}
		if report.Status != domain.FraudSignalActive || report.ID == "" || report.ExpiresAt.Sub(report.ReportedAt) != domain.DefaultFraudSignalExpiry {
			t.Fatalf("report = %+v, want active with default 180-day expiry", report)
		}
		if i == 0 {
			first = report
		}
		summary, err := repo.LookupFraudSignal(ctx, observer, domain.FraudSignalPhone, "+573001234567", now)
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 && summary != nil {
			t.Fatalf("summary with %d reporting tenants = %+v, want invisible", i+1, summary)
		}
		if i == 2 && (summary == nil || summary.ReportingTenants != 3 || summary.Kind != domain.FraudSignalPhone ||
			summary.AgeSeconds < 0) {
			t.Fatalf("summary with three reporting tenants = %+v", summary)
		}
	}

	duplicate, err := repo.ReportFraudSignal(ctx, reporters[0], domain.FraudSignalReport{
		VerificationRequestID: verifications[0], Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	})
	if err != nil || duplicate.ID != first.ID {
		t.Fatalf("duplicate report = %+v, %v, want existing ID %s", duplicate, err, first.ID)
	}
	summary, err := repo.LookupFraudSignal(ctx, observer, domain.FraudSignalPhone, "+573001234567", now)
	if err != nil || summary == nil || summary.ReportingTenants != 3 {
		t.Fatalf("summary after duplicate = %+v, %v, want three distinct tenants", summary, err)
	}

	if _, err := repo.pool.Exec(ctx, `UPDATE fraud_signal_network_config SET enabled=false WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	summary, err = repo.LookupFraudSignal(ctx, observer, domain.FraudSignalPhone, "+573001234567", now)
	if err != nil || summary != nil {
		t.Fatalf("summary with feature flag off = %+v, %v, want invisible", summary, err)
	}
}

func TestFraudSignalExpiryDisputeAndWithdrawalRemoveContributions(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	enableTestFraudNetwork(t, repo.pool)
	reporters := make([]string, 3)
	verifications := make([]string, 3)
	reports := make([]domain.FraudSignal, 3)
	for i := range reporters {
		reporters[i], verifications[i] = newFraudSignalFixture(t, repo, fmt.Sprintf("signal-state-%d", i), "+573001234567")
		acceptTestFraudTerms(t, repo, reporters[i])
		report, err := repo.ReportFraudSignal(ctx, reporters[i], domain.FraudSignalReport{
			VerificationRequestID: verifications[i], Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
		})
		if err != nil {
			t.Fatal(err)
		}
		reports[i] = report
	}
	observer, _ := newFraudSignalFixture(t, repo, "signal-state-observer", "+573009876543")
	acceptTestFraudTerms(t, repo, observer)
	now := time.Now().UTC()
	assertSummaryCount(t, repo, observer, now, 3)

	if _, err := repo.pool.Exec(ctx, `
		UPDATE fraud_signal_reports
		SET reported_at=now()-interval '181 days', expires_at=now()-interval '1 day'
		WHERE id=$1`, reports[0].ID); err != nil {
		t.Fatal(err)
	}
	assertSummaryCount(t, repo, observer, now, 2)
	renewed, err := repo.ReportFraudSignal(ctx, reporters[0], domain.FraudSignalReport{
		VerificationRequestID: verifications[0], Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	})
	if err != nil || renewed.ID == reports[0].ID {
		t.Fatalf("renewed expired report = %+v, %v", renewed, err)
	}
	assertSummaryCount(t, repo, observer, now, 3)

	disputed, err := repo.DisputeFraudSignal(ctx, reporters[1], reports[1].ID, "incorrect fraud allegation")
	if err != nil || disputed.Status != domain.FraudSignalDisputed {
		t.Fatalf("dispute = %+v, %v", disputed, err)
	}
	assertSummaryCount(t, repo, observer, now, 2)
	if _, err := repo.DisputeFraudSignal(ctx, reporters[2], reports[1].ID, "cross-tenant attempt"); !errors.Is(err, ErrFraudSignalNotFound) {
		t.Fatalf("cross-tenant dispute error = %v, want not found", err)
	}
	if _, err := repo.DisputeFraudSignal(ctx, reporters[1], reports[1].ID, "duplicate dispute"); !errors.Is(err, ErrFraudSignalNotActive) {
		t.Fatalf("inactive dispute error = %v, want not active", err)
	}
	if _, err := repo.ReportFraudSignal(ctx, reporters[1], domain.FraudSignalReport{
		VerificationRequestID: verifications[1], Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	}); err != nil {
		t.Fatal(err)
	}
	assertSummaryCount(t, repo, observer, now, 3)

	withdrawn, err := repo.WithdrawFraudSignal(ctx, reporters[2], reports[2].ID, "reporter withdrew the signal")
	if err != nil || withdrawn.Status != domain.FraudSignalWithdrawn {
		t.Fatalf("withdrawal = %+v, %v", withdrawn, err)
	}
	assertSummaryCount(t, repo, observer, now, 2)
	entries, err := repo.ListAudit(ctx, reporters[1], 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertFraudAuditActions(t, entries, "fraud_signal.dispute")
	entries, err = repo.ListAudit(ctx, reporters[2], 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	assertFraudAuditActions(t, entries, "fraud_signal.withdraw")
}

func TestFraudSignalConsentWithdrawalStopsExistingContributions(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	enableTestFraudNetwork(t, repo.pool)
	for i := 0; i < 3; i++ {
		tenantID, verificationID := newFraudSignalFixture(t, repo, fmt.Sprintf("signal-consent-withdraw-%d", i), "+573001234567")
		acceptTestFraudTerms(t, repo, tenantID)
		if _, err := repo.ReportFraudSignal(ctx, tenantID, domain.FraudSignalReport{
			VerificationRequestID: verificationID, Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
		}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if err := repo.WithdrawFraudSignalConsent(ctx, tenantID, "consent revoked"); err != nil {
				t.Fatal(err)
			}
		}
	}
	observer, verificationID := newFraudSignalFixture(t, repo, "signal-consent-observer", "+573009876543")
	acceptTestFraudTerms(t, repo, observer)
	now := time.Now().UTC()
	assertSummaryCount(t, repo, observer, now, 2)
	if _, err := repo.ReportFraudSignal(ctx, observer, domain.FraudSignalReport{
		VerificationRequestID: verificationID, Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	}); err != nil {
		t.Fatal(err)
	}
	assertSummaryCount(t, repo, observer, now, 2)
}

func TestFraudSignalReceiptRequiresTenantOwnedHashAndStoresOnlyHMAC(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	salt := enableTestFraudNetwork(t, repo.pool)
	tenantA, verificationA := newFraudSignalFixture(t, repo, "signal-receipt-a", "+573001234567")
	tenantB, verificationB := newFraudSignalFixture(t, repo, "signal-receipt-b", "+573009876543")
	acceptTestFraudTerms(t, repo, tenantA)
	acceptTestFraudTerms(t, repo, tenantB)
	hashA := sha256.Sum256([]byte("tenant A receipt"))
	hashB := sha256.Sum256([]byte("tenant B receipt"))
	insertTestReceiptHash(t, repo, tenantA, verificationA, hashA)
	insertTestReceiptHash(t, repo, tenantB, verificationB, hashB)

	if _, err := repo.ReportFraudSignal(ctx, tenantA, domain.FraudSignalReport{
		VerificationRequestID: verificationB, Kind: domain.FraudSignalReceiptHash, Identifier: hex.EncodeToString(hashB[:]),
	}); !errors.Is(err, ErrFraudSignalVerificationNotFound) {
		t.Fatalf("cross-tenant receipt report error = %v, want verification not found", err)
	}
	if _, err := repo.ReportFraudSignal(ctx, tenantA, domain.FraudSignalReport{
		VerificationRequestID: verificationA, Kind: domain.FraudSignalReceiptHash, Identifier: hex.EncodeToString(hashB[:]),
	}); !errors.Is(err, ErrFraudSignalReceiptNotFound) {
		t.Fatalf("unowned receipt hash error = %v, want receipt not found", err)
	}
	report, err := repo.ReportFraudSignal(ctx, tenantA, domain.FraudSignalReport{
		VerificationRequestID: verificationA, Kind: domain.FraudSignalReceiptHash, Identifier: hex.EncodeToString(hashA[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	if err := repo.pool.QueryRow(ctx, `SELECT signal_hash FROM fraud_signal_reports WHERE id=$1`, report.ID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	want := domain.FraudSignalDigest(salt, domain.FraudSignalReceiptHash, hex.EncodeToString(hashA[:]))
	if !bytes.Equal(stored, want[:]) || bytes.Equal(stored, hashA[:]) {
		t.Fatalf("stored receipt signal = %x, want keyed HMAC distinct from receipt hash", stored)
	}
	var plaintextColumns int
	if err := repo.pool.QueryRow(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='fraud_signal_reports'
		  AND column_name IN ('identifier', 'phone', 'whatsapp', 'receipt_hash', 'payer_name')`).Scan(&plaintextColumns); err != nil {
		t.Fatal(err)
	}
	if plaintextColumns != 0 {
		t.Fatalf("fraud signal table has %d plaintext identifier columns", plaintextColumns)
	}
}

func TestFraudSignalReportsAndThresholdQueryRespectRLS(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	salt := enableTestFraudNetwork(t, admin)
	rlsPool := openRLSRolePool(t, admin)
	repo := &Store{pool: rlsPool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	reporters := make([]string, 3)
	verifications := make([]string, 3)
	reports := make([]domain.FraudSignal, 3)
	for i := range reporters {
		reporters[i], verifications[i] = newFraudSignalFixture(t, repo, fmt.Sprintf("signal-rls-%d", i), "+573001234567")
		acceptTestFraudTerms(t, repo, reporters[i])
		report, err := repo.ReportFraudSignal(ctx, reporters[i], domain.FraudSignalReport{
			VerificationRequestID: verifications[i], Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
		})
		if err != nil {
			t.Fatal(err)
		}
		reports[i] = report
	}
	observer, _ := newFraudSignalFixture(t, repo, "signal-rls-observer", "+573009876543")
	acceptTestFraudTerms(t, repo, observer)

	var count int
	if err := rlsPool.QueryRow(ctx, `SELECT count(*) FROM fraud_signal_reports`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unfiltered RLS report count = %d, %v, want 0", count, err)
	}
	tx, err := rlsPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, reporters[0]); err != nil {
		t.Fatal(err)
	}
	var visibleID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM fraud_signal_reports`).Scan(&visibleID); err != nil || visibleID != reports[0].ID {
		t.Fatalf("tenant-visible report = %q, %v, want only %s", visibleID, err, reports[0].ID)
	}
	tag, err := tx.Exec(ctx, `UPDATE fraud_signal_reports SET status='WITHDRAWN' WHERE id=$1`, reports[1].ID)
	if err != nil || tag.RowsAffected() != 0 {
		t.Fatalf("cross-tenant update rows = %d, %v, want 0", tag.RowsAffected(), err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO fraud_signal_reports (tenant_id, verification_request_id, signal_kind, signal_hash)
		VALUES ($1, $2, 'PHONE', $3)`, reporters[1], verifications[1], make([]byte, 32)); err == nil {
		t.Fatal("cross-tenant report insert succeeded under attacker RLS context")
	} else if !strings.Contains(strings.ToLower(err.Error()), "row-level security") {
		t.Fatalf("cross-tenant insert error = %v, want row-level security policy violation", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var victimStatus string
	if err := admin.QueryRow(ctx, `SELECT status FROM fraud_signal_reports WHERE id=$1`, reports[1].ID).Scan(&victimStatus); err != nil || victimStatus != string(domain.FraudSignalActive) {
		t.Fatalf("victim report status = %q, %v, want unchanged", victimStatus, err)
	}
	assertSummaryCount(t, repo, observer, time.Now().UTC(), 3)

	for _, table := range []string{"fraud_signal_reports", "fraud_signal_consents", "fraud_signal_network_config"} {
		if _, err := rlsPool.Exec(ctx, `CREATE TEMP TABLE `+table+` (LIKE public.`+table+` INCLUDING DEFAULTS)`); err != nil {
			t.Fatalf("create temporary %s shadow: %v", table, err)
		}
	}
	digest := domain.FraudSignalDigest(salt, domain.FraudSignalPhone, "+573001234567")
	if _, err := rlsPool.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, observer); err != nil {
		t.Fatal(err)
	}
	var thresholdCount int
	if err := rlsPool.QueryRow(ctx, `
		SELECT reporting_tenants FROM fraud_signal_threshold('PHONE', $1)`,
		digest[:]).Scan(&thresholdCount); err != nil || thresholdCount != 3 {
		t.Fatalf("threshold query with caller temporary relation shadows = %d, %v, want 3", thresholdCount, err)
	}

	ownerTx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer ownerTx.Rollback(ctx)
	if _, err := ownerTx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, observer); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"fraud_signal_reports", "fraud_signal_consents", "fraud_signal_network_config"} {
		if _, err := ownerTx.Exec(ctx, `CREATE TEMP TABLE `+table+` (LIKE public.`+table+` INCLUDING DEFAULTS)`); err != nil {
			t.Fatalf("create owner temporary %s shadow: %v", table, err)
		}
	}
	if err := ownerTx.QueryRow(ctx, `
		SELECT reporting_tenants FROM fraud_signal_threshold('PHONE', $1)`,
		digest[:]).Scan(&thresholdCount); err != nil || thresholdCount != 3 {
		t.Fatalf("threshold query with owner temporary relation shadows = %d, %v, want 3", thresholdCount, err)
	}

	if _, err := rlsPool.Exec(ctx, `UPDATE public.fraud_signal_network_config SET enabled=false WHERE singleton`); err == nil {
		t.Fatal("runtime role changed the global feature flag")
	}
	var enabled, forced int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE relrowsecurity), count(*) FILTER (WHERE relforcerowsecurity)
		FROM pg_class WHERE relnamespace=current_schema()::regnamespace
		  AND relname=ANY(ARRAY['fraud_signal_consents','fraud_signal_reports'])`).Scan(&enabled, &forced); err != nil || enabled != 2 || forced != 2 {
		t.Fatalf("fraud signal RLS enabled/forced = %d/%d, %v, want 2/2", enabled, forced, err)
	}
}

func enableTestFraudNetwork(t *testing.T, pool *pgxpool.Pool) []byte {
	t.Helper()
	ctx := context.Background()
	salt := bytes.Repeat([]byte{0x5a}, 32)
	if _, err := pool.Exec(ctx, `
		UPDATE fraud_signal_network_config
		SET enabled=true, hmac_salt=$1, terms_version=$2, updated_at=now()
		WHERE singleton`, salt, testFraudSignalTermsVersion); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `
			UPDATE fraud_signal_network_config
			SET enabled=false, hmac_salt=NULL, terms_version=$1, updated_at=now()
			WHERE singleton`, testFraudSignalTermsVersion)
	})
	return salt
}

func newFraudSignalFixture(t *testing.T, repo *Store, name, phone string) (string, string) {
	t.Helper()
	ctx := context.Background()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: name + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, name+"-order", 100001, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verification, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
		PaymentIntentID: intent.ID, AmountCents: intent.ExpectedAmountCents, PayerName: "Test Payer", TransferAt: time.Now().UTC(),
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil {
		t.Fatal(err)
	}
	if phone == "" {
		return tenant.ID, verification.ID
	}
	return tenant.ID, verification.ID
}

func acceptTestFraudTerms(t *testing.T, repo *Store, tenantID string) {
	t.Helper()
	if _, err := repo.AcceptFraudSignalTerms(context.Background(), tenantID, testFraudSignalTermsVersion); err != nil {
		t.Fatal(err)
	}
}

func insertTestReceiptHash(t *testing.T, repo *Store, tenantID, verificationID string, hash [32]byte) {
	t.Helper()
	if _, err := repo.pool.Exec(context.Background(), `
		INSERT INTO receipt_hashes (tenant_id, verification_request_id, payment_intent_id, sha256, dhash)
		SELECT tenant_id, id, payment_intent_id, $3, $4 FROM verification_requests WHERE tenant_id=$1 AND id=$2`,
		tenantID, verificationID, hash[:], make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
}

func assertSummaryCount(t *testing.T, repo *Store, observer string, now time.Time, want int) {
	t.Helper()
	summary, err := repo.LookupFraudSignal(context.Background(), observer, domain.FraudSignalPhone, "+573001234567", now)
	if err != nil {
		t.Fatal(err)
	}
	if want < 3 {
		if summary != nil {
			t.Fatalf("summary = %+v, want invisible below three tenants", summary)
		}
		return
	}
	if summary == nil || summary.ReportingTenants != want {
		t.Fatalf("summary = %+v, want %d reporting tenants", summary, want)
	}
}

func assertFraudAuditActions(t *testing.T, entries []domain.AuditEntry, actions ...string) {
	t.Helper()
	for _, action := range actions {
		found := false
		for _, entry := range entries {
			if entry.Action == action {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("audit action %q not found in %+v", action, entries)
		}
	}
}

func TestFraudSignalAuditNeverContainsPlaintextIdentifier(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	enableTestFraudNetwork(t, repo.pool)
	tenantID, verificationID := newFraudSignalFixture(t, repo, "signal-audit-privacy", "+573001234567")
	acceptTestFraudTerms(t, repo, tenantID)
	if _, err := repo.ReportFraudSignal(ctx, tenantID, domain.FraudSignalReport{
		VerificationRequestID: verificationID, Kind: domain.FraudSignalPhone, Identifier: "+573001234567",
	}); err != nil {
		t.Fatal(err)
	}
	entries, err := repo.ListAudit(ctx, tenantID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "+573001234567") || strings.Contains(string(raw), "3001234567") {
		t.Fatalf("audit contains plaintext phone: %s", raw)
	}
}
