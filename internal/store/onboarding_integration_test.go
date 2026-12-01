package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func createOnboardingTenant(t *testing.T, repo *Store, email string) CreatedTenant {
	t.Helper()
	created, err := repo.CreateTenant(context.Background(), NewTenant{
		RegisteredEmail: email, AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	return created
}

func onboardingBankMessage(tenantID, messageID string, amount int64, date time.Time) BankMessage {
	input := testBankMessage(tenantID, messageID, amount, date)
	body := []byte(fmt.Sprintf("Monto: $%d Cuenta destino: 4321 %s", amount, messageID))
	input.Payment.NormalizedBody = body
	input.BodyHash = sha256.Sum256(body)
	input.Raw = []byte("From: bank\r\nTo: tenant@example.com\r\n\r\n" + string(body))
	return input
}

func verifyTestAccount(t *testing.T, repo *Store, tenantID string) {
	t.Helper()
	if err := repo.withTenantTx(context.Background(), tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `
			UPDATE tenant_accounts SET verified=true, verified_at=now() WHERE tenant_id=$1`, tenantID)
		return err
	}); err != nil {
		t.Fatalf("trust test account: %v", err)
	}
}

func TestCreateTenantStartsActiveWithUnverifiedAccountAndQuotas(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	created := createOnboardingTenant(t, repo, "onboarding-defaults@example.com")

	if created.Status != domain.TenantActive || created.Plan != "FREE" || created.APIRateLimit != 60 || created.APIRateWindowSeconds != 60 {
		t.Fatalf("tenant defaults = %+v", created.Tenant)
	}
	accounts, err := repo.ListTenantAccounts(ctx, created.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("ListTenantAccounts() = %+v, %v", accounts, err)
	}
	if accounts[0].Verified || accounts[0].VerifiedAt != nil || accounts[0].Key != "3000000000" {
		t.Fatalf("new account = %+v, want unverified", accounts[0])
	}
	resolved, ok, err := repo.TenantByInboundAddress(ctx, created.InboundAddress)
	if err != nil || !ok || resolved.ID != created.ID {
		t.Fatalf("new inbound address resolution = %+v, %v, %v", resolved, ok, err)
	}
}

func TestVerificationTransferVerifiesAccountWithoutConfirmingPayment(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "verify-transfer@example.com")
	accounts, err := repo.ListTenantAccounts(ctx, tenant.ID)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("accounts = %+v, %v", accounts, err)
	}
	accountID := accounts[0].ID
	other := createOnboardingTenant(t, repo, "verify-other@example.com")
	if _, err := repo.CreateAccountVerificationChallenge(ctx, other.ID, accountID, 100, 200); !errors.Is(err, ErrTenantAccountNotFound) {
		t.Fatalf("cross-tenant challenge error = %v", err)
	}
	challenge, err := repo.CreateAccountVerificationChallenge(ctx, tenant.ID, accountID, 54321, 54321)
	if err != nil || challenge.AmountCents != 54321 || challenge.ExpiresAt.Before(time.Now()) {
		t.Fatalf("challenge = %+v, %v", challenge, err)
	}
	if _, err := repo.CreateAccountVerificationChallenge(ctx, tenant.ID, accountID, 100, 200); !errors.Is(err, ErrVerificationChallengeExists) {
		t.Fatalf("duplicate active challenge error = %v", err)
	}
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "verification-order", 54320, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if intent.ExpectedAmountCents != challenge.AmountCents {
		t.Fatalf("verification intent amount = %d, want challenge amount %d", intent.ExpectedAmountCents, challenge.AmountCents)
	}

	wrongAmount := onboardingBankMessage(tenant.ID, "<wrong-verification@example.com>", challenge.AmountCents+1, time.Now())
	result, err := repo.IngestBankMessage(ctx, wrongAmount)
	if err != nil || result.Status != "ACCOUNT_UNVERIFIED" || result.PaymentIntentID != "" {
		t.Fatalf("wrong-amount ingest = %+v, %v", result, err)
	}
	gotIntent, _, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || gotIntent.Status != "PENDING" {
		t.Fatalf("intent after unverified mail = %+v, %v", gotIntent, err)
	}

	verification := onboardingBankMessage(tenant.ID, "<account-verification@example.com>", challenge.AmountCents, time.Now())
	result, err = repo.IngestBankMessage(ctx, verification)
	if err != nil || result.Status != "ACCOUNT_VERIFIED" || result.PaymentIntentID != "" {
		t.Fatalf("verification ingest = %+v, %v", result, err)
	}
	accounts, err = repo.ListTenantAccounts(ctx, tenant.ID)
	if err != nil || len(accounts) != 1 || !accounts[0].Verified || accounts[0].VerifiedAt == nil {
		t.Fatalf("verified account = %+v, %v", accounts, err)
	}
	var consumedAt *time.Time
	if err := repo.pool.QueryRow(ctx, `
		SELECT consumed_at FROM account_verification_challenges WHERE id=$1`, challenge.ID).Scan(&consumedAt); err != nil || consumedAt == nil {
		t.Fatalf("challenge consumed_at = %v, %v", consumedAt, err)
	}
	if _, err := repo.CreateAccountVerificationChallenge(ctx, tenant.ID, accountID, 100, 200); !errors.Is(err, ErrAccountAlreadyVerified) {
		t.Fatalf("verified-account challenge error = %v", err)
	}
	gotIntent, _, err = repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || gotIntent.Status != "PENDING" {
		t.Fatalf("verification confirmed a payment intent: %+v, %v", gotIntent, err)
	}
	paymentIntent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "verified-payment-order", 54320, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	payment := onboardingBankMessage(tenant.ID, "<verified-payment@example.com>", paymentIntent.ExpectedAmountCents, time.Now())
	result, err = repo.IngestBankMessage(ctx, payment)
	if err != nil || result.Status != "MATCHED" || result.PaymentIntentID != paymentIntent.ID {
		t.Fatalf("verified payment ingest = %+v, %v", result, err)
	}
}

func TestExpiredVerificationChallengeDoesNotVerifyAccount(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "expired-challenge@example.com")
	accounts, _ := repo.ListTenantAccounts(ctx, tenant.ID)
	challenge, err := repo.CreateAccountVerificationChallenge(ctx, tenant.ID, accounts[0].ID, 700, 700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE account_verification_challenges SET created_at=now()-interval '2 minutes', expires_at=now()-interval '1 second' WHERE id=$1`, challenge.ID); err != nil {
		t.Fatal(err)
	}
	result, err := repo.IngestBankMessage(ctx, onboardingBankMessage(tenant.ID, "<expired-verification@example.com>", 700, time.Now()))
	if err != nil || result.Status != "ACCOUNT_UNVERIFIED" {
		t.Fatalf("expired challenge ingest = %+v, %v", result, err)
	}
	accounts, _ = repo.ListTenantAccounts(ctx, tenant.ID)
	if accounts[0].Verified {
		t.Fatal("expired challenge verified the account")
	}
}

func TestExpiredVerificationChallengeCanBeReplaced(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "replace-expired-challenge@example.com")
	accounts, _ := repo.ListTenantAccounts(ctx, tenant.ID)
	expired, err := repo.CreateAccountVerificationChallenge(ctx, tenant.ID, accounts[0].ID, 700, 700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE account_verification_challenges SET created_at=now()-interval '2 minutes', expires_at=now()-interval '1 second' WHERE id=$1`, expired.ID); err != nil {
		t.Fatal(err)
	}
	replacement, err := repo.CreateAccountVerificationChallenge(ctx, tenant.ID, accounts[0].ID, 800, 800)
	if err != nil {
		t.Fatalf("replacement challenge error = %v", err)
	}
	if replacement.ID == expired.ID || replacement.AmountCents != 800 {
		t.Fatalf("replacement = %+v, expired = %+v", replacement, expired)
	}
	var supersededAt *time.Time
	if err := repo.pool.QueryRow(ctx, `SELECT superseded_at FROM account_verification_challenges WHERE id=$1`, expired.ID).Scan(&supersededAt); err != nil || supersededAt == nil {
		t.Fatalf("expired challenge superseded_at = %v, %v", supersededAt, err)
	}
}

func TestAccountKeyChangeRequiresNewVerification(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "key-change@example.com")
	verifyTestAccount(t, repo, tenant.ID)
	if err := repo.UpsertTenantAccount(ctx, tenant.ID, "BANCOLOMBIA", "4321", "3000000000"); err != nil {
		t.Fatal(err)
	}
	accounts, _ := repo.ListTenantAccounts(ctx, tenant.ID)
	if !accounts[0].Verified {
		t.Fatal("unchanged account key cleared verification")
	}
	if err := repo.UpsertTenantAccount(ctx, tenant.ID, "BANCOLOMBIA", "4321", "@newkey"); err != nil {
		t.Fatal(err)
	}
	accounts, _ = repo.ListTenantAccounts(ctx, tenant.ID)
	if accounts[0].Verified || accounts[0].VerifiedAt != nil || accounts[0].Key != "@newkey" {
		t.Fatalf("changed-key account = %+v", accounts[0])
	}
}

func TestInboundAddressRotationRevokesOrOverlapsAndAudits(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "rotate-inbound@example.com")
	rotated, err := repo.RotateInboundAddress(ctx, tenant.ID, 0)
	if err != nil || rotated == tenant.InboundAddress || !strings.HasSuffix(rotated, "@in.example.com") {
		t.Fatalf("RotateInboundAddress() = %q, %v", rotated, err)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, tenant.InboundAddress); err != nil || ok {
		t.Fatalf("old address after immediate rotation = %v, %v", ok, err)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, rotated); err != nil || !ok {
		t.Fatalf("new address after rotation = %v, %v", ok, err)
	}

	overlapped, err := repo.RotateInboundAddress(ctx, tenant.ID, 60)
	if err != nil || overlapped == rotated {
		t.Fatalf("overlap rotation = %q, %v", overlapped, err)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, rotated); err != nil || !ok {
		t.Fatalf("old address during overlap = %v, %v", ok, err)
	}
	oldToken := strings.TrimPrefix(strings.SplitN(rotated, "@", 2)[0], "t_")
	oldHash := sha256.Sum256([]byte(oldToken))
	if _, err := repo.pool.Exec(ctx, `
		UPDATE inbound_addresses SET created_at=now()-interval '2 minutes', revoked_at=now()-interval '1 second'
		WHERE tenant_id=$1 AND token_hash=$2`, tenant.ID, oldHash[:]); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, rotated); err != nil || ok {
		t.Fatalf("old address after overlap = %v, %v", ok, err)
	}

	entries, err := repo.ListAudit(ctx, tenant.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var rotations int
	for _, entry := range entries {
		if entry.Action == "tenant.inbound_address.rotate" {
			rotations++
			if strings.Contains(fmt.Sprint(entry.Diff), tenant.InboundAddress) || strings.Contains(fmt.Sprint(entry.Diff), rotated) || strings.Contains(fmt.Sprint(entry.Diff), overlapped) {
				t.Fatalf("rotation audit leaked an inbound address: %+v", entry.Diff)
			}
		}
	}
	if rotations != 2 {
		t.Fatalf("rotation audit count = %d, want 2", rotations)
	}
}

func TestSuspendedTenantCannotCreateIntentsOrReconcileMail(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "suspended@example.com")
	verifyTestAccount(t, repo, tenant.ID)
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "suspended-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	suspended := domain.TenantSuspended
	updated, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &suspended})
	if err != nil || updated.Status != domain.TenantSuspended {
		t.Fatalf("UpdateTenantLifecycle() = %+v, %v", updated, err)
	}
	if _, err := repo.CreatePaymentIntent(ctx, tenant.ID, "blocked-order", 100000, time.Hour); !errors.Is(err, ErrTenantSuspended) {
		t.Fatalf("suspended CreatePaymentIntent() error = %v", err)
	}
	result, err := repo.IngestBankMessage(ctx, onboardingBankMessage(tenant.ID, "<suspended-bank@example.com>", intent.ExpectedAmountCents, time.Now()))
	if err != nil || result.Status != "TENANT_SUSPENDED" || result.PaymentIntentID != "" {
		t.Fatalf("suspended ingest = %+v, %v", result, err)
	}
	gotIntent, _, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || gotIntent.Status != "PENDING" {
		t.Fatalf("suspended intent = %+v, %v", gotIntent, err)
	}
	if err := repo.RecordReview(ctx, ReviewMessage{
		TenantID: tenant.ID, Source: "bancolombia", MessageID: "<suspended-review@example.com>",
		BodyHash: sha256.Sum256([]byte("suspended")), Status: "REVIEW", Raw: []byte("suspended"),
	}); err != nil {
		t.Fatal(err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "TENANT_SUSPENDED", 10, 0)
	if err != nil || len(messages) != 2 {
		t.Fatalf("suspended messages = %+v, %v", messages, err)
	}

	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	result, err = repo.IngestBankMessage(ctx, onboardingBankMessage(tenant.ID, "<reactivated-bank@example.com>", intent.ExpectedAmountCents, time.Now()))
	if err != nil || result.Status != "MATCHED" {
		t.Fatalf("reactivated ingest = %+v, %v", result, err)
	}
}

func TestSaveGmailConfirmationRechecksSuspensionAfterTenantLock(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "gmail-suspension-race@example.com")
	tx, err := repo.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT id FROM tenants WHERE id=$1 FOR UPDATE`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	saved := make(chan error, 1)
	go func() {
		saved <- repo.SaveGmailConfirmation(ctx, tenant.ID, "12345678", time.Now().UTC())
	}()
	select {
	case err := <-saved:
		t.Fatalf("Gmail save completed before the tenant lock was released: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := tx.Exec(ctx, `UPDATE tenants SET status='SUSPENDED' WHERE id=$1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-saved:
		if !errors.Is(err, ErrTenantSuspended) {
			t.Fatalf("SaveGmailConfirmation() error = %v, want ErrTenantSuspended", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SaveGmailConfirmation() did not finish after the tenant lock was released")
	}
	if code, found, err := repo.LatestGmailConfirmation(ctx, tenant.ID, time.Now()); err != nil || found || code != "" {
		t.Fatalf("suspended Gmail confirmation = %q, %v, %v", code, found, err)
	}
}

func TestTenantLifecycleValidatesQuotasAndDeletedState(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "lifecycle@example.com")
	plan := "pro"
	limit := 120
	window := int64(30)
	updated, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{
		Plan: &plan, APIRateLimit: &limit, APIRateWindowSeconds: &window,
	})
	if err != nil || updated.Plan != "PRO" || updated.APIRateLimit != 120 || updated.APIRateWindowSeconds != 30 {
		t.Fatalf("quota update = %+v, %v", updated, err)
	}
	invalidStatus := domain.TenantStatus("UNKNOWN")
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &invalidStatus}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid status error = %v", err)
	}
	zero := 0
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{APIRateLimit: &zero}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("zero quota error = %v", err)
	}
	deleted := domain.TenantDeleted
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &deleted}); err != nil {
		t.Fatal(err)
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &active}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("reactivate deleted tenant error = %v", err)
	}
	if _, ok, err := repo.TenantByInboundAddress(ctx, tenant.InboundAddress); err != nil || ok {
		t.Fatalf("deleted inbound address = %v, %v", ok, err)
	}
}

func TestSuspendedTenantPausesOutboxReadsUntilReactivated(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createOnboardingTenant(t, repo, "paused-webhook@example.com")
	resolved, ok, err := repo.TenantByInboundAddress(ctx, tenant.InboundAddress)
	if err != nil || !ok || resolved.ID != tenant.ID || len(resolved.Accounts) != 1 {
		t.Fatalf("RLS inbound resolution = %+v, %v, %v", resolved, ok, err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "paused-order", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.IngestBankMessage(ctx, onboardingBankMessage(tenant.ID, "<paused-bank@example.com>", intent.ExpectedAmountCents, time.Now())); err != nil {
		t.Fatal(err)
	}
	countEvents := func() int {
		t.Helper()
		var count int
		if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE tenant_id=$1 AND status='PENDING'`, tenant.ID).Scan(&count)
		}); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if countEvents() != 1 {
		t.Fatalf("active outbox count = %d, want 1", countEvents())
	}
	suspended := domain.TenantSuspended
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &suspended}); err != nil {
		t.Fatal(err)
	}
	if countEvents() != 0 {
		t.Fatalf("suspended outbox count = %d, want 0", countEvents())
	}
	active := domain.TenantActive
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Status: &active}); err != nil {
		t.Fatal(err)
	}
	if countEvents() != 1 {
		t.Fatalf("reactivated outbox count = %d, want 1", countEvents())
	}
}
