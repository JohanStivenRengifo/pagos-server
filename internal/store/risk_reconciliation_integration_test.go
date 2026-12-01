package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
)

func TestRiskPolicyDefaultsAndPersistsConfigurableWeights(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "risk-policy@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := repo.GetRiskPolicy(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, domain.DefaultRiskPolicy()) {
		t.Fatalf("default risk policy = %+v", got)
	}

	want := domain.DefaultRiskPolicy()
	want.ReviewThreshold = 40
	want.NotFoundCount = 4
	want.VelocityCount = 6
	want.VelocityWindow = 2 * time.Minute
	want.Weights[domain.RiskRuleAmountMismatch] = 12
	want.Weights[domain.RiskRuleReceiptReused] = 55
	updated, err := repo.UpdateRiskPolicy(ctx, tenant.ID, want)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(updated, want) {
		t.Fatalf("updated risk policy = %+v, want %+v", updated, want)
	}
	got, err = repo.GetRiskPolicy(ctx, tenant.ID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("persisted risk policy = %+v, %v, want %+v", got, err, want)
	}

	entries, err := repo.ListAudit(ctx, tenant.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if entry.Action == "risk_policy.update" && entry.TargetType == "risk_policy" {
			found = true
		}
	}
	if !found {
		t.Fatalf("risk policy update was not audited: %+v", entries)
	}
}

func TestCreateVerificationPersistsRiskAssessmentAndSetsIntentReview(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, _ := newVerificationFixture(t, repo, "risk-score", 100001, "Otra Persona", now)
	policy := domain.DefaultRiskPolicy()
	policy.ReviewThreshold = 20
	if _, err := repo.UpdateRiskPolicy(ctx, tenantID, policy); err != nil {
		t.Fatal(err)
	}

	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 100001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.VerificationMismatch || got.Risk == nil {
		t.Fatalf("verification = %+v, want MISMATCH with risk", got)
	}
	if got.Risk.Score != 25 || got.Risk.Threshold != 20 || !got.Risk.ReviewRequired || len(got.Risk.TriggeredRules) != 1 ||
		got.Risk.TriggeredRules[0].RuleID != domain.RiskRulePayerMismatch || got.Risk.TriggeredRules[0].Weight != 25 {
		t.Fatalf("risk assessment = %+v", got.Risk)
	}
	if got.Risk.ID == "" || got.Risk.PaymentIntentID != intentID || got.Risk.VerificationRequestID != got.ID || got.Risk.CreatedAt.IsZero() {
		t.Fatalf("risk assessment identity = %+v", got.Risk)
	}
	intent, ok, err := repo.GetPaymentIntent(ctx, tenantID, intentID)
	if err != nil || !ok || !intent.ReviewRequired || intent.ReviewReason != "RISK_THRESHOLD" {
		t.Fatalf("intent review state = %+v, %v, %v", intent, ok, err)
	}

	var score, threshold int
	var review bool
	var explanation string
	var triggered []byte
	if err := repo.pool.QueryRow(ctx, `
		SELECT score, threshold, review_required, explanation, triggered_rules
		FROM risk_assessments WHERE id=$1`, got.Risk.ID).Scan(&score, &threshold, &review, &explanation, &triggered); err != nil {
		t.Fatal(err)
	}
	var rules []domain.TriggeredRiskRule
	if err := json.Unmarshal(triggered, &rules); err != nil {
		t.Fatal(err)
	}
	if score != got.Risk.Score || threshold != got.Risk.Threshold || review != got.Risk.ReviewRequired ||
		explanation != got.Risk.Explanation || !reflect.DeepEqual(rules, got.Risk.TriggeredRules) {
		t.Fatalf("persisted risk = score %d threshold %d review %t explanation %q rules %+v", score, threshold, review, explanation, rules)
	}
}

func TestCreateVerificationScoresRepeatedNotFoundAndVelocity(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenantID, intentID := newVerificationOrder(t, repo, "risk-repeat", 200001)
	policy := domain.DefaultRiskPolicy()
	policy.NotFoundCount = 2
	policy.VelocityCount = 2
	policy.ReviewThreshold = 20
	if _, err := repo.UpdateRiskPolicy(ctx, tenantID, policy); err != nil {
		t.Fatal(err)
	}
	request := domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 200001, PayerName: "Juan Garcia", TransferAt: time.Now().UTC().Add(-16 * time.Minute),
	}
	verificationPolicy := domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6}
	first, err := repo.CreateVerification(ctx, tenantID, request, verificationPolicy)
	if err != nil || first.Status != domain.VerificationNotFound || first.Risk == nil || len(first.Risk.TriggeredRules) != 0 {
		t.Fatalf("first NOT_FOUND = %+v, %v", first, err)
	}
	second, err := repo.CreateVerification(ctx, tenantID, request, verificationPolicy)
	if err != nil || second.Status != domain.VerificationNotFound || second.Risk == nil {
		t.Fatalf("second NOT_FOUND = %+v, %v", second, err)
	}
	if second.Risk.Score != 45 || !second.Risk.ReviewRequired || len(second.Risk.TriggeredRules) != 2 ||
		second.Risk.TriggeredRules[0].RuleID != domain.RiskRuleRepeatedNotFound ||
		second.Risk.TriggeredRules[1].RuleID != domain.RiskRuleAnomalousVelocity {
		t.Fatalf("repeat/velocity risk = %+v", second.Risk)
	}
}

func TestCreateVerificationScoresSelfTransfer(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, _ := newVerificationFixture(t, repo, "self", 300001, "self", now)
	policy := domain.DefaultRiskPolicy()
	policy.ReviewThreshold = 40
	if _, err := repo.UpdateRiskPolicy(ctx, tenantID, policy); err != nil {
		t.Fatal(err)
	}
	got, err := repo.CreateVerification(ctx, tenantID, domain.VerificationRequest{
		PaymentIntentID: intentID, AmountCents: 300001, PayerName: "SELF", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || got.Risk == nil || got.Risk.Score != 40 || !got.Risk.ReviewRequired ||
		len(got.Risk.TriggeredRules) != 1 || got.Risk.TriggeredRules[0].RuleID != domain.RiskRuleSelfTransfer {
		t.Fatalf("self-transfer verification = %+v, %v", got, err)
	}
}

func TestAuthenticExactTransferClearsIntentReviewState(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "clear-review@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "clear-review", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `
		UPDATE payment_intents SET review_required=true, review_reason='RISK_THRESHOLD'
		WHERE tenant_id=$1 AND id=$2`, tenant.ID, intent.ID); err != nil {
		t.Fatal(err)
	}
	result, err := repo.IngestBankMessage(ctx, testBankMessage(tenant.ID, "<clear-review@example.com>", 100001, time.Now().UTC()))
	if err != nil || result.Status != "MATCHED" {
		t.Fatalf("exact transfer ingestion = %+v, %v", result, err)
	}
	storedIntent, ok, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || !ok || storedIntent.Status != "PAID" || storedIntent.ReviewRequired || storedIntent.ReviewReason != "" {
		t.Fatalf("matched intent review state = %+v, %v, %v", storedIntent, ok, err)
	}
}

func TestIngestBankMessageMarksUniquePartialAndExcessTransfersForReview(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		amount int64
		reason string
	}{
		{name: "partial", amount: 90000, reason: domain.ReviewReasonPartialPayment},
		{name: "excess", amount: 110001, reason: domain.ReviewReasonExcessPayment},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tenant, err := repo.CreateTenant(ctx, NewTenant{
				RegisteredEmail: "amount-" + tc.name + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
			})
			if err != nil {
				t.Fatal(err)
			}
			verifyTestAccount(t, repo, tenant.ID)
			intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "amount-"+tc.name, 100000, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			input := testBankMessage(tenant.ID, "<amount-"+tc.name+"@example.com>", tc.amount, time.Now().UTC())
			result, err := repo.IngestBankMessage(ctx, input)
			if err != nil || result.Status != "REVIEW" {
				t.Fatalf("IngestBankMessage() = %+v, %v, want REVIEW", result, err)
			}
			messages, err := repo.ListInboundMessages(ctx, tenant.ID, "REVIEW", 10, 0)
			if err != nil || len(messages) != 1 {
				t.Fatalf("review messages = %+v, %v", messages, err)
			}
			message := messages[0]
			if message.Reason != tc.reason || !strings.Contains(message.ReviewSuggestion, intent.ID) ||
				!strings.Contains(message.ReviewSuggestion, "90000") && tc.name == "partial" {
				t.Fatalf("review message = %+v", message)
			}
			storedIntent, ok, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
			if err != nil || !ok || !storedIntent.ReviewRequired || storedIntent.ReviewReason != tc.reason {
				t.Fatalf("reviewed intent = %+v, %v, %v", storedIntent, ok, err)
			}
		})
	}
}

func TestCreateVerificationSuggestsPartialAuthenticTransferWithoutPaying(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "partial-verification@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	ingestUnmatchedVerificationTransfer(t, repo, tenant.ID, "partial-verification", 90000, now, "Juan Garcia")
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "partial-verification", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	setVerificationOrderCreatedAt(t, repo, tenant.ID, intent.ID, now.Add(-time.Minute))

	got, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
		PaymentIntentID: intent.ID, AmountCents: 100001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.VerificationPending || !got.ReviewRequired || got.Reason != domain.ReviewReasonPartialPayment || got.Suggestion == nil ||
		got.Suggestion.Kind != domain.ReconciliationSuggestionPartial || got.Suggestion.ReceivedAmountCents != 90000 ||
		got.Suggestion.ExpectedAmountCents != 100001 || got.Suggestion.InboundMessageID == "" {
		t.Fatalf("partial verification = %+v", got)
	}
	storedIntent, ok, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || !ok || storedIntent.Status != "PENDING" || !storedIntent.ReviewRequired || storedIntent.ReviewReason != domain.ReviewReasonPartialPayment {
		t.Fatalf("partial verification intent = %+v, %v, %v", storedIntent, ok, err)
	}
	message, ok, err := repo.GetInboundMessage(ctx, tenant.ID, got.Suggestion.InboundMessageID)
	if err != nil || !ok || message.Status != "REVIEW" || message.Reason != domain.ReviewReasonPartialPayment || message.ReviewSuggestion == "" {
		t.Fatalf("partial verification transfer = %+v, %v, %v", message, ok, err)
	}
}

func TestCreateVerificationDoesNotSuggestTransfersForPaidIntent(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "paid-suggestion@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	ingestUnmatchedVerificationTransfer(t, repo, tenant.ID, "paid-suggestion", 90000, now, "Juan Garcia")
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "paid-suggestion", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	setVerificationOrderCreatedAt(t, repo, tenant.ID, intent.ID, now.Add(-time.Minute))
	if _, err := repo.pool.Exec(ctx, `UPDATE payment_intents SET status='PAID', paid_at=now() WHERE tenant_id=$1 AND id=$2`, tenant.ID, intent.ID); err != nil {
		t.Fatal(err)
	}
	got, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
		PaymentIntentID: intent.ID, AmountCents: 100001, PayerName: "Juan Garcia", TransferAt: now,
	}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
	if err != nil || got.Status != domain.VerificationAlreadyUsed || got.Suggestion != nil {
		t.Fatalf("paid intent verification = %+v, %v", got, err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "UNMATCHED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("paid intent changed transfer review state: %+v, %v", messages, err)
	}
}

func TestReconcilePaymentIntentRequiresReasonAndAuthenticUnmatchedTransfer(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, transferID := newVerificationFixture(t, repo, "manual", 400001, "Juan Garcia", now.Add(-time.Minute))
	actor := domain.AuditActor{Type: "api_key", UserID: "99999999-9999-4999-8999-999999999999", KeyID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", IP: "192.0.2.1"}
	ctx = domain.WithAuditActor(ctx, actor)

	if _, err := repo.ReconcilePaymentIntent(ctx, tenantID, intentID, transferID, "   "); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("blank reason error = %v, want ErrInvalidInput", err)
	}
	result, err := repo.ReconcilePaymentIntent(ctx, tenantID, intentID, transferID, "Bank evidence confirmed by administrator")
	if err != nil {
		t.Fatal(err)
	}
	if result.PaymentIntentID != intentID || result.InboundMessageID != transferID || result.AmountCents != 400001 || result.Status != "MATCHED" || result.ID == "" {
		t.Fatalf("reconciliation result = %+v", result)
	}
	intent, ok, err := repo.GetPaymentIntent(ctx, tenantID, intentID)
	if err != nil || !ok || intent.Status != "PAID" || intent.MatchedMessageID != transferID || intent.ReviewRequired {
		t.Fatalf("reconciled intent = %+v, %v, %v", intent, ok, err)
	}
	message, ok, err := repo.GetInboundMessage(ctx, tenantID, transferID)
	if err != nil || !ok || message.Status != "MATCHED" || message.MatchedPaymentIntentID != intentID {
		t.Fatalf("reconciled transfer = %+v, %v, %v", message, ok, err)
	}
	entries, err := repo.ListAudit(ctx, tenantID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range entries {
		if entry.Action == "payment_intent.reconcile" && entry.TargetID == intentID && entry.ActorUserID == actor.UserID &&
			entry.ActorKeyID == actor.KeyID && entry.Diff["reason"] == "Bank evidence confirmed by administrator" &&
			entry.Diff["inbound_message_id"] == transferID {
			found = true
		}
	}
	if !found {
		t.Fatalf("manual reconciliation audit = %+v", entries)
	}
	if _, err := repo.ReconcilePaymentIntent(ctx, tenantID, intentID, transferID, "second attempt"); !errors.Is(err, ErrPaymentIntentNotPending) {
		t.Fatalf("second reconciliation error = %v, want ErrPaymentIntentNotPending", err)
	}
}

func TestReconcilePaymentIntentCanResolveAuthenticPartialReview(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "partial-manual@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "partial-manual", 100000, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	input := testBankMessage(tenant.ID, "<partial-manual@example.com>", 90000, time.Now().UTC())
	if result, err := repo.IngestBankMessage(ctx, input); err != nil || result.Status != "REVIEW" {
		t.Fatalf("partial ingestion = %+v, %v", result, err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "REVIEW", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("partial review messages = %+v, %v", messages, err)
	}
	result, err := repo.ReconcilePaymentIntent(ctx, tenant.ID, intent.ID, messages[0].ID, "Administrator accepted partial bank transfer")
	if err != nil || result.AmountCents != 90000 || result.Status != "MATCHED" {
		t.Fatalf("partial reconciliation = %+v, %v", result, err)
	}
	storedIntent, ok, err := repo.GetPaymentIntent(ctx, tenant.ID, intent.ID)
	if err != nil || !ok || storedIntent.Status != "PAID" || storedIntent.ReviewRequired {
		t.Fatalf("partial reconciled intent = %+v, %v, %v", storedIntent, ok, err)
	}
}

func TestRiskAndReconciliationTablesEnforceTenantRLS(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatal(err)
	}
	repo := &Store{pool: admin, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	type seedResult struct {
		tenantID, intentID, verificationID, transferID, riskID, reconciliationID string
	}
	seed := func(label string, threshold int) seedResult {
		t.Helper()
		tenant, err := repo.CreateTenant(ctx, NewTenant{
			RegisteredEmail: label + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
		})
		if err != nil {
			t.Fatal(err)
		}
		policy := domain.DefaultRiskPolicy()
		policy.ReviewThreshold = threshold
		if _, err := repo.UpdateRiskPolicy(ctx, tenant.ID, policy); err != nil {
			t.Fatal(err)
		}
		verifyTestAccount(t, repo, tenant.ID)
		now := time.Now().UTC()
		input := testBankMessage(tenant.ID, "<"+label+"@example.com>", 100001, now.Add(-time.Minute))
		input.Payment.PayerName = "Juan Garcia"
		if result, err := repo.IngestBankMessage(ctx, input); err != nil || result.Status != "UNMATCHED" {
			t.Fatalf("seed transfer = %+v, %v", result, err)
		}
		messages, err := repo.ListInboundMessages(ctx, tenant.ID, "UNMATCHED", 10, 0)
		if err != nil || len(messages) != 1 {
			t.Fatalf("seed messages = %+v, %v", messages, err)
		}
		intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, label, 100000, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		setVerificationOrderCreatedAt(t, repo, tenant.ID, intent.ID, now.Add(-2*time.Minute))
		verification, err := repo.CreateVerification(ctx, tenant.ID, domain.VerificationRequest{
			PaymentIntentID: intent.ID, AmountCents: 100001, PayerName: "Juan Garcia", TransferAt: now.Add(-time.Minute),
		}, domain.VerificationPolicy{TransferWindow: 15 * time.Minute, ReceiptDistanceThreshold: 6})
		if err != nil || verification.Risk == nil {
			t.Fatalf("seed verification = %+v, %v", verification, err)
		}
		reconciliation, err := repo.ReconcilePaymentIntent(ctx, tenant.ID, intent.ID, messages[0].ID, "RLS fixture reconciliation")
		if err != nil {
			t.Fatal(err)
		}
		return seedResult{
			tenantID: tenant.ID, intentID: intent.ID, verificationID: verification.ID,
			transferID: messages[0].ID, riskID: verification.Risk.ID, reconciliationID: reconciliation.ID,
		}
	}
	attacker := seed("rls-risk-attacker", 40)
	victim := seed("rls-risk-victim", 60)

	var enabled, forced int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE relrowsecurity), count(*) FILTER (WHERE relforcerowsecurity)
		FROM pg_class WHERE relnamespace='public'::regnamespace
		  AND relname=ANY($1::text[])`, []string{"risk_policies", "risk_assessments", "payment_reconciliations"}).Scan(&enabled, &forced); err != nil {
		t.Fatal(err)
	}
	if enabled != 3 || forced != 3 {
		t.Fatalf("new tables with RLS enabled/forced = %d/%d, want 3/3", enabled, forced)
	}

	rlsPool := openRLSRolePool(t, admin)
	for _, table := range []string{"risk_policies", "risk_assessments", "payment_reconciliations"} {
		var count int
		if err := rlsPool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("unfiltered %s read: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("unfiltered %s count = %d, want 0", table, count)
		}
	}

	tx, err := rlsPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, attacker.tenantID); err != nil {
		t.Fatal(err)
	}
	for table, wantID := range map[string]string{
		"risk_policies":           attacker.tenantID,
		"risk_assessments":        attacker.riskID,
		"payment_reconciliations": attacker.reconciliationID,
	} {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&count); err != nil {
			t.Fatalf("attacker %s read: %v", table, err)
		}
		if count != 1 {
			t.Errorf("attacker %s count = %d, want 1", table, count)
		}
		var id string
		idColumn := "id::text"
		if table == "risk_policies" {
			idColumn = "tenant_id::text"
		}
		if err := tx.QueryRow(ctx, `SELECT `+idColumn+` FROM `+table+` WHERE tenant_id=$1`, attacker.tenantID).Scan(&id); err != nil || id != wantID {
			t.Errorf("attacker %s id = %q, %v, want %q", table, id, err, wantID)
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO risk_policies (tenant_id, review_threshold, not_found_count, velocity_count, velocity_window_seconds, weights)
		VALUES ($1, 50, 3, 10, 60, '{"AMOUNT_MISMATCH":30,"PAYER_MISMATCH":25,"REPEATED_NOT_FOUND":20,"ANOMALOUS_VELOCITY":25,"SELF_TRANSFER":40,"RECEIPT_REUSED":35}'::jsonb)`, victim.tenantID); err == nil {
		t.Fatal("cross-tenant risk policy insert unexpectedly succeeded")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO risk_assessments (tenant_id, payment_intent_id, verification_request_id, score, threshold, review_required, triggered_rules, explanation)
		VALUES ($1, $2, $3, 0, 50, false, '[]'::jsonb, 'cross tenant')`, victim.tenantID, victim.intentID, victim.verificationID); err == nil {
		t.Fatal("cross-tenant risk assessment insert unexpectedly succeeded")
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO payment_reconciliations
			(tenant_id, payment_intent_id, inbound_message_id, amount_cents, status, reason, actor_type)
		VALUES ($1, $2, $3, 100001, 'MATCHED', 'cross tenant', 'api_key')`, victim.tenantID, victim.intentID, victim.transferID); err == nil {
		t.Fatal("cross-tenant reconciliation insert unexpectedly succeeded")
	}
	_ = tx.Rollback(ctx)

	for table, victimID := range map[string]string{
		"risk_assessments":        victim.riskID,
		"payment_reconciliations": victim.reconciliationID,
	} {
		var count int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE id=$1`, victimID).Scan(&count); err != nil || count != 1 {
			t.Fatalf("victim %s row changed: count=%d err=%v", table, count, err)
		}
	}
	if _, err := admin.Exec(ctx, `UPDATE payment_reconciliations SET reason='mutated' WHERE id=$1`, attacker.reconciliationID); err == nil {
		t.Fatal("append-only reconciliation row was updated")
	}
	if _, err := admin.Exec(ctx, `DELETE FROM payment_reconciliations WHERE id=$1`, attacker.reconciliationID); err == nil {
		t.Fatal("append-only reconciliation row was deleted")
	}
}

func TestReconcilePaymentIntentRejectsUnauthenticAndCrossTenantTransfers(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	tenantID, intentID, _ := newVerificationFixture(t, repo, "manual-auth", 500001, "Juan Garcia", now.Add(-time.Minute))
	otherTenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "manual-other@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	verifyTestAccount(t, repo, otherTenant.ID)
	input := testBankMessage(otherTenant.ID, "<manual-other@example.com>", 500001, now.Add(-time.Minute))
	input.DKIMDomain = ""
	input.SignedHeaders = nil
	if result, err := repo.IngestBankMessage(ctx, input); err != nil || result.Status != "UNMATCHED" {
		t.Fatalf("unauthentic fixture ingestion = %+v, %v", result, err)
	}
	messages, err := repo.ListInboundMessages(ctx, otherTenant.ID, "UNMATCHED", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("other tenant messages = %+v, %v", messages, err)
	}
	if _, err := repo.ReconcilePaymentIntent(ctx, tenantID, intentID, messages[0].ID, "cross tenant"); !errors.Is(err, ErrInboundMessageNotFound) {
		t.Fatalf("cross-tenant transfer error = %v, want ErrInboundMessageNotFound", err)
	}

	var authenticID string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1 AND status='UNMATCHED'`, tenantID).Scan(&authenticID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET dkim_domain='' WHERE id=$1`, authenticID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.ReconcilePaymentIntent(ctx, tenantID, intentID, authenticID, "missing DKIM evidence"); !errors.Is(err, ErrTransferNotReconcilable) {
		t.Fatalf("unauthentic transfer error = %v, want ErrTransferNotReconcilable", err)
	}
}
