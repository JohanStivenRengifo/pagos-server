package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func (s *Store) GetRiskPolicy(ctx context.Context, tenantID string) (domain.RiskPolicy, error) {
	var policy domain.RiskPolicy
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		policy, err = loadRiskPolicy(ctx, tx, tenantID)
		return err
	})
	return policy, err
}

func loadRiskPolicy(ctx context.Context, tx pgx.Tx, tenantID string) (domain.RiskPolicy, error) {
	policy := domain.DefaultRiskPolicy()
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1)`, tenantID).Scan(&exists); err != nil {
		return domain.RiskPolicy{}, err
	}
	if !exists {
		return domain.RiskPolicy{}, ErrTenantNotFound
	}
	var threshold, notFoundCount, velocityCount, windowSeconds int
	var weights map[string]int
	err := tx.QueryRow(ctx, `
		SELECT review_threshold, not_found_count, velocity_count, velocity_window_seconds, weights
		FROM risk_policies WHERE tenant_id=$1`, tenantID).Scan(
		&threshold, &notFoundCount, &velocityCount, &windowSeconds, &weights,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return policy, nil
	}
	if err != nil {
		return domain.RiskPolicy{}, err
	}
	policy = domain.RiskPolicy{
		ReviewThreshold: threshold, NotFoundCount: notFoundCount, VelocityCount: velocityCount,
		VelocityWindow: time.Duration(windowSeconds) * time.Second, Weights: make(map[domain.RiskRuleID]int, len(weights)),
	}
	for ruleID, weight := range weights {
		policy.Weights[domain.RiskRuleID(ruleID)] = weight
	}
	if !policy.Valid() {
		return domain.RiskPolicy{}, errors.New("stored risk policy is invalid")
	}
	return policy, nil
}

func (s *Store) UpdateRiskPolicy(ctx context.Context, tenantID string, policy domain.RiskPolicy) (domain.RiskPolicy, error) {
	if !policy.Valid() {
		return domain.RiskPolicy{}, ErrInvalidInput
	}
	weights, err := json.Marshal(policy.Weights)
	if err != nil {
		return domain.RiskPolicy{}, err
	}
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO risk_policies
				(tenant_id, review_threshold, not_found_count, velocity_count, velocity_window_seconds, weights)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (tenant_id) DO UPDATE SET
				review_threshold=excluded.review_threshold,
				not_found_count=excluded.not_found_count,
				velocity_count=excluded.velocity_count,
				velocity_window_seconds=excluded.velocity_window_seconds,
				weights=excluded.weights,
				updated_at=now()`, tenantID, policy.ReviewThreshold, policy.NotFoundCount,
			policy.VelocityCount, int64(policy.VelocityWindow/time.Second), weights,
		); err != nil {
			return fmt.Errorf("upsert risk policy: %w", err)
		}
		return writeAuditTx(ctx, tx, tenantID, "risk_policy.update", "risk_policy", tenantID, map[string]any{
			"review_threshold":        policy.ReviewThreshold,
			"not_found_count":         policy.NotFoundCount,
			"velocity_count":          policy.VelocityCount,
			"velocity_window_seconds": int64(policy.VelocityWindow / time.Second),
			"weights":                 policy.Weights,
		})
	})
	return policy, err
}

func assessVerificationRisk(ctx context.Context, tx pgx.Tx, tenantID string, intent domain.PaymentIntent, request domain.VerificationRequest, result domain.VerificationResult, policy domain.RiskPolicy, now time.Time) (domain.RiskAssessment, error) {
	signals := domain.RiskSignals{
		AmountMismatch: request.AmountCents != intent.ExpectedAmountCents,
		ReceiptReused:  result.Reason == domain.VerificationReasonReceiptReused,
	}
	for _, field := range result.MismatchFields {
		if field == domain.VerificationMismatchPayerName {
			signals.PayerMismatch = true
		}
	}
	windowStart := now.Add(-policy.VelocityWindow)
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM verification_requests
		WHERE tenant_id=$1 AND payment_intent_id=$2 AND status='NOT_FOUND' AND created_at >= $3`,
		tenantID, intent.ID, windowStart).Scan(&signals.NotFoundCount); err != nil {
		return domain.RiskAssessment{}, err
	}
	if result.Status == domain.VerificationNotFound {
		signals.NotFoundCount++
	}
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM verification_requests WHERE tenant_id=$1 AND created_at >= $2`,
		tenantID, windowStart).Scan(&signals.VerificationCount); err != nil {
		return domain.RiskAssessment{}, err
	}
	signals.VerificationCount++
	if result.MatchedTransferID != "" {
		selfTransfer, err := isSelfTransfer(ctx, tx, tenantID, result.MatchedTransferID)
		if err != nil {
			return domain.RiskAssessment{}, err
		}
		signals.SelfTransfer = selfTransfer
	}
	assessment := domain.EvaluateRisk(signals, policy)
	assessment.PaymentIntentID = intent.ID
	return assessment, nil
}

func isSelfTransfer(ctx context.Context, tx pgx.Tx, tenantID, transferID string) (bool, error) {
	var payerName string
	if err := tx.QueryRow(ctx, `SELECT coalesce(payer_name, '') FROM inbound_messages WHERE tenant_id=$1 AND id=$2`, tenantID, transferID).Scan(&payerName); err != nil {
		return false, err
	}
	payer := domain.NormalizePayerName(payerName)
	if payer == "" {
		return false, nil
	}
	rows, err := tx.Query(ctx, `
		SELECT lower(split_part(registered_email, '@', 1)) FROM tenants WHERE id=$1
		UNION
		SELECT lower(split_part(email, '@', 1)) FROM users WHERE tenant_id=$1
		UNION
		SELECT display_name FROM users WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var identity string
		if err := rows.Scan(&identity); err != nil {
			return false, err
		}
		if domain.NormalizePayerName(identity) == payer {
			return true, nil
		}
	}
	return false, rows.Err()
}

func persistRiskAssessment(ctx context.Context, tx pgx.Tx, tenantID, verificationRequestID string, assessment *domain.RiskAssessment) error {
	if assessment == nil {
		return nil
	}
	triggered, err := json.Marshal(assessment.TriggeredRules)
	if err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `
		INSERT INTO risk_assessments
			(tenant_id, payment_intent_id, verification_request_id, score, threshold, review_required, triggered_rules, explanation)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		RETURNING id, created_at`, tenantID, assessment.PaymentIntentID, verificationRequestID,
		assessment.Score, assessment.Threshold, assessment.ReviewRequired, triggered, assessment.Explanation,
	).Scan(&assessment.ID, &assessment.CreatedAt); err != nil {
		return fmt.Errorf("insert risk assessment: %w", err)
	}
	assessment.CreatedAt = assessment.CreatedAt.UTC()
	assessment.VerificationRequestID = verificationRequestID
	return nil
}

// ReviewRiskRulesForIntent returns the rules from the assessment that caused a
// cobro to need review (a review-required assessment wins over a later,
// non-review one), so the inbox explains the actual cause.
func (s *Store) ReviewRiskRulesForIntent(ctx context.Context, tenantID, intentID string) ([]domain.TriggeredRiskRule, error) {
	var rules []domain.TriggeredRiskRule
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var raw []byte
		err := tx.QueryRow(ctx, `
			SELECT triggered_rules FROM risk_assessments
			WHERE tenant_id=$1 AND payment_intent_id=$2
			ORDER BY review_required DESC, created_at DESC LIMIT 1`, tenantID, intentID).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(raw, &rules)
	})
	return rules, err
}

func markIntentReviewTx(ctx context.Context, tx pgx.Tx, tenantID, intentID, reason string, payload map[string]any) (bool, error) {
	var changedID string
	err := tx.QueryRow(ctx, `
		UPDATE payment_intents
		SET review_required=true, review_reason=$3
		WHERE tenant_id=$1 AND id=$2 AND status='PENDING' AND NOT review_required
		RETURNING id::text`, tenantID, intentID, reason).Scan(&changedID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return false, err
	}
	_, _, err = enqueueWebhookEventTx(ctx, tx, NewWebhookEvent{
		TenantID: tenantID, Type: domain.WebhookEventPaymentIntentReviewRequired,
		DedupeKey: "payment_intent:" + intentID + ":review_required", PaymentIntentID: intentID, Payload: rawPayload,
	})
	if err != nil {
		return true, err
	}
	// The notification worker fans this out after the transaction commits.
	return true, enqueueNotificationEventTx(ctx, tx, tenantID, domain.NotificationEventReviewRequired,
		"payment_intent:"+intentID+":review_required",
		"Cobro requiere revisión",
		"Un cobro entró a la bandeja de revisión. Ábrela para confirmarlo o rechazarlo.",
		"/review")
}

func suggestAmountReconciliation(ctx context.Context, tx pgx.Tx, tenantID string, intent domain.PaymentIntent, request domain.VerificationRequest, policy domain.VerificationPolicy) (*domain.ReconciliationSuggestion, error) {
	rows, err := tx.Query(ctx, `
		SELECT m.id::text, m.amount_cents, coalesce(m.payer_name, '')
		FROM inbound_messages m
		WHERE m.tenant_id=$1 AND m.source='bancolombia' AND m.classification='RECEIVED_TRANSFER'
		  AND m.status IN ('UNMATCHED', 'REVIEW') AND m.matched_payment_intent_id IS NULL
		  AND m.dkim_domain IS NOT NULL AND m.dkim_domain <> ''
		  AND (SELECT array_agg(lower(header)) FROM unnest(m.signed_headers) AS headers(header))
		      @> ARRAY['from', 'to', 'date', 'message-id']::text[]
		  AND m.message_date BETWEEN $2 AND $3
		  AND m.message_date >= date_trunc('second', $4::timestamptz) AND m.message_date <= $5
		  AND m.amount_cents <> $6
		  AND NOT EXISTS (
		      SELECT 1 FROM verification_requests v
		      WHERE v.tenant_id=m.tenant_id AND v.matched_transfer_id=m.id AND v.status='VERIFIED'
		  )
		ORDER BY abs(m.amount_cents-$6), m.message_date DESC, m.id`, tenantID, request.TransferAt.Add(-policy.TransferWindow), request.TransferAt.Add(policy.TransferWindow),
		intent.CreatedAt, intent.GraceUntil, intent.ExpectedAmountCents,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var suggestions []domain.ReconciliationSuggestion
	for rows.Next() {
		var transferID, payerName string
		var amount int64
		if err := rows.Scan(&transferID, &amount, &payerName); err != nil {
			return nil, err
		}
		if domain.PayerNamesCompatible(request.PayerName, payerName) {
			suggestions = append(suggestions, domain.NewAmountReconciliationSuggestion(intent.ID, transferID, intent.ExpectedAmountCents, amount))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(suggestions) != 1 {
		return nil, nil
	}
	suggestion := suggestions[0]
	reason := suggestion.Message
	if suggestion.Kind == domain.ReconciliationSuggestionPartial {
		reason = domain.ReviewReasonPartialPayment
	} else {
		reason = domain.ReviewReasonExcessPayment
	}
	if _, err := tx.Exec(ctx, `
		UPDATE inbound_messages SET status='REVIEW', reason=$2, review_suggestion=$3
		WHERE tenant_id=$1 AND id=$4`, tenantID, reason, suggestion.Message, suggestion.InboundMessageID); err != nil {
		return nil, err
	}
	if _, err := markIntentReviewTx(ctx, tx, tenantID, intent.ID, reason, map[string]any{
		"inbound_message_id": suggestion.InboundMessageID,
		"suggestion":         suggestion,
	}); err != nil {
		return nil, err
	}
	return &suggestion, nil
}

func validReviewReason(reason string) bool {
	reason = strings.TrimSpace(reason)
	return reason != "" && len(reason) <= 500
}
