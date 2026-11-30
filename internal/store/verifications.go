package store

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
	"pagos/internal/receipt"
)

func (s *Store) CreateVerification(ctx context.Context, tenantID string, request domain.VerificationRequest, policy domain.VerificationPolicy) (domain.VerificationResult, error) {
	if tenantID == "" || request.PaymentIntentID == "" || request.AmountCents <= 0 || len(request.PayerName) > 200 ||
		domain.NormalizePayerName(request.PayerName) == "" || request.TransferAt.IsZero() ||
		policy.TransferWindow <= 0 || policy.ReceiptDistanceThreshold < 0 || policy.ReceiptDistanceThreshold > 64 {
		return domain.VerificationResult{}, ErrInvalidInput
	}

	var result domain.VerificationResult
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		if err := expireIntents(ctx, tx, tenantID, now); err != nil {
			return err
		}
		intent, err := scanPaymentIntent(tx.QueryRow(ctx, `
			SELECT `+paymentIntentColumns+`
			FROM payment_intents
			WHERE tenant_id=$1 AND id=$2`, tenantID, request.PaymentIntentID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPaymentIntentNotFound
		}
		if err != nil {
			return err
		}
		transfers, err := authenticTransfers(ctx, tx, tenantID, request.AmountCents)
		if err != nil {
			return err
		}
		result = domain.EvaluateVerification(request, intent, transfers, policy, now)
		if request.Receipt != nil {
			reused, err := receiptReused(ctx, tx, tenantID, request.PaymentIntentID, *request.Receipt, policy.ReceiptDistanceThreshold)
			if err != nil {
				return err
			}
			if reused {
				result.ReviewRequired = true
				result.Reason = domain.VerificationReasonReceiptReused
			}
		}

		riskPolicy, err := loadRiskPolicy(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		risk, err := assessVerificationRisk(ctx, tx, tenantID, intent, request, result, riskPolicy, now)
		if err != nil {
			return err
		}
		if intent.Status == "PENDING" {
			suggestion, err := suggestAmountReconciliation(ctx, tx, tenantID, intent, request, policy)
			if err != nil {
				return err
			}
			if suggestion != nil {
				result.Suggestion = suggestion
				result.ReviewRequired = true
				if result.Reason == "" {
					result.Reason = string(suggestion.Kind)
				}
			}
		}

		payerHash := sha256.Sum256([]byte(domain.NormalizePayerName(request.PayerName)))
		mismatchFields := make([]string, len(result.MismatchFields))
		for i, field := range result.MismatchFields {
			mismatchFields[i] = string(field)
		}
		var matchedTransferID any
		if result.MatchedTransferID != "" {
			matchedTransferID = result.MatchedTransferID
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO verification_requests
				(tenant_id, payment_intent_id, amount_cents, payer_name_hash, transfer_at, status,
				 matched_transfer_id, mismatch_fields, review_required, reason)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			RETURNING id, created_at`, tenantID, request.PaymentIntentID, request.AmountCents, payerHash[:],
			request.TransferAt, string(result.Status), matchedTransferID, mismatchFields, result.ReviewRequired, result.Reason,
		).Scan(&result.ID, &result.CreatedAt); err != nil {
			return fmt.Errorf("insert verification request: %w", err)
		}
		result.CreatedAt = result.CreatedAt.UTC()
		if err := persistRiskAssessment(ctx, tx, tenantID, result.ID, &risk); err != nil {
			return err
		}
		result.Risk = &risk
		if risk.ReviewRequired {
			if _, err := markIntentReviewTx(ctx, tx, tenantID, intent.ID, "RISK_THRESHOLD", map[string]any{
				"risk_assessment_id": risk.ID,
				"score":              risk.Score,
				"threshold":          risk.Threshold,
				"triggered_rules":    risk.TriggeredRules,
			}); err != nil {
				return err
			}
		}
		if request.Receipt != nil {
			dhash := make([]byte, 8)
			binary.BigEndian.PutUint64(dhash, request.Receipt.DHash)
			if _, err := tx.Exec(ctx, `
				INSERT INTO receipt_hashes
					(tenant_id, verification_request_id, payment_intent_id, sha256, dhash)
				VALUES ($1, $2, $3, $4, $5)`, tenantID, result.ID, request.PaymentIntentID,
				request.Receipt.SHA256[:], dhash); err != nil {
				return fmt.Errorf("insert receipt hashes: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return domain.VerificationResult{}, err
	}
	return result, nil
}

func authenticTransfers(ctx context.Context, tx pgx.Tx, tenantID string, amountCents int64) ([]domain.AuthenticTransfer, error) {
	rows, err := tx.Query(ctx, `
		SELECT m.id::text, m.amount_cents, coalesce(m.payer_name, ''), m.message_date,
		       (m.matched_payment_intent_id IS NOT NULL OR EXISTS (
		           SELECT 1 FROM verification_requests v
		           WHERE v.tenant_id=m.tenant_id AND v.matched_transfer_id=m.id AND v.status='VERIFIED'
		       )) AS used
		FROM inbound_messages m
		WHERE m.tenant_id=$1 AND m.amount_cents=$2
		  AND m.source='bancolombia'
		  AND m.classification='RECEIVED_TRANSFER'
		  AND m.status IN ('UNMATCHED', 'MATCHED', 'LATE_MATCHED')
		  AND m.dkim_domain IS NOT NULL AND m.dkim_domain <> ''
		  -- Header field names are case-insensitive; go-msgauth preserves wire casing.
		  AND (SELECT array_agg(lower(header)) FROM unnest(m.signed_headers) AS headers(header))
		      @> ARRAY['from', 'to', 'date', 'message-id']::text[]
		  AND m.message_date IS NOT NULL
		ORDER BY m.message_date DESC, m.id`, tenantID, amountCents)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var transfers []domain.AuthenticTransfer
	for rows.Next() {
		var transfer domain.AuthenticTransfer
		if err := rows.Scan(&transfer.ID, &transfer.AmountCents, &transfer.PayerName, &transfer.OccurredAt, &transfer.Used); err != nil {
			return nil, err
		}
		transfers = append(transfers, transfer)
	}
	return transfers, rows.Err()
}

func receiptReused(ctx context.Context, tx pgx.Tx, tenantID, paymentIntentID string, hashes domain.ReceiptHashes, threshold int) (bool, error) {
	var exact int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM receipt_hashes
		WHERE tenant_id=$1 AND payment_intent_id<>$2 AND sha256=$3`, tenantID, paymentIntentID, hashes.SHA256[:]).Scan(&exact); err != nil {
		return false, err
	}
	if exact > 0 {
		return true, nil
	}
	// shortcut: perceptual reuse scans tenant hashes, upgrade to an indexed metric index if per-tenant receipt volume grows.
	rows, err := tx.Query(ctx, `
		SELECT dhash FROM receipt_hashes
		WHERE tenant_id=$1 AND payment_intent_id<>$2`, tenantID, paymentIntentID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var encoded []byte
		if err := rows.Scan(&encoded); err != nil {
			return false, err
		}
		if len(encoded) != 8 {
			return false, errors.New("invalid stored receipt dHash")
		}
		if receipt.DHammingDistance(binary.BigEndian.Uint64(encoded), hashes.DHash) <= threshold {
			return true, nil
		}
	}
	return false, rows.Err()
}
