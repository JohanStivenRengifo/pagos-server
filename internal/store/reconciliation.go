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

func (s *Store) ReconcilePaymentIntent(ctx context.Context, tenantID, intentID, inboundMessageID, reason string) (domain.ReconciliationResult, error) {
	reason = strings.TrimSpace(reason)
	if tenantID == "" || intentID == "" || inboundMessageID == "" || !validReviewReason(reason) {
		return domain.ReconciliationResult{}, ErrInvalidInput
	}
	var result domain.ReconciliationResult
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
			SELECT `+paymentIntentColumns+` FROM payment_intents
			WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, intentID))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrPaymentIntentNotFound
		}
		if err != nil {
			return err
		}
		if intent.Status != "PENDING" {
			return ErrPaymentIntentNotPending
		}

		var transferStatus string
		var matchedIntentID *string
		if err := tx.QueryRow(ctx, `
			SELECT status, matched_payment_intent_id::text FROM inbound_messages
			WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, inboundMessageID).Scan(&transferStatus, &matchedIntentID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInboundMessageNotFound
			}
			return err
		}
		if (transferStatus != "UNMATCHED" && transferStatus != "REVIEW") || matchedIntentID != nil {
			return ErrTransferNotReconcilable
		}
		var amount int64
		var transferredAt time.Time
		if err := tx.QueryRow(ctx, `
			SELECT m.amount_cents, m.message_date FROM inbound_messages m
			WHERE m.tenant_id=$1 AND m.id=$2
			  AND m.source='bancolombia' AND m.classification='RECEIVED_TRANSFER'
			  AND m.status IN ('UNMATCHED', 'REVIEW') AND m.matched_payment_intent_id IS NULL
			  AND m.dkim_domain IS NOT NULL AND m.dkim_domain <> ''
			  AND (SELECT array_agg(lower(header)) FROM unnest(m.signed_headers) AS headers(header))
			      @> ARRAY['from', 'to', 'date', 'message-id']::text[]
			  AND m.message_date IS NOT NULL AND m.amount_cents IS NOT NULL
			  AND EXISTS (
			      SELECT 1 FROM tenant_accounts a
			      WHERE a.tenant_id=m.tenant_id AND a.bank='BANCOLOMBIA'
			        AND a.acct_last4=m.account_suffix AND a.account_key=m.account_key AND a.verified=true
			  )`, tenantID, inboundMessageID).Scan(&amount, &transferredAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTransferNotReconcilable
			}
			return err
		}

		reconciledStatus, eventType := "MATCHED", domain.WebhookEventMatched
		intentStatus := "PAID"
		if now.After(intent.ExpiresAt) || transferredAt.After(intent.ExpiresAt) {
			reconciledStatus, eventType = "LATE_MATCHED", domain.WebhookEventLateMatched
			intentStatus = "LATE_MATCHED"
		}
		tag, err := tx.Exec(ctx, `
			UPDATE payment_intents
			SET status=$3, paid_at=$4, matched_message_id=$5, review_required=false, review_reason=''
			WHERE tenant_id=$1 AND id=$2 AND status='PENDING'`, tenantID, intentID, intentStatus, now, inboundMessageID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrPaymentIntentNotPending
		}
		if _, err := tx.Exec(ctx, `
			UPDATE inbound_messages
			SET status=$3, matched_payment_intent_id=$4, reason='manually reconciled', review_suggestion=''
			WHERE tenant_id=$1 AND id=$2 AND status IN ('UNMATCHED', 'REVIEW')`, tenantID, inboundMessageID, reconciledStatus, intentID); err != nil {
			return err
		}
		actor := domain.AuditActorFromContext(ctx)
		if actor.Type == "" {
			actor.Type = "system"
			if actor.KeyID != "" || actor.UserID != "" {
				actor.Type = "api_key"
			}
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO payment_reconciliations
				(tenant_id, payment_intent_id, inbound_message_id, amount_cents, status, reason,
				 actor_user_id, actor_key_id, actor_type, ip)
			VALUES ($1, $2, $3, $4, $5, $6, NULLIF($7, '')::uuid, NULLIF($8, '')::uuid, $9, NULLIF($10, ''))
			RETURNING id, created_at`, tenantID, intentID, inboundMessageID, amount, reconciledStatus, reason,
			actor.UserID, actor.KeyID, actor.Type, actor.IP,
		).Scan(&result.ID, &result.CreatedAt); err != nil {
			return fmt.Errorf("insert payment reconciliation: %w", err)
		}
		result.PaymentIntentID = intentID
		result.InboundMessageID = inboundMessageID
		result.AmountCents = amount
		result.Status = reconciledStatus
		result.Reason = reason
		result.CreatedAt = result.CreatedAt.UTC()
		if err := writeAuditTx(ctx, tx, tenantID, "payment_intent.reconcile", "payment_intent", intentID, map[string]any{
			"reconciliation_id":  result.ID,
			"inbound_message_id": inboundMessageID,
			"amount_cents":       amount,
			"status":             reconciledStatus,
			"reason":             reason,
		}); err != nil {
			return err
		}
		payload, err := json.Marshal(map[string]any{
			"payment_intent_id":        intentID,
			"inbound_message_id":       inboundMessageID,
			"amount_cents":             amount,
			"paid_at":                  now,
			"manual_reconciliation_id": result.ID,
		})
		if err != nil {
			return err
		}
		_, _, err = enqueueWebhookEventTx(ctx, tx, NewWebhookEvent{
			TenantID: tenantID, Type: eventType, DedupeKey: "payment_intent:" + intentID + ":" + string(eventType),
			PaymentIntentID: intentID, InboundMessageID: inboundMessageID, Payload: payload,
		})
		return err
	})
	if err != nil {
		return domain.ReconciliationResult{}, err
	}
	return result, nil
}
