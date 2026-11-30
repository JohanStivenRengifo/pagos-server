package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

const inboundMessageColumns = `
	id, tenant_id, source, coalesce(message_id, ''), coalesce(dkim_domain, ''), body_hash,
	signed_headers, coalesce(from_address, ''), to_addresses, message_date, amount_cents,
	coalesce(account_suffix, ''), coalesce(payer_name, ''), coalesce(account_key, ''), coalesce(payer_id, ''),
	coalesce(classification, ''), coalesce(parser_version, ''), status, coalesce(reason, ''), raw_message,
	coalesce(raw_key_version, ''), raw_nonce, received_at, coalesce(matched_payment_intent_id::text, ''),
	review_suggestion`

const inboundMessageSummaryColumns = `
	id, tenant_id, source, coalesce(message_id, ''), coalesce(dkim_domain, ''), body_hash,
	signed_headers, coalesce(from_address, ''), to_addresses, message_date, amount_cents,
	coalesce(account_suffix, ''), coalesce(payer_name, ''), coalesce(account_key, ''), coalesce(payer_id, ''),
	coalesce(classification, ''), coalesce(parser_version, ''), status, coalesce(reason, ''), received_at,
	coalesce(matched_payment_intent_id::text, ''), review_suggestion`

func (s *Store) IngestBankMessage(ctx context.Context, input BankMessage) (IngestResult, error) {
	if input.TenantID == "" || input.Source == "" || input.MessageID == "" || len(input.Raw) == 0 || len(input.Raw) > 1<<20 {
		return IngestResult{}, errors.New("invalid bank message input")
	}
	if input.Payment.AmountCents <= 0 || input.Payment.Date.IsZero() || len(input.Payment.AccountSuffix) != 4 {
		return IngestResult{}, errors.New("invalid parsed payment")
	}
	encryptedRaw, err := s.encryptRawMail(input.Raw)
	if err != nil {
		return IngestResult{}, err
	}
	var payerID any
	if input.Payment.AccountKey != "" {
		payerID = payerPseudonym(input.TenantID, input.Payment.AccountKey)
	}
	var result IngestResult
	err = s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		var tenantStatus domain.TenantStatus
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, input.TenantID).Scan(&tenantStatus); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantNotFound
			}
			return err
		}
		initialStatus := "UNMATCHED"
		var initialReason any
		if tenantStatus != domain.TenantActive {
			initialStatus = "TENANT_SUSPENDED"
			initialReason = "tenant is suspended"
		}

		var messageID any
		if input.MessageID != "" {
			messageID = input.MessageID
		}
		var inboundID string
		err := tx.QueryRow(ctx, `
			INSERT INTO inbound_messages
				(tenant_id, source, message_id, body_hash, dkim_domain, signed_headers,
				 from_address, to_addresses, message_date, amount_cents, account_suffix,
				 payer_name, account_key, payer_id, classification, parser_version, status, reason,
				 raw_message, raw_key_version, raw_nonce)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21)
			ON CONFLICT DO NOTHING
			RETURNING id`,
			input.TenantID, input.Source, messageID, input.BodyHash[:], input.DKIMDomain,
			nonNilStrings(input.SignedHeaders), input.FromAddress, nonNilStrings(input.ToAddresses), input.Payment.Date,
			input.Payment.AmountCents, input.Payment.AccountSuffix, input.Payment.PayerName,
			input.Payment.AccountKey, payerID, string(input.Payment.Classification), input.ParserVersion,
			initialStatus, initialReason, encryptedRaw.Ciphertext, encryptedRaw.KeyVersion, encryptedRaw.Nonce,
		).Scan(&inboundID)
		if errors.Is(err, pgx.ErrNoRows) {
			if tenantStatus != domain.TenantActive {
				result = IngestResult{Status: "TENANT_SUSPENDED", Duplicate: true}
				return nil
			}
			duplicate, err := existingIngestResult(ctx, tx, input.TenantID, input.Source, input.MessageID, input.BodyHash)
			if err != nil {
				return err
			}
			duplicate.Duplicate = true
			result = duplicate
			return nil
		}
		if err != nil {
			return fmt.Errorf("insert inbound message: %w", err)
		}
		if tenantStatus != domain.TenantActive {
			result = IngestResult{Status: "TENANT_SUSPENDED"}
			return nil
		}
		if err := expireIntents(ctx, tx, input.TenantID, now); err != nil {
			return err
		}

		var accountID string
		var verified bool
		if input.Payment.AccountKey != "" {
			if err := tx.QueryRow(ctx, `
				SELECT id::text, verified FROM tenant_accounts
				WHERE tenant_id=$1 AND bank='BANCOLOMBIA' AND acct_last4=$2 AND account_key=$3
				FOR UPDATE`, input.TenantID, input.Payment.AccountSuffix, input.Payment.AccountKey).Scan(&accountID, &verified); err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if accountID == "" {
			if _, err := tx.Exec(ctx, `UPDATE inbound_messages SET status='REJECTED_FOREIGN_ACCOUNT', reason='account number or key is not registered for tenant' WHERE id=$1 AND tenant_id=$2`, inboundID, input.TenantID); err != nil {
				return err
			}
			if err := enqueueInboundWebhookTx(ctx, tx, input.TenantID, inboundID, "REJECTED_FOREIGN_ACCOUNT", "account number or key is not registered for tenant"); err != nil {
				return err
			}
			result = IngestResult{Status: "REJECTED_FOREIGN_ACCOUNT"}
			return nil
		}
		if !verified {
			var challengeID string
			err := tx.QueryRow(ctx, `
				SELECT id::text FROM account_verification_challenges
				WHERE tenant_id=$1 AND account_id=$2 AND amount_cents=$3
				  AND consumed_at IS NULL AND expires_at > now()
				FOR UPDATE`, input.TenantID, accountID, input.Payment.AmountCents).Scan(&challengeID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if challengeID == "" {
				if _, err := tx.Exec(ctx, `UPDATE inbound_messages SET status='ACCOUNT_UNVERIFIED', reason='account ownership has not been verified' WHERE id=$1 AND tenant_id=$2`, inboundID, input.TenantID); err != nil {
					return err
				}
				if err := enqueueInboundWebhookTx(ctx, tx, input.TenantID, inboundID, "ACCOUNT_UNVERIFIED", "account ownership has not been verified"); err != nil {
					return err
				}
				result = IngestResult{Status: "ACCOUNT_UNVERIFIED"}
				return nil
			}
			if _, err := tx.Exec(ctx, `UPDATE tenant_accounts SET verified=true, verified_at=$2 WHERE tenant_id=$1 AND id=$3`, input.TenantID, now, accountID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE account_verification_challenges SET consumed_at=$2 WHERE tenant_id=$1 AND id=$3 AND consumed_at IS NULL`, input.TenantID, now, challengeID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE inbound_messages SET status='ACCOUNT_VERIFIED', reason='account ownership verified' WHERE id=$1 AND tenant_id=$2`, inboundID, input.TenantID); err != nil {
				return err
			}
			if err := writeAuditTx(ctx, tx, input.TenantID, "tenant_account.verify", "tenant_account", accountID, map[string]any{
				"challenge_id": challengeID, "inbound_message_id": inboundID,
			}); err != nil {
				return err
			}
			result = IngestResult{Status: "ACCOUNT_VERIFIED"}
			return nil
		}

		rows, err := tx.Query(ctx, `
			SELECT id, expires_at FROM payment_intents
			WHERE tenant_id=$1 AND expected_amount_cents=$2 AND status='PENDING'
			  AND date_trunc('second', created_at) <= $3 AND grace_until >= $3 AND grace_until > $4
			ORDER BY created_at
			LIMIT 2
			FOR UPDATE`, input.TenantID, input.Payment.AmountCents, input.Payment.Date, now)
		if err != nil {
			return err
		}
		var intentIDs []string
		var intentExpiries []time.Time
		for rows.Next() {
			var id string
			var expiresAt time.Time
			if err := rows.Scan(&id, &expiresAt); err != nil {
				rows.Close()
				return err
			}
			intentIDs = append(intentIDs, id)
			intentExpiries = append(intentExpiries, expiresAt)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		if len(intentIDs) != 1 {
			if len(intentIDs) == 0 {
				reviewed, err := reviewAmountMismatch(ctx, tx, input.TenantID, inboundID, input.Payment.AmountCents, input.Payment.Date, now)
				if err != nil {
					return err
				}
				if reviewed {
					result = IngestResult{Status: "REVIEW"}
					return nil
				}
			}
			reason := "no pending intent matches amount and date window"
			if len(intentIDs) > 1 {
				reason = "multiple pending intents match"
			}
			if _, err := tx.Exec(ctx, `UPDATE inbound_messages SET status='UNMATCHED', reason=$2 WHERE id=$1 AND tenant_id=$3`, inboundID, reason, input.TenantID); err != nil {
				return err
			}
			result = IngestResult{Status: "UNMATCHED"}
			return nil
		}

		intentID := intentIDs[0]
		paidAt := time.Now().UTC()
		late := paidAt.After(intentExpiries[0]) || input.Payment.Date.After(intentExpiries[0])
		intentStatus, inboundStatus, eventType := "PAID", "MATCHED", domain.WebhookEventMatched
		if late {
			intentStatus, inboundStatus, eventType = "LATE_MATCHED", "LATE_MATCHED", domain.WebhookEventLateMatched
		}
		tag, err := tx.Exec(ctx, `
			UPDATE payment_intents
			SET status=$3, paid_at=$4, matched_message_id=$5, review_required=false, review_reason=''
			WHERE id=$1 AND tenant_id=$2 AND status='PENDING'`, intentID, input.TenantID, intentStatus, paidAt, inboundID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			if _, err := tx.Exec(ctx, `UPDATE inbound_messages SET status='UNMATCHED', reason='intent was already matched' WHERE id=$1 AND tenant_id=$2`, inboundID, input.TenantID); err != nil {
				return err
			}
			result = IngestResult{Status: "UNMATCHED"}
			return nil
		}
		payload, err := json.Marshal(struct {
			PaymentIntentID string    `json:"payment_intent_id"`
			AmountCents     int64     `json:"amount_cents"`
			PaidAt          time.Time `json:"paid_at"`
		}{intentID, input.Payment.AmountCents, paidAt})
		if err != nil {
			return err
		}
		if _, _, err := enqueueWebhookEventTx(ctx, tx, NewWebhookEvent{
			TenantID: input.TenantID, Type: eventType,
			DedupeKey:       "payment_intent:" + intentID + ":" + string(eventType),
			PaymentIntentID: intentID, Payload: payload,
		}); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE inbound_messages
			SET status=$2, matched_payment_intent_id=$3
			WHERE id=$1 AND tenant_id=$4`, inboundID, inboundStatus, intentID, input.TenantID); err != nil {
			return err
		}
		result = IngestResult{Status: inboundStatus, PaymentIntentID: intentID}
		return nil
	})
	if err != nil {
		return IngestResult{}, err
	}
	return result, nil
}

func reviewAmountMismatch(ctx context.Context, tx pgx.Tx, tenantID, inboundID string, amount int64, transferredAt, now time.Time) (bool, error) {
	rows, err := tx.Query(ctx, `
		SELECT id::text, expected_amount_cents FROM payment_intents
		WHERE tenant_id=$1 AND status='PENDING' AND expected_amount_cents <> $2
		  AND date_trunc('second', created_at) <= $3 AND grace_until >= $3 AND grace_until > $4
		ORDER BY created_at, id
		LIMIT 2`, tenantID, amount, transferredAt, now)
	if err != nil {
		return false, err
	}
	var intents []domain.PaymentIntent
	for rows.Next() {
		var intent domain.PaymentIntent
		if err := rows.Scan(&intent.ID, &intent.ExpectedAmountCents); err != nil {
			rows.Close()
			return false, err
		}
		intents = append(intents, intent)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return false, err
	}
	rows.Close()
	if len(intents) != 1 {
		return false, nil
	}
	intent := intents[0]
	suggestion := domain.NewAmountReconciliationSuggestion(intent.ID, inboundID, intent.ExpectedAmountCents, amount)
	reason := suggestion.Message
	if suggestion.Kind == domain.ReconciliationSuggestionPartial {
		reason = domain.ReviewReasonPartialPayment
	} else {
		reason = domain.ReviewReasonExcessPayment
	}
	if _, err := tx.Exec(ctx, `
		UPDATE inbound_messages SET status='REVIEW', reason=$2, review_suggestion=$3
		WHERE id=$1 AND tenant_id=$4`, inboundID, reason, suggestion.Message, tenantID); err != nil {
		return false, err
	}
	_, err = markIntentReviewTx(ctx, tx, tenantID, intent.ID, reason, map[string]any{
		"inbound_message_id": inboundID,
		"suggestion":         suggestion,
	})
	return true, err
}

func existingIngestResult(ctx context.Context, tx pgx.Tx, tenantID, source, messageID string, bodyHash [32]byte) (IngestResult, error) {
	var result IngestResult
	var matchedID *string
	err := tx.QueryRow(ctx, `
		SELECT status, matched_payment_intent_id::text
		FROM inbound_messages
		WHERE tenant_id=$1 AND source=$2 AND (message_id=$3 OR body_hash=$4)
		ORDER BY received_at
		LIMIT 1`, tenantID, source, messageID, bodyHash[:]).Scan(&result.Status, &matchedID)
	if err != nil {
		return IngestResult{}, err
	}
	if matchedID != nil {
		result.PaymentIntentID = *matchedID
	}
	return result, nil
}

func (s *Store) RecordReview(ctx context.Context, input ReviewMessage) error {
	if input.TenantID == "" || input.Source == "" || len(input.Raw) == 0 || len(input.Raw) > 1<<20 {
		return errors.New("invalid review message input")
	}
	encryptedRaw, err := s.encryptRawMail(input.Raw)
	if err != nil {
		return err
	}
	var payerID any
	if input.AccountKey != "" {
		payerID = payerPseudonym(input.TenantID, input.AccountKey)
	}
	var messageID any
	if input.MessageID != "" {
		messageID = input.MessageID
	}
	return s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		var tenantStatus domain.TenantStatus
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, input.TenantID).Scan(&tenantStatus); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantNotFound
			}
			return err
		}
		if tenantStatus != domain.TenantActive {
			input.Status = "TENANT_SUSPENDED"
			input.Reason = "tenant is suspended"
		}
		storedStatus := reviewStatus(input.Status)
		var inboundID string
		err := tx.QueryRow(ctx, `
			INSERT INTO inbound_messages
				(tenant_id, source, message_id, body_hash, dkim_domain, signed_headers,
				 from_address, to_addresses, payer_name, account_key, payer_id, classification, parser_version,
				 status, reason, raw_message, raw_key_version, raw_nonce, raw_quota_bytes)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
			ON CONFLICT DO NOTHING
			RETURNING id`,
			input.TenantID, input.Source, messageID, input.BodyHash[:], input.DKIMDomain,
			nonNilStrings(input.SignedHeaders), input.FromAddress, nonNilStrings(input.ToAddresses),
			input.PayerName, input.AccountKey, payerID, input.Classification, input.ParserVersion,
			storedStatus, input.Reason, encryptedRaw.Ciphertext, encryptedRaw.KeyVersion, encryptedRaw.Nonce, len(input.Raw),
		).Scan(&inboundID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var stored int64
		if err := tx.QueryRow(ctx, `SELECT review_storage_bytes FROM tenants WHERE id=$1 FOR UPDATE`, input.TenantID).Scan(&stored); err != nil {
			return err
		}
		if stored > MaxReviewStorageBytes-int64(len(input.Raw)) {
			return ErrReviewQuotaExceeded
		}
		_, err = tx.Exec(ctx, `UPDATE tenants SET review_storage_bytes=review_storage_bytes+$2 WHERE id=$1`, input.TenantID, len(input.Raw))
		if err != nil {
			return err
		}
		return enqueueInboundWebhookTx(ctx, tx, input.TenantID, inboundID, storedStatus, input.Reason)
	})
}

func enqueueInboundWebhookTx(ctx context.Context, tx pgx.Tx, tenantID, inboundID, status, reason string) error {
	var eventType domain.WebhookEventType
	switch status {
	case "REVIEW":
		eventType = domain.WebhookEventPaymentIntentReviewRequired
	case "REJECTED_FOREIGN_ACCOUNT", "REJECTED_AUTH", "DKIM_BODY_MODIFIED", "ACCOUNT_UNVERIFIED":
		eventType = domain.WebhookEventInboundRejected
	default:
		return nil
	}
	payload, err := json.Marshal(map[string]any{
		"inbound_message_id": inboundID,
		"status":             status,
		"reason":             reason,
	})
	if err != nil {
		return err
	}
	_, _, err = enqueueWebhookEventTx(ctx, tx, NewWebhookEvent{
		TenantID: tenantID, Type: eventType, DedupeKey: "inbound:" + inboundID + ":" + string(eventType),
		InboundMessageID: inboundID, Payload: payload,
	})
	return err
}

var gmailCodePattern = regexp.MustCompile(`^[0-9]{6,12}$`)

func (s *Store) SaveGmailConfirmation(ctx context.Context, tenantID, code string, receivedAt time.Time) error {
	if !gmailCodePattern.MatchString(code) {
		return errors.New("invalid Gmail confirmation code")
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var status domain.TenantStatus
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantNotFound
			}
			return err
		}
		if status != domain.TenantActive {
			return domain.ErrTenantSuspended
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO gmail_confirmations
				(tenant_id, code, sender, subject, received_at, expires_at)
			VALUES ($1, $2, 'forwarding-noreply@google.com', 'Gmail Forwarding Confirmation', $3, $4)`,
			tenantID, code, receivedAt, receivedAt.Add(15*time.Minute))
		return err
	})
}

func (s *Store) LatestGmailConfirmation(ctx context.Context, tenantID string, now time.Time) (string, bool, error) {
	var code string
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT code FROM gmail_confirmations
			WHERE tenant_id=$1 AND expires_at > $2
			ORDER BY received_at DESC
			LIMIT 1`, tenantID, now).Scan(&code)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return "", false, err
	}
	return code, found, nil
}

func (s *Store) ListInboundMessages(ctx context.Context, tenantID, status string, limit, offset int) ([]InboundMessage, error) {
	limit, offset = normalizePage(limit, offset)
	query := `SELECT ` + inboundMessageSummaryColumns + ` FROM inbound_messages WHERE tenant_id=$1`
	args := []any{tenantID}
	if status != "" {
		query += ` AND status=$2`
		args = append(args, status)
	}
	query += ` ORDER BY received_at DESC LIMIT $` + strconv.Itoa(len(args)+1) + ` OFFSET $` + strconv.Itoa(len(args)+2)
	args = append(args, limit, offset)
	var messages []InboundMessage
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			message, err := scanInboundMessage(rows, false)
			if err != nil {
				return err
			}
			messages = append(messages, message)
		}
		return rows.Err()
	})
	return messages, err
}

func (s *Store) GetInboundMessage(ctx context.Context, tenantID, id string) (InboundMessage, bool, error) {
	var message InboundMessage
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		message, err = scanInboundMessage(tx.QueryRow(ctx, `
			SELECT `+inboundMessageColumns+`
			FROM inbound_messages
			WHERE tenant_id=$1 AND id=$2`, tenantID, id), true)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return InboundMessage{}, false, err
	}
	if message.RawMessage != nil {
		if message.RawKeyVersion == "" {
			return InboundMessage{}, false, domain.ErrRawMailNotEncrypted
		}
		if s.rawMailCipher == nil {
			return InboundMessage{}, false, ErrRawMailCipherUnavailable
		}
		plaintext, err := s.rawMailCipher.Decrypt(domain.RawMailCiphertext{
			KeyVersion: message.RawKeyVersion, Nonce: message.RawNonce, Ciphertext: message.RawMessage,
		})
		if err != nil {
			return InboundMessage{}, false, err
		}
		message.RawMessage = plaintext
	}
	return message, found, nil
}

func reviewStatus(status string) string {
	switch status {
	case "IGNORED", "REJECTED_FOREIGN_ACCOUNT", "REJECTED_AUTH", "DKIM_BODY_MODIFIED", "ACCOUNT_UNVERIFIED", "ACCOUNT_VERIFIED", "TENANT_SUSPENDED", "PARSE_FAILED":
		return status
	default:
		return "REVIEW"
	}
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func (s *Store) encryptRawMail(raw []byte) (domain.RawMailCiphertext, error) {
	if s.rawMailCipher == nil {
		return domain.RawMailCiphertext{}, ErrRawMailCipherUnavailable
	}
	return s.rawMailCipher.Encrypt(raw)
}

func scanInboundMessage(row pgx.Row, includeRaw bool) (InboundMessage, error) {
	var message InboundMessage
	var bodyHash []byte
	destinations := []any{
		&message.ID,
		&message.TenantID,
		&message.Source,
		&message.MessageID,
		&message.DKIMDomain,
		&bodyHash,
		&message.SignedHeaders,
		&message.FromAddress,
		&message.ToAddresses,
		&message.MessageDate,
		&message.AmountCents,
		&message.AccountSuffix,
		&message.PayerName,
		&message.AccountKey,
		&message.PayerID,
		&message.Classification,
		&message.ParserVersion,
		&message.Status,
		&message.Reason,
	}
	if includeRaw {
		destinations = append(destinations, &message.RawMessage, &message.RawKeyVersion, &message.RawNonce)
	}
	destinations = append(destinations, &message.ReceivedAt, &message.MatchedPaymentIntentID, &message.ReviewSuggestion)
	err := row.Scan(destinations...)
	if err != nil {
		return InboundMessage{}, err
	}
	if len(bodyHash) != 32 {
		return InboundMessage{}, errors.New("invalid stored body hash")
	}
	copy(message.BodyHash[:], bodyHash)
	return message, nil
}
