package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

const paymentIntentColumns = `
	id, tenant_id, expected_amount_cents, status, created_at, expires_at, grace_until, paid_at,
	coalesce(matched_message_id::text, ''), review_required, review_reason, concept, customer_name, customer_phone`

// paymentIntentViewColumns joins the bank alert that paid the intent so the
// panel can show who paid and when the transfer really happened.
const paymentIntentViewColumns = `
	pi.id, pi.tenant_id, pi.expected_amount_cents, pi.status, pi.created_at, pi.expires_at,
	pi.grace_until, pi.paid_at, coalesce(pi.matched_message_id::text, ''), pi.review_required,
	pi.review_reason, pi.concept, pi.customer_name, pi.customer_phone,
	coalesce(m.payer_name, ''), m.message_date`

// CreatePaymentIntent keeps the old call shape for internal callers and tests.
func (s *Store) CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (PaymentIntent, error) {
	return s.CreatePaymentIntentDetailed(ctx, domain.NewPaymentIntent{
		TenantID: tenantID, IdempotencyKey: idempotencyKey, BaseAmountCents: baseAmountCents, TTL: ttl,
	})
}

func (s *Store) CreatePaymentIntentDetailed(ctx context.Context, input domain.NewPaymentIntent) (PaymentIntent, error) {
	tenantID := input.TenantID
	idempotencyKey := input.IdempotencyKey
	baseAmountCents := input.BaseAmountCents
	ttl := input.TTL
	concept := strings.TrimSpace(input.Concept)
	customerName := strings.TrimSpace(input.CustomerName)
	customerPhone := strings.TrimSpace(input.CustomerPhone)
	if len(idempotencyKey) < 1 || len(idempotencyKey) > 128 {
		return PaymentIntent{}, errors.New("idempotency key must contain between 1 and 128 bytes")
	}
	if baseAmountCents <= 0 {
		return PaymentIntent{}, errors.New("base amount must be positive")
	}
	if ttl < 0 {
		return PaymentIntent{}, errors.New("ttl must not be negative")
	}
	if len(concept) > 200 || len(customerName) > 120 || !domain.ValidCustomerPhone(customerPhone) {
		return PaymentIntent{}, fmt.Errorf("%w: invalid payment intent details", ErrInvalidInput)
	}
	now := time.Now().UTC()
	createdToken := ""
	var intent PaymentIntent
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var tenantTTLSeconds, tenantGraceSeconds int64
		var status string
		if err := tx.QueryRow(ctx, `SELECT status, intent_ttl_seconds, grace_window_seconds FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status, &tenantTTLSeconds, &tenantGraceSeconds); err != nil {
			return err
		}
		if status != string(domain.TenantActive) {
			return ErrTenantSuspended
		}
		tenantTTL := time.Duration(tenantTTLSeconds) * time.Second
		if ttl == 0 {
			ttl = tenantTTL
		}
		if ttl <= 0 {
			return errors.New("ttl must be positive")
		}
		graceWindow := time.Duration(tenantGraceSeconds) * time.Second
		requestHash := sha256.Sum256([]byte(strconv.FormatInt(baseAmountCents, 10) + "\n" + ttl.String() +
			"\n" + concept + "\n" + customerName + "\n" + customerPhone))
		expiresAt := now.Add(ttl)
		graceUntil := expiresAt.Add(graceWindow)

		if err := expireIntents(ctx, tx, tenantID, now); err != nil {
			return err
		}

		for offset := int64(1); offset <= 99; offset++ {
			if baseAmountCents > math.MaxInt64-offset {
				break
			}
			candidate := baseAmountCents + offset
			var candidateIntent PaymentIntent
			err := tx.QueryRow(ctx, `
				INSERT INTO payment_intents
					(tenant_id, expected_amount_cents, idempotency_key, request_hash, expires_at, grace_until, concept, customer_name, customer_phone)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
				ON CONFLICT DO NOTHING
				RETURNING `+paymentIntentColumns,
				tenantID, candidate, idempotencyKey, requestHash[:], expiresAt, graceUntil, concept, customerName, customerPhone,
			).Scan(paymentIntentDestinations(&candidateIntent)...)
			if err == nil {
				intent = candidateIntent
				token, err := s.ensurePublicPaymentToken(ctx, tx, intent.ID, intent.ExpiresAt)
				if err != nil {
					return err
				}
				createdToken = token
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("insert payment intent: %w", err)
			}

			var existingHash []byte
			err = tx.QueryRow(ctx, `
				SELECT request_hash FROM payment_intents
				WHERE tenant_id=$1 AND idempotency_key=$2`, tenantID, idempotencyKey).Scan(&existingHash)
			if err == nil {
				if string(existingHash) != string(requestHash[:]) {
					return ErrIdempotencyConflict
				}
				intent, err = scanPaymentIntent(tx.QueryRow(ctx, `
					SELECT `+paymentIntentColumns+`
					FROM payment_intents
					WHERE tenant_id=$1 AND idempotency_key=$2`, tenantID, idempotencyKey))
				if err != nil {
					return err
				}
				token, err := s.ensurePublicPaymentToken(ctx, tx, intent.ID, intent.ExpiresAt)
				if err != nil {
					return err
				}
				createdToken = token
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		return ErrNoUniqueAmount
	})
	if err != nil {
		return PaymentIntent{}, err
	}
	intent.PublicToken = createdToken
	return intent, nil
}

func (s *Store) ExpireTenantIntents(ctx context.Context, tenantID string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return expireIntents(ctx, tx, tenantID, now)
	})
}

func expireIntents(ctx context.Context, tx pgx.Tx, tenantID string, now time.Time) error {
	// Keep the lock order tenant -> payment intents -> outbox for every caller.
	if _, err := lockTenant(ctx, tx, tenantID); err != nil {
		return err
	}
	type expiredIntent struct {
		id        string
		amount    int64
		expiresAt time.Time
	}
	rows, err := tx.Query(ctx, `
		UPDATE payment_intents
		SET status='EXPIRED'
		WHERE tenant_id=$1 AND status='PENDING' AND grace_until <= $2
		RETURNING id::text, expected_amount_cents, expires_at`, tenantID, now)
	if err != nil {
		return err
	}
	var expired []expiredIntent
	for rows.Next() {
		var intent expiredIntent
		if err := rows.Scan(&intent.id, &intent.amount, &intent.expiresAt); err != nil {
			rows.Close()
			return err
		}
		expired = append(expired, intent)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, intent := range expired {
		payload, err := json.Marshal(map[string]any{
			"payment_intent_id":     intent.id,
			"expected_amount_cents": intent.amount,
			"expires_at":            intent.expiresAt,
		})
		if err != nil {
			return err
		}
		if _, _, err := enqueueWebhookEventTx(ctx, tx, NewWebhookEvent{
			TenantID: tenantID, Type: domain.WebhookEventExpired,
			DedupeKey: "payment_intent:" + intent.id + ":expired", PaymentIntentID: intent.id, Payload: payload,
		}); err != nil {
			return err
		}
	}
	return nil
}

// PaymentIntentConcept reads only the concept for the public page, without
// running the expiry sweep that a full intent read performs.
func (s *Store) PaymentIntentConcept(ctx context.Context, tenantID, id string) (string, error) {
	var concept string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT concept FROM payment_intents
			WHERE tenant_id=$1 AND id=$2`, tenantID, id).Scan(&concept)
	})
	return concept, err
}

func (s *Store) GetPaymentIntent(ctx context.Context, tenantID, id string) (PaymentIntent, bool, error) {
	var intent PaymentIntent
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := expireIntents(ctx, tx, tenantID, time.Now()); err != nil {
			return err
		}
		var err error
		intent, err = scanPaymentIntent(tx.QueryRow(ctx, `
			SELECT `+paymentIntentColumns+`
			FROM payment_intents
			WHERE tenant_id=$1 AND id=$2`, tenantID, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		return PaymentIntent{}, false, err
	}
	return intent, found, nil
}

func (s *Store) ListPaymentIntents(ctx context.Context, tenantID string, limit, offset int) ([]PaymentIntent, error) {
	return s.ListPaymentIntentsByState(ctx, tenantID, "", limit, offset)
}

// ListPaymentIntentsByState lists cobros for the panel, optionally filtered by
// the Spanish state, with the payer data from the matching bank alert.
func (s *Store) ListPaymentIntentsByState(ctx context.Context, tenantID string, state domain.IntentState, limit, offset int) ([]PaymentIntent, error) {
	if state != "" && !state.Valid() {
		return nil, fmt.Errorf("%w: invalid intent state", ErrInvalidInput)
	}
	limit, offset = normalizePage(limit, offset)
	var intents []PaymentIntent
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		now := time.Now().UTC()
		if err := expireIntents(ctx, tx, tenantID, now); err != nil {
			return err
		}
		query := `
			SELECT ` + paymentIntentViewColumns + `
			FROM payment_intents pi
			LEFT JOIN inbound_messages m ON m.tenant_id = pi.tenant_id AND m.id = pi.matched_message_id
			WHERE pi.tenant_id=$1 AND $2::timestamptz IS NOT NULL`
		args := []any{tenantID, now}
		if state != "" {
			query += ` AND (` + intentStateCondition(state) + `)`
		}
		query += ` ORDER BY pi.created_at DESC LIMIT $3 OFFSET $4`
		args = append(args, limit, offset)
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			intent, err := scanPaymentIntentView(rows)
			if err != nil {
				return err
			}
			intents = append(intents, intent)
		}
		return rows.Err()
	})
	return intents, err
}

// intentStateCondition mirrors domain.PaymentIntentState in SQL. $2 is "now".
func intentStateCondition(state domain.IntentState) string {
	switch state {
	case domain.IntentStateWaiting:
		return `pi.status='PENDING' AND NOT pi.review_required AND pi.expires_at > $2::timestamptz`
	case domain.IntentStateVerifying:
		return `pi.status='PENDING' AND NOT pi.review_required AND pi.expires_at <= $2::timestamptz AND pi.grace_until > $2::timestamptz`
	case domain.IntentStateReview:
		return `pi.status='PENDING' AND pi.review_required`
	case domain.IntentStatePaid:
		return `pi.status='PAID'`
	case domain.IntentStateLatePaid:
		return `pi.status='LATE_MATCHED'`
	case domain.IntentStateExpired:
		return `pi.status='EXPIRED' OR (pi.status='PENDING' AND NOT pi.review_required AND pi.grace_until <= $2::timestamptz)`
	default:
		return `false`
	}
}

func scanPaymentIntentView(row pgx.Row) (PaymentIntent, error) {
	var intent PaymentIntent
	err := row.Scan(paymentIntentViewDestinations(&intent)...)
	return intent, err
}

func paymentIntentViewDestinations(intent *PaymentIntent) []any {
	destinations := paymentIntentDestinations(intent)
	return append(destinations, &intent.PayerName, &intent.TransferAt)
}

func scanPaymentIntent(row pgx.Row) (PaymentIntent, error) {
	var intent PaymentIntent
	err := row.Scan(paymentIntentDestinations(&intent)...)
	return intent, err
}

func paymentIntentDestinations(intent *PaymentIntent) []any {
	return []any{
		&intent.ID,
		&intent.TenantID,
		&intent.ExpectedAmountCents,
		&intent.Status,
		&intent.CreatedAt,
		&intent.ExpiresAt,
		&intent.GraceUntil,
		&intent.PaidAt,
		&intent.MatchedMessageID,
		&intent.ReviewRequired,
		&intent.ReviewReason,
		&intent.Concept,
		&intent.CustomerName,
		&intent.CustomerPhone,
	}
}

func normalizePage(limit, offset int) (int, int) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

func derivePublicPaymentToken(key []byte, intentID string, version int) (string, [sha256.Size]byte) {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(intentID))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.Itoa(version)))
	sum := mac.Sum(nil)
	token := base64.RawURLEncoding.EncodeToString(sum)
	hash := sha256.Sum256([]byte(token))
	return token, hash
}

func (s *Store) ensurePublicPaymentToken(ctx context.Context, tx pgx.Tx, intentID string, expiresAt time.Time) (string, error) {
	token, hash := derivePublicPaymentToken(s.publicTokenKey, intentID, 1)
	var version int
	if err := tx.QueryRow(ctx, `
		SELECT ensure_public_payment_token($1, $2, $3)`,
		intentID, hash[:], expiresAt).Scan(&version); err != nil {
		return "", fmt.Errorf("ensure public payment token: %w", err)
	}
	if version == 0 {
		// Legacy 018 random token: plaintext cannot be recalculated; keep existing link valid.
		return "", nil
	}
	if version != 1 {
		token, _ = derivePublicPaymentToken(s.publicTokenKey, intentID, version)
	}
	return token, nil
}

func (s *Store) RevokePublicPaymentLink(ctx context.Context, tenantID, intentID string) (string, error) {
	var token string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		intent, err := scanPaymentIntent(tx.QueryRow(ctx, `
			SELECT `+paymentIntentColumns+`
			FROM payment_intents
			WHERE tenant_id=$1 AND id=$2`, tenantID, intentID))
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrPaymentIntentNotFound
			}
			return err
		}
		var currentVersion int
		if err := tx.QueryRow(ctx, `
			SELECT token_version
			FROM payment_intent_public_tokens
			WHERE tenant_id=$1 AND payment_intent_id=$2`, tenantID, intentID).Scan(&currentVersion); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrPublicPaymentTokenNotFound
			}
			return fmt.Errorf("read public payment token: %w", err)
		}
		nextVersion := currentVersion + 1
		nextToken, nextHash := derivePublicPaymentToken(s.publicTokenKey, intentID, nextVersion)
		var returnedVersion int
		if err := tx.QueryRow(ctx, `
			SELECT revoke_public_payment_token($1, $2, $3)`,
			intentID, nextHash[:], intent.ExpiresAt).Scan(&returnedVersion); err != nil {
			return fmt.Errorf("revoke public payment token: %w", err)
		}
		if returnedVersion != nextVersion {
			return fmt.Errorf("unexpected token version after revoke: got %d want %d", returnedVersion, nextVersion)
		}
		if err := writeAuditTx(ctx, tx, tenantID, "public_link_revoked", "payment_intent", intentID, map[string]any{"token_version": nextVersion}); err != nil {
			return fmt.Errorf("audit public link revoke: %w", err)
		}
		token = nextToken
		return nil
	})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s *Store) GetPublicPayment(ctx context.Context, token string) (domain.PublicPayment, bool, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return domain.PublicPayment{}, false, nil
	}
	hash := sha256.Sum256([]byte(token))
	var pp domain.PublicPayment
	var intentID, tenantID string
	var paidAt *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT payment_intent_id, tenant_id, expected_amount_cents, status, created_at,
		       expires_at, grace_until, paid_at, review_required, review_reason,
		       bank, account_last4, account_key
		FROM resolve_public_payment($1)`, hash[:]).Scan(
		&intentID, &tenantID, &pp.Intent.ExpectedAmountCents, &pp.Intent.Status,
		&pp.Intent.CreatedAt, &pp.Intent.ExpiresAt, &pp.Intent.GraceUntil, &paidAt,
		&pp.Intent.ReviewRequired, &pp.Intent.ReviewReason,
		&pp.Bank, &pp.AccountLast4, &pp.BankKey,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.PublicPayment{}, false, nil
	}
	if err != nil {
		return domain.PublicPayment{}, false, err
	}
	pp.Intent.ID = intentID
	pp.Intent.TenantID = tenantID
	pp.Intent.PaidAt = paidAt
	return pp, true, nil
}
