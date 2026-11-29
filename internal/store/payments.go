package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pagos/internal/domain"
)

const paymentIntentColumns = `
	id, tenant_id, expected_amount_cents, status, created_at, expires_at, grace_until, paid_at,
	coalesce(matched_message_id::text, '')`

func (s *Store) CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (PaymentIntent, error) {
	if len(idempotencyKey) < 1 || len(idempotencyKey) > 128 {
		return PaymentIntent{}, errors.New("idempotency key must contain between 1 and 128 bytes")
	}
	if baseAmountCents <= 0 {
		return PaymentIntent{}, errors.New("base amount must be positive")
	}
	if ttl < 0 {
		return PaymentIntent{}, errors.New("ttl must not be negative")
	}
	now := time.Now().UTC()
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
		requestHash := sha256.Sum256([]byte(strconv.FormatInt(baseAmountCents, 10) + "\n" + ttl.String()))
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
					(tenant_id, expected_amount_cents, idempotency_key, request_hash, expires_at, grace_until)
				VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT DO NOTHING
				RETURNING `+paymentIntentColumns,
				tenantID, candidate, idempotencyKey, requestHash[:], expiresAt, graceUntil,
			).Scan(paymentIntentDestinations(&candidateIntent)...)
			if err == nil {
				intent = candidateIntent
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
				return err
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
	return intent, nil
}

func (s *Store) ExpireTenantIntents(ctx context.Context, tenantID string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return expireIntents(ctx, tx, tenantID, now)
	})
}

type intentExecutor interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func expireIntents(ctx context.Context, executor intentExecutor, tenantID string, now time.Time) error {
	_, err := executor.Exec(ctx, `
		UPDATE payment_intents
		SET status='EXPIRED'
		WHERE tenant_id=$1 AND status='PENDING' AND grace_until <= $2`, tenantID, now)
	return err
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
	limit, offset = normalizePage(limit, offset)
	var intents []PaymentIntent
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := expireIntents(ctx, tx, tenantID, time.Now()); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT `+paymentIntentColumns+`
			FROM payment_intents
			WHERE tenant_id=$1
			ORDER BY created_at DESC
			LIMIT $2 OFFSET $3`, tenantID, limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			intent, err := scanPaymentIntent(rows)
			if err != nil {
				return err
			}
			intents = append(intents, intent)
		}
		return rows.Err()
	})
	return intents, err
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
