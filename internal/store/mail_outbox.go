package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func (s *Store) withMailSystemTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.mail_system', 'true', true)`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) EnqueueMail(ctx context.Context, msg domain.MailOutboxMessage) (domain.MailOutboxMessage, error) {
	var out domain.MailOutboxMessage
	err := s.withMailSystemTx(ctx, func(tx pgx.Tx) error {
		var err error
		out, err = insertMailOutboxTx(ctx, tx, msg)
		return err
	})
	return out, err
}

func insertMailOutboxTx(ctx context.Context, tx pgx.Tx, msg domain.MailOutboxMessage) (domain.MailOutboxMessage, error) {
	to := strings.ToLower(strings.TrimSpace(msg.ToEmail))
	subject := strings.TrimSpace(msg.Subject)
	if to == "" || subject == "" || strings.TrimSpace(msg.BodyText) == "" {
		return domain.MailOutboxMessage{}, fmt.Errorf("%w: invalid mail message", ErrInvalidInput)
	}
	maxAttempts := msg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	status := msg.Status
	if status == "" {
		status = domain.MailOutboxPending
	}
	next := msg.NextAttemptAt
	if next.IsZero() {
		next = time.Now().UTC()
	}
	var tenantArg any
	if strings.TrimSpace(msg.TenantID) != "" {
		tenantArg = strings.TrimSpace(msg.TenantID)
	}
	var out domain.MailOutboxMessage
	err := tx.QueryRow(ctx, `
		INSERT INTO mail_outbox (tenant_id, to_email, subject, body_text, body_html, status, attempts, max_attempts, next_attempt_at, dedupe_key)
		VALUES ($1,$2,$3,$4,$5,$6,0,$7,$8,$9)
		RETURNING id, COALESCE(tenant_id::text,''), to_email, subject, body_text, body_html, status, attempts, max_attempts, next_attempt_at, last_attempt_at, last_error, created_at, sent_at, dedupe_key`,
		tenantArg, to, subject, msg.BodyText, msg.BodyHTML, string(status), maxAttempts, next.UTC(), msg.DedupeKey,
	).Scan(&out.ID, &out.TenantID, &out.ToEmail, &out.Subject, &out.BodyText, &out.BodyHTML, &out.Status, &out.Attempts, &out.MaxAttempts, &out.NextAttemptAt, &out.LastAttemptAt, &out.LastError, &out.CreatedAt, &out.SentAt, &out.DedupeKey)
	return out, err
}

func (s *Store) ClaimPendingMail(ctx context.Context, now time.Time, limit int) ([]domain.MailOutboxMessage, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	out := make([]domain.MailOutboxMessage, 0)
	err := s.withMailSystemTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH candidates AS (
				SELECT id FROM mail_outbox
				WHERE status='PENDING' AND next_attempt_at <= $1
				ORDER BY next_attempt_at, id
				FOR UPDATE SKIP LOCKED
				LIMIT $2
			)
			UPDATE mail_outbox m
			SET attempts = m.attempts + 1, last_attempt_at = $1
			FROM candidates c
			WHERE m.id = c.id
			RETURNING m.id, COALESCE(m.tenant_id::text,''), m.to_email, m.subject, m.body_text, m.body_html, m.status, m.attempts, m.max_attempts, m.next_attempt_at, m.last_attempt_at, m.last_error, m.created_at, m.sent_at, m.dedupe_key`,
			now.UTC(), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m domain.MailOutboxMessage
			if err := rows.Scan(&m.ID, &m.TenantID, &m.ToEmail, &m.Subject, &m.BodyText, &m.BodyHTML, &m.Status, &m.Attempts, &m.MaxAttempts, &m.NextAttemptAt, &m.LastAttemptAt, &m.LastError, &m.CreatedAt, &m.SentAt, &m.DedupeKey); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) MarkMailSent(ctx context.Context, id string, now time.Time) error {
	return s.withMailSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE mail_outbox SET status='SENT', sent_at=$2, last_error='' WHERE id=$1`, id, now.UTC())
		return err
	})
}

func (s *Store) MarkMailFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error {
	if len(lastError) > 512 {
		lastError = lastError[:512]
	}
	// A retriable failure stays claimable; only a dead letter leaves the queue.
	status := domain.MailOutboxPending
	if dead {
		status = domain.MailOutboxDead
	}
	return s.withMailSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE mail_outbox SET status=$2, next_attempt_at=$3, last_error=$4 WHERE id=$1`, id, string(status), nextAttemptAt.UTC(), lastError)
		return err
	})
}
