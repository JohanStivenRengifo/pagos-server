package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

// withNotificationSystemTx lets the Telegram worker and bot act across tenants
// without a person session, under the explicit RLS system flag.
func (s *Store) withNotificationSystemTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.notification_system', 'true', true)`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const notificationColumns = `id, tenant_id::text, user_id::text, event, channel, dedupe_key, title, body, link_path, created_at, read_at`

func scanNotification(row pgx.Row) (domain.Notification, error) {
	var n domain.Notification
	var event, channel string
	err := row.Scan(&n.ID, &n.TenantID, &n.UserID, &event, &channel, &n.DedupeKey, &n.Title, &n.Body, &n.LinkPath, &n.CreatedAt, &n.ReadAt)
	n.Event = domain.NotificationEvent(event)
	n.Channel = domain.NotificationChannel(channel)
	return n, err
}

func validNotification(n domain.Notification) error {
	if n.TenantID == "" || n.UserID == "" || !n.Event.Valid() || !n.Channel.Valid() {
		return fmt.Errorf("%w: invalid notification", ErrInvalidInput)
	}
	if strings.TrimSpace(n.DedupeKey) == "" || strings.TrimSpace(n.Title) == "" || strings.TrimSpace(n.Body) == "" {
		return fmt.Errorf("%w: notification needs a dedupe key, title and body", ErrInvalidInput)
	}
	return nil
}

// CreateNotification inserts one notification idempotently. The bool reports
// whether this call created it; a retry sees false and delivers nothing twice.
func (s *Store) CreateNotification(ctx context.Context, n domain.Notification) (domain.Notification, bool, error) {
	return s.CreateNotificationWithDelivery(ctx, n, nil)
}

// CreateNotificationWithDelivery writes the notification and its durable
// Telegram/mail outbox row in one transaction, so a failed enqueue rolls the
// notification back instead of leaving an undeliverable row behind.
func (s *Store) CreateNotificationWithDelivery(ctx context.Context, n domain.Notification, delivery *domain.NotificationDelivery) (domain.Notification, bool, error) {
	if err := validNotification(n); err != nil {
		return domain.Notification{}, false, err
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	var out domain.Notification
	created := false
	err := s.withTenantTx(ctx, n.TenantID, func(tx pgx.Tx) error {
		var err error
		out, created, err = createNotificationTx(ctx, tx, n)
		if err != nil || !created || delivery == nil {
			return err
		}
		if delivery.Telegram != nil {
			if err := insertTelegramOutboxTx(ctx, tx, n.TenantID, out.ID, delivery.Telegram.ChatID, delivery.Telegram.Body, n.CreatedAt); err != nil {
				return err
			}
		}
		if delivery.Mail != nil {
			mail := *delivery.Mail
			if strings.TrimSpace(mail.TenantID) == "" {
				mail.TenantID = n.TenantID
			}
			if strings.TrimSpace(mail.DedupeKey) == "" {
				mail.DedupeKey = "notification:" + out.ID
			}
			if _, err := insertMailOutboxTx(ctx, tx, mail); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return domain.Notification{}, false, err
	}
	return out, created, nil
}

func createNotificationTx(ctx context.Context, tx pgx.Tx, n domain.Notification) (domain.Notification, bool, error) {
	var out domain.Notification
	out, err := scanNotification(tx.QueryRow(ctx, `
		INSERT INTO notifications (tenant_id, user_id, event, channel, dedupe_key, title, body, link_path, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (tenant_id, user_id, event, channel, dedupe_key) DO NOTHING
		RETURNING `+notificationColumns,
		n.TenantID, n.UserID, string(n.Event), string(n.Channel), n.DedupeKey, n.Title, n.Body, n.LinkPath, n.CreatedAt,
	))
	if errors.Is(err, pgx.ErrNoRows) {
		out, err = scanNotification(tx.QueryRow(ctx, `
			SELECT `+notificationColumns+` FROM notifications
			WHERE tenant_id=$1 AND user_id=$2 AND event=$3 AND channel=$4 AND dedupe_key=$5`,
			n.TenantID, n.UserID, string(n.Event), string(n.Channel), n.DedupeKey,
		))
		return out, false, err
	}
	if err != nil {
		return domain.Notification{}, false, err
	}
	return out, true, nil
}

// enqueueNotificationEventTx records an event for the notification worker in
// the caller's transaction. Retries of the business operation insert nothing
// twice because (tenant, event, dedupe key) is unique.
func enqueueNotificationEventTx(ctx context.Context, tx pgx.Tx, tenantID string, event domain.NotificationEvent,
	dedupeKey, title, body, linkPath string) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO notification_events (tenant_id, event, dedupe_key, title, body, link_path)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (tenant_id, event, dedupe_key) DO NOTHING`,
		tenantID, string(event), dedupeKey, title, body, linkPath)
	return err
}

// ClaimPendingNotificationEvents leases queued events to one worker.
func (s *Store) ClaimPendingNotificationEvents(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]domain.NotificationEventRecord, error) {
	if lease <= 0 {
		lease = time.Minute
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	out := make([]domain.NotificationEventRecord, 0)
	err := s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH candidates AS (
				SELECT id FROM notification_events
				WHERE processed_at IS NULL AND next_attempt_at <= $1
				  AND (lease_until IS NULL OR lease_until < $1)
				ORDER BY next_attempt_at, id
				FOR UPDATE SKIP LOCKED
				LIMIT $2
			)
			UPDATE notification_events e
			SET attempts = e.attempts + 1, lease_until = $1 + make_interval(secs => $3)
			FROM candidates c
			WHERE e.id = c.id
			RETURNING `+prefixedNotificationEventColumns,
			now.UTC(), limit, lease.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var record domain.NotificationEventRecord
			var event string
			if err := rows.Scan(&record.ID, &record.TenantID, &event, &record.DedupeKey, &record.Title, &record.Body,
				&record.LinkPath, &record.TelegramBody, &record.EmailSubject, &record.Attempts, &record.NextAttemptAt, &record.CreatedAt); err != nil {
				return err
			}
			record.Event = domain.NotificationEvent(event)
			out = append(out, record)
		}
		return rows.Err()
	})
	return out, err
}

const prefixedNotificationEventColumns = `e.id::text, e.tenant_id::text, e.event, e.dedupe_key, e.title, e.body, e.link_path, e.telegram_body, e.email_subject, e.attempts, e.next_attempt_at, e.created_at`

func (s *Store) MarkNotificationEventProcessed(ctx context.Context, id string, now time.Time) error {
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE notification_events SET processed_at=$2, lease_until=NULL, last_error='' WHERE id=$1`, id, now.UTC())
		return err
	})
}

// MarkNotificationEventFailed retries with backoff, or retires a dead letter.
func (s *Store) MarkNotificationEventFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error {
	if len(lastError) > 512 {
		lastError = lastError[:512]
	}
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		if dead {
			_, err := tx.Exec(ctx, `UPDATE notification_events SET processed_at=$2, lease_until=NULL, last_error=$3 WHERE id=$1`, id, now.UTC(), lastError)
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE notification_events SET next_attempt_at=$2, lease_until=NULL, last_error=$3 WHERE id=$1`, id, nextAttemptAt.UTC(), lastError)
		return err
	})
}

func (s *Store) ListPanelNotifications(ctx context.Context, tenantID, userID string, limit int) ([]domain.Notification, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	out := make([]domain.Notification, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+notificationColumns+` FROM notifications
			WHERE tenant_id=$1 AND user_id=$2 AND channel='PANEL'
			ORDER BY created_at DESC, id DESC LIMIT $3`, tenantID, userID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			n, err := scanNotification(rows)
			if err != nil {
				return err
			}
			out = append(out, n)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UnreadPanelNotificationCount(ctx context.Context, tenantID, userID string) (int, error) {
	var count int
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT count(*) FROM notifications
			WHERE tenant_id=$1 AND user_id=$2 AND channel='PANEL' AND read_at IS NULL`, tenantID, userID).Scan(&count)
	})
	return count, err
}

func (s *Store) MarkNotificationRead(ctx context.Context, tenantID, userID, notificationID string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE notifications SET read_at=$4
			WHERE tenant_id=$1 AND user_id=$2 AND id=$3 AND channel='PANEL' AND read_at IS NULL`,
			tenantID, userID, notificationID, now.UTC())
		return err
	})
}

func (s *Store) MarkAllNotificationsRead(ctx context.Context, tenantID, userID string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE notifications SET read_at=$3
			WHERE tenant_id=$1 AND user_id=$2 AND channel='PANEL' AND read_at IS NULL`,
			tenantID, userID, now.UTC())
		return err
	})
}

func (s *Store) NotificationRecipients(ctx context.Context, tenantID string) ([]domain.NotificationRecipient, error) {
	out := make([]domain.NotificationRecipient, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT u.id::text, u.email, m.role
			FROM memberships m
			JOIN users u ON u.id = m.user_id
			WHERE m.tenant_id=$1
			ORDER BY m.created_at, u.id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var recipient domain.NotificationRecipient
			var role string
			if err := rows.Scan(&recipient.UserID, &recipient.Email, &role); err != nil {
				return err
			}
			recipient.Role = domain.Role(role)
			out = append(out, recipient)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) EnsureNotificationPreferences(ctx context.Context, tenantID, userID string, defaults []domain.NotificationPreference) error {
	if userID == "" {
		return fmt.Errorf("%w: notification preferences need a user", ErrInvalidInput)
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		for _, pref := range defaults {
			if !pref.Event.Valid() || !pref.Channel.Valid() {
				return fmt.Errorf("%w: invalid notification preference", ErrInvalidInput)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO notification_preferences (tenant_id, user_id, event, channel, enabled)
				VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT (tenant_id, user_id, event, channel) DO NOTHING`,
				tenantID, userID, string(pref.Event), string(pref.Channel), pref.Enabled); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListNotificationPreferences(ctx context.Context, tenantID, userID string) ([]domain.NotificationPreference, error) {
	out := make([]domain.NotificationPreference, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT event, channel, enabled FROM notification_preferences
			WHERE tenant_id=$1 AND user_id=$2 ORDER BY event, channel`, tenantID, userID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			pref := domain.NotificationPreference{TenantID: tenantID, UserID: userID}
			var event, channel string
			if err := rows.Scan(&event, &channel, &pref.Enabled); err != nil {
				return err
			}
			pref.Event = domain.NotificationEvent(event)
			pref.Channel = domain.NotificationChannel(channel)
			out = append(out, pref)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) SaveNotificationPreferences(ctx context.Context, tenantID, userID string, prefs []domain.NotificationPreference) error {
	if userID == "" {
		return fmt.Errorf("%w: notification preferences need a user", ErrInvalidInput)
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		for _, pref := range prefs {
			if !pref.Event.Valid() || !pref.Channel.Valid() {
				return fmt.Errorf("%w: invalid notification preference", ErrInvalidInput)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO notification_preferences (tenant_id, user_id, event, channel, enabled, updated_at)
				VALUES ($1,$2,$3,$4,$5,$6)
				ON CONFLICT (tenant_id, user_id, event, channel) DO UPDATE
				SET enabled=EXCLUDED.enabled, updated_at=EXCLUDED.updated_at`,
				tenantID, userID, string(pref.Event), string(pref.Channel), pref.Enabled, time.Now().UTC()); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) CreateTelegramLinkToken(ctx context.Context, userID, tenantID string, tokenHash [32]byte, now time.Time, ttl time.Duration) error {
	if userID == "" || tenantID == "" || ttl <= 0 {
		return fmt.Errorf("%w: invalid telegram link token", ErrInvalidInput)
	}
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		// Only the newest link a person requested may work.
		if _, err := tx.Exec(ctx, `DELETE FROM telegram_link_tokens WHERE user_id=$1 AND consumed_at IS NULL`, userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO telegram_link_tokens (user_id, tenant_id, token_hash, created_at, expires_at)
			VALUES ($1,$2,$3,$4,$5)`,
			userID, tenantID, tokenHash[:], now.UTC(), now.Add(ttl).UTC())
		return err
	})
}

// ConsumeTelegramLinkToken redeems a token exactly once. Expired and already
// used tokens both return found=false.
func (s *Store) ConsumeTelegramLinkToken(ctx context.Context, tokenHash [32]byte, now time.Time) (domain.TelegramLinkToken, bool, error) {
	var out domain.TelegramLinkToken
	found := false
	err := s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		var consumed *time.Time
		err := tx.QueryRow(ctx, `
			UPDATE telegram_link_tokens SET consumed_at=$2
			WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at > $2
			RETURNING id, user_id::text, tenant_id::text, created_at, expires_at, consumed_at`,
			tokenHash[:], now.UTC(),
		).Scan(&out.ID, &out.UserID, &out.TenantID, &out.CreatedAt, &out.ExpiresAt, &consumed)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.ConsumedAt = consumed
		found = true
		return nil
	})
	return out, found, err
}

func (s *Store) UpsertTelegramLink(ctx context.Context, userID, tenantID string, chatID int64, now time.Time) error {
	if userID == "" || chatID == 0 {
		return fmt.Errorf("%w: invalid telegram link", ErrInvalidInput)
	}
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		// Moving a chat to another person replaces the old owner.
		if _, err := tx.Exec(ctx, `DELETE FROM telegram_links WHERE chat_id=$1 AND user_id<>$2`, chatID, userID); err != nil {
			return err
		}
		var tenantArg any
		if tenantID != "" {
			tenantArg = tenantID
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO telegram_links (user_id, tenant_id, chat_id, linked_at)
			VALUES ($1,$2,$3,$4)
			ON CONFLICT (user_id) DO UPDATE
			SET tenant_id=EXCLUDED.tenant_id, chat_id=EXCLUDED.chat_id, linked_at=EXCLUDED.linked_at`,
			userID, tenantArg, chatID, now.UTC())
		return err
	})
}

const telegramLinkColumns = `user_id::text, COALESCE(tenant_id::text,''), chat_id, linked_at`

func scanTelegramLink(row pgx.Row) (domain.TelegramLink, error) {
	var link domain.TelegramLink
	err := row.Scan(&link.UserID, &link.TenantID, &link.ChatID, &link.LinkedAt)
	return link, err
}

func (s *Store) TelegramLinkByUser(ctx context.Context, userID string) (domain.TelegramLink, bool, error) {
	var link domain.TelegramLink
	found := false
	err := s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		got, err := scanTelegramLink(tx.QueryRow(ctx, `SELECT `+telegramLinkColumns+` FROM telegram_links WHERE user_id=$1`, userID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		link, found = got, true
		return nil
	})
	return link, found, err
}

func (s *Store) TelegramLinkByChat(ctx context.Context, chatID int64) (domain.TelegramLink, bool, error) {
	var link domain.TelegramLink
	found := false
	err := s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		got, err := scanTelegramLink(tx.QueryRow(ctx, `SELECT `+telegramLinkColumns+` FROM telegram_links WHERE chat_id=$1`, chatID))
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		link, found = got, true
		return nil
	})
	return link, found, err
}

func (s *Store) DeleteTelegramLink(ctx context.Context, userID string) error {
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM telegram_links WHERE user_id=$1`, userID)
		return err
	})
}

func (s *Store) EnqueueTelegramNotification(ctx context.Context, tenantID, notificationID string, chatID int64, body string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return insertTelegramOutboxTx(ctx, tx, tenantID, notificationID, chatID, body, now)
	})
}

func insertTelegramOutboxTx(ctx context.Context, tx pgx.Tx, tenantID, notificationID string, chatID int64, body string, now time.Time) error {
	body = domain.TruncateTelegramText(body)
	_, err := tx.Exec(ctx, `
		INSERT INTO telegram_outbox (tenant_id, notification_id, chat_id, body, next_attempt_at)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (notification_id) DO NOTHING`,
		tenantID, notificationID, chatID, body, now.UTC())
	return err
}

const telegramOutboxColumns = `id::text, tenant_id::text, notification_id::text, chat_id, body, status, attempts, max_attempts, next_attempt_at, last_attempt_at, last_error, created_at, sent_at`

func scanTelegramOutbox(row pgx.Row) (domain.TelegramOutboxMessage, error) {
	var m domain.TelegramOutboxMessage
	var status string
	err := row.Scan(&m.ID, &m.TenantID, &m.NotificationID, &m.ChatID, &m.Body, &status, &m.Attempts, &m.MaxAttempts, &m.NextAttemptAt, &m.LastAttemptAt, &m.LastError, &m.CreatedAt, &m.SentAt)
	m.Status = status
	return m, err
}

// ClaimPendingTelegram leases a batch so two workers never send the same row.
func (s *Store) ClaimPendingTelegram(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]domain.TelegramOutboxMessage, error) {
	if lease <= 0 {
		lease = time.Minute
	}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	out := make([]domain.TelegramOutboxMessage, 0)
	err := s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH candidates AS (
				SELECT id FROM telegram_outbox
				WHERE status='PENDING' AND next_attempt_at <= $1
				  AND (lease_until IS NULL OR lease_until < $1)
				ORDER BY next_attempt_at, id
				FOR UPDATE SKIP LOCKED
				LIMIT $2
			)
			UPDATE telegram_outbox t
			SET attempts = t.attempts + 1, last_attempt_at = $1, lease_until = $1 + make_interval(secs => $3)
			FROM candidates c
			WHERE t.id = c.id
			RETURNING `+prefixedTelegramOutboxColumns,
			now.UTC(), limit, lease.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanTelegramOutbox(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

const prefixedTelegramOutboxColumns = `t.id::text, t.tenant_id::text, t.notification_id::text, t.chat_id, t.body, t.status, t.attempts, t.max_attempts, t.next_attempt_at, t.last_attempt_at, t.last_error, t.created_at, t.sent_at`

func (s *Store) MarkTelegramSent(ctx context.Context, id string, now time.Time) error {
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE telegram_outbox SET status='SENT', sent_at=$2, lease_until=NULL, last_error='' WHERE id=$1`, id, now.UTC())
		return err
	})
}

// MarkTelegramFailed records one failed delivery. A retriable failure stays
// PENDING so the claim query picks it up again; only dead letters leave the
// queue.
func (s *Store) MarkTelegramFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error {
	if len(lastError) > 512 {
		lastError = lastError[:512]
	}
	status := "PENDING"
	if dead {
		status = "DEAD_LETTER"
	}
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE telegram_outbox SET status=$2, next_attempt_at=$3, last_error=$4, lease_until=NULL
			WHERE id=$1`, id, status, nextAttemptAt.UTC(), lastError)
		return err
	})
}

// ReleaseTelegramMessage puts a rate-limited row back without failing it.
// The claim incremented attempts, so the release undoes that increment: being
// rate limited is not a delivery attempt.
func (s *Store) ReleaseTelegramMessage(ctx context.Context, id string, nextAttemptAt time.Time) error {
	return s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE telegram_outbox SET next_attempt_at=$2, lease_until=NULL, attempts=GREATEST(attempts-1, 0)
			WHERE id=$1 AND status='PENDING'`, id, nextAttemptAt.UTC())
		return err
	})
}

// ReserveNotificationRateSlot atomically counts one request in a fixed window.
// It returns false when the bucket already reached limit.
func (s *Store) ReserveNotificationRateSlot(ctx context.Context, bucket string, limit int, window time.Duration, now time.Time) (bool, error) {
	if limit <= 0 || window <= 0 {
		return true, nil
	}
	windowStart := now.UTC().Truncate(window)
	allowed := false
	err := s.withNotificationSystemTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO notification_rate_windows (bucket, window_start, request_count)
			VALUES ($1,$2,1)
			ON CONFLICT (bucket) DO UPDATE SET
				request_count = CASE WHEN notification_rate_windows.window_start < $2 THEN 1 ELSE notification_rate_windows.request_count + 1 END,
				window_start = GREATEST(notification_rate_windows.window_start, $2)
			RETURNING request_count <= $3`,
			bucket, windowStart, limit).Scan(&allowed)
	})
	return allowed, err
}

// DailySummaryPending reports whether the Bogota day still needs its summary.
func (s *Store) DailySummaryPending(ctx context.Context, tenantID string, dayStart time.Time) (bool, error) {
	pending := true
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO tenant_notification_settings (tenant_id) VALUES ($1)
			ON CONFLICT (tenant_id) DO NOTHING`, tenantID); err != nil {
			return err
		}
		var sentOn *time.Time
		if err := tx.QueryRow(ctx, `SELECT daily_summary_sent_on FROM tenant_notification_settings WHERE tenant_id=$1`, tenantID).Scan(&sentOn); err != nil {
			return err
		}
		pending = sentOn == nil || !sameDate(*sentOn, dayStart)
		return nil
	})
	return pending, err
}

func sameDate(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

// MarkDailySummarySent records the day only after a complete fan-out.
func (s *Store) MarkDailySummarySent(ctx context.Context, tenantID string, dayStart time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_notification_settings (tenant_id, daily_summary_sent_on, updated_at)
			VALUES ($1,$2,$3)
			ON CONFLICT (tenant_id) DO UPDATE
			SET daily_summary_sent_on=EXCLUDED.daily_summary_sent_on, updated_at=EXCLUDED.updated_at`,
			tenantID, dayStart, time.Now().UTC())
		return err
	})
}

func (s *Store) NotificationSettings(ctx context.Context, tenantID string) (domain.NotificationSettings, error) {
	settings := domain.NotificationSettings{TenantID: tenantID}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO tenant_notification_settings (tenant_id) VALUES ($1)
			ON CONFLICT (tenant_id) DO NOTHING`, tenantID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT daily_summary_hour FROM tenant_notification_settings WHERE tenant_id=$1`, tenantID).Scan(&settings.DailySummaryHour)
	})
	return settings, err
}

func (s *Store) SaveDailySummaryHour(ctx context.Context, tenantID string, hour int) error {
	settings := domain.NotificationSettings{TenantID: tenantID, DailySummaryHour: hour}
	if !settings.Valid() {
		return fmt.Errorf("%w: daily summary hour must be between 0 and 23", ErrInvalidInput)
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_notification_settings (tenant_id, daily_summary_hour, updated_at)
			VALUES ($1,$2,$3)
			ON CONFLICT (tenant_id) DO UPDATE
			SET daily_summary_hour=EXCLUDED.daily_summary_hour, updated_at=EXCLUDED.updated_at`,
			tenantID, hour, time.Now().UTC())
		return err
	})
}

// DailySummaryStats snapshots one Bogota calendar day for the daily mail.
func (s *Store) DailySummaryStats(ctx context.Context, tenantID string, dayStart, dayEnd time.Time) (domain.DailySummary, error) {
	summary := domain.DailySummary{Date: dayStart}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT
				count(*) FILTER (WHERE status IN ('PAID','LATE_MATCHED') AND paid_at >= $2 AND paid_at < $3),
				COALESCE(sum(expected_amount_cents) FILTER (WHERE status IN ('PAID','LATE_MATCHED') AND paid_at >= $2 AND paid_at < $3), 0),
				count(*) FILTER (WHERE status='PENDING' AND review_required),
				count(*) FILTER (WHERE status='EXPIRED' AND expires_at >= $2 AND expires_at < $3),
				count(*) FILTER (WHERE status='PENDING' AND NOT review_required)
			FROM payment_intents WHERE tenant_id=$1`, tenantID, dayStart.UTC(), dayEnd.UTC(),
		).Scan(&summary.PaidCount, &summary.PaidTotal, &summary.ReviewCount, &summary.ExpiredCount, &summary.PendingCount)
	})
	return summary, err
}

// PendingCobrosToday backs the Telegram /estado command.
func (s *Store) PendingCobrosToday(ctx context.Context, tenantID string, dayStart, dayEnd time.Time) (int, int64, error) {
	var count int
	var total int64
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT count(*), COALESCE(sum(expected_amount_cents),0) FROM payment_intents
			WHERE tenant_id=$1 AND status='PENDING' AND created_at >= $2 AND created_at < $3`,
			tenantID, dayStart.UTC(), dayEnd.UTC()).Scan(&count, &total)
	})
	return count, total, err
}
