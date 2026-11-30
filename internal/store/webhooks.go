package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

const webhookEventColumns = `
	id, tenant_id, type, created_at, payload, status, attempts, last_attempt_at, last_error`

func (s *Store) CreateWebhookEndpoint(ctx context.Context, input NewWebhookEndpoint) (CreatedWebhookEndpoint, error) {
	canonicalURL, err := canonicalWebhookURL(input.URL)
	if err != nil {
		return CreatedWebhookEndpoint{}, err
	}
	if len(input.Secret) < 32 || len(input.Secret) > 256 {
		return CreatedWebhookEndpoint{}, fmt.Errorf("%w: secret must contain between 32 and 256 bytes", ErrInvalidWebhook)
	}
	eventTypes, err := canonicalWebhookEventTypes(input.EventTypes)
	if err != nil {
		return CreatedWebhookEndpoint{}, err
	}
	var created CreatedWebhookEndpoint
	err = s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, input.TenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		typeStrings := make([]string, len(eventTypes))
		for i, eventType := range eventTypes {
			typeStrings[i] = string(eventType)
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO webhook_endpoints (tenant_id, url, secret, event_types)
			VALUES ($1, $2, $3, $4)
			RETURNING id, tenant_id, url, event_types, created_at`,
			input.TenantID, canonicalURL, input.Secret, typeStrings,
		).Scan(&created.ID, &created.TenantID, &created.URL, &created.EventTypes, &created.CreatedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO webhook_deliveries (tenant_id, event_id, endpoint_id, generation)
			SELECT e.tenant_id, e.id, $2, 1
			FROM outbox_events e
			WHERE e.tenant_id=$1 AND e.status='PENDING'
			  AND (cardinality($3::text[])=0 OR e.type=ANY($3::text[]))
			ON CONFLICT DO NOTHING`, input.TenantID, created.ID, typeStrings); err != nil {
			return err
		}
		created.Secret = input.Secret
		parsedURL, _ := url.Parse(canonicalURL)
		return writeAuditTx(ctx, tx, input.TenantID, "webhook.create", "webhook_endpoint", created.ID, map[string]any{
			"url_host": parsedURL.Host, "event_types": typeStrings,
		})
	})
	if err != nil {
		return CreatedWebhookEndpoint{}, err
	}
	return created, nil
}

func (s *Store) ListWebhookEndpoints(ctx context.Context, tenantID string) ([]WebhookEndpoint, error) {
	endpoints := make([]WebhookEndpoint, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, url, event_types, created_at, disabled_at
			FROM webhook_endpoints WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var endpoint WebhookEndpoint
			if err := rows.Scan(&endpoint.ID, &endpoint.TenantID, &endpoint.URL, &endpoint.EventTypes, &endpoint.CreatedAt, &endpoint.DisabledAt); err != nil {
				return err
			}
			endpoints = append(endpoints, endpoint)
		}
		return rows.Err()
	})
	return endpoints, err
}

func (s *Store) GetWebhookEndpoint(ctx context.Context, tenantID, endpointID string) (WebhookEndpoint, bool, error) {
	var endpoint WebhookEndpoint
	found := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, url, event_types, created_at, disabled_at
			FROM webhook_endpoints WHERE tenant_id=$1 AND id=$2`, tenantID, endpointID,
		).Scan(&endpoint.ID, &endpoint.TenantID, &endpoint.URL, &endpoint.EventTypes, &endpoint.CreatedAt, &endpoint.DisabledAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return endpoint, found, err
}

func (s *Store) EmitWebhookEvent(ctx context.Context, input NewWebhookEvent) (WebhookEvent, bool, error) {
	if !input.Type.Valid() || strings.TrimSpace(input.DedupeKey) == "" || len(input.DedupeKey) > 128 {
		return WebhookEvent{}, false, fmt.Errorf("%w: invalid event type or dedupe key", ErrInvalidWebhook)
	}
	var payload map[string]any
	if err := json.Unmarshal(input.Payload, &payload); err != nil || payload == nil {
		return WebhookEvent{}, false, fmt.Errorf("%w: payload must be a JSON object", ErrInvalidWebhook)
	}
	var event WebhookEvent
	created := false
	err := s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		var err error
		event, created, err = enqueueWebhookEventTx(ctx, tx, input)
		return err
	})
	return event, created, err
}

func enqueueWebhookEventTx(ctx context.Context, tx pgx.Tx, input NewWebhookEvent) (WebhookEvent, bool, error) {
	// Endpoint creation and replay take this same lock before reading or changing
	// deliveries, so every emission sees a stable endpoint set.
	if _, err := lockTenant(ctx, tx, input.TenantID); err != nil {
		return WebhookEvent{}, false, err
	}
	var paymentIntentID, inboundMessageID any
	if input.PaymentIntentID != "" {
		paymentIntentID = input.PaymentIntentID
	}
	if input.InboundMessageID != "" {
		inboundMessageID = input.InboundMessageID
	}
	var event WebhookEvent
	err := tx.QueryRow(ctx, `
		INSERT INTO outbox_events (tenant_id, payment_intent_id, inbound_message_id, type, payload, dedupe_key)
		VALUES ($1, $2::uuid, $3::uuid, $4, $5, $6)
		ON CONFLICT (tenant_id, dedupe_key) DO NOTHING
		RETURNING id, tenant_id, type, created_at, payload`,
		input.TenantID, paymentIntentID, inboundMessageID, input.Type, input.Payload, input.DedupeKey,
	).Scan(&event.EventID, &event.TenantID, &event.Type, &event.OccurredAt, &event.Payload)
	if errors.Is(err, pgx.ErrNoRows) {
		err = tx.QueryRow(ctx, `SELECT `+webhookEventColumns+` FROM outbox_events WHERE tenant_id=$1 AND dedupe_key=$2`,
			input.TenantID, input.DedupeKey).Scan(webhookEventDestinations(&event)...)
		return event, false, err
	}
	if err != nil {
		return WebhookEvent{}, false, err
	}
	event.Status = domain.WebhookEventPending
	if _, err := tx.Exec(ctx, `
		INSERT INTO webhook_deliveries (tenant_id, event_id, endpoint_id, generation)
		SELECT e.tenant_id, e.id, w.id, 1
		FROM outbox_events e
		JOIN webhook_endpoints w ON w.tenant_id=e.tenant_id AND w.disabled_at IS NULL
		WHERE e.id=$1 AND (cardinality(w.event_types)=0 OR e.type=ANY(w.event_types))`, event.EventID); err != nil {
		return WebhookEvent{}, false, err
	}
	return event, true, nil
}

func (s *Store) ListWebhookEvents(ctx context.Context, tenantID, status string, limit int) ([]WebhookEvent, error) {
	if status != "" && !validWebhookEventStatus(status) {
		return nil, fmt.Errorf("%w: invalid event status", ErrInvalidWebhook)
	}
	if limit < 1 || limit > 100 {
		limit = 50
	}
	query := `SELECT ` + webhookEventColumns + ` FROM outbox_events WHERE tenant_id=$1`
	args := []any{tenantID}
	if status != "" {
		query += ` AND status=$2`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT $` + fmt.Sprint(len(args)+1)
	args = append(args, limit)
	events := make([]WebhookEvent, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var event WebhookEvent
			if err := rows.Scan(webhookEventDestinations(&event)...); err != nil {
				return err
			}
			events = append(events, event)
		}
		return rows.Err()
	})
	return events, err
}

func (s *Store) GetWebhookEvent(ctx context.Context, tenantID, eventID string) (WebhookEvent, bool, error) {
	var event WebhookEvent
	found := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT `+webhookEventColumns+` FROM outbox_events WHERE tenant_id=$1 AND id=$2`,
			tenantID, eventID).Scan(webhookEventDestinations(&event)...)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		found = err == nil
		return err
	})
	return event, found, err
}

func (s *Store) ActiveTenantIDs(ctx context.Context, after string, limit int) ([]string, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text FROM tenants
		WHERE status='ACTIVE' AND ($2='' OR id>$2::uuid)
		ORDER BY id LIMIT $1`, limit, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) TenantStatus(ctx context.Context, tenantID string) (domain.TenantStatus, bool, error) {
	var status domain.TenantStatus
	err := s.pool.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1`, tenantID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	return status, err == nil, err
}

func (s *Store) ClaimWebhookDeliveries(ctx context.Context, tenantID string, now time.Time, lease time.Duration, limit int) ([]ClaimedWebhookDelivery, error) {
	if lease <= 0 || limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("%w: invalid claim lease or limit", ErrInvalidWebhook)
	}
	claims := make([]ClaimedWebhookDelivery, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			UPDATE webhook_deliveries d
			SET locked_until=$3
			FROM (
				SELECT due.id, due.event_id, due.tenant_id, due.endpoint_id
				FROM webhook_deliveries due
				JOIN outbox_events e ON e.id=due.event_id AND e.tenant_id=due.tenant_id
				JOIN webhook_endpoints w ON w.id=due.endpoint_id AND w.tenant_id=due.tenant_id
				WHERE due.tenant_id=$1 AND due.status='PENDING' AND due.next_attempt_at <= $2
				  AND (due.locked_until IS NULL OR due.locked_until <= $2)
				  AND w.disabled_at IS NULL
				  AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=due.tenant_id AND t.status='ACTIVE')
				ORDER BY due.next_attempt_at, due.id
				LIMIT $4
				FOR UPDATE SKIP LOCKED
			) due
			JOIN outbox_events e ON e.id=due.event_id AND e.tenant_id=due.tenant_id
			JOIN webhook_endpoints w ON w.id=due.endpoint_id AND w.tenant_id=due.tenant_id
			WHERE d.id=due.id
			RETURNING d.id, d.event_id, d.tenant_id, d.endpoint_id, d.generation, d.attempts,
				e.type, e.created_at, e.payload, w.url, w.secret`,
			tenantID, now, now.Add(lease), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var claim ClaimedWebhookDelivery
			if err := rows.Scan(&claim.DeliveryID, &claim.EventID, &claim.TenantID, &claim.EndpointID,
				&claim.Generation, &claim.Attempts, &claim.Type, &claim.OccurredAt, &claim.Payload, &claim.URL, &claim.Secret); err != nil {
				return err
			}
			claims = append(claims, claim)
		}
		return rows.Err()
	})
	return claims, err
}

func (s *Store) CompleteWebhookDelivery(ctx context.Context, result WebhookDeliveryResult) error {
	if result.DeliveryID == "" || result.TenantID == "" || result.Attempt < 1 {
		return fmt.Errorf("%w: incomplete delivery result", ErrInvalidWebhook)
	}
	lastError := sanitizeWebhookError(result.Err)
	deferred := false
	err := s.withTenantTx(ctx, result.TenantID, func(tx pgx.Tx) error {
		var eventID string
		if err := tx.QueryRow(ctx, `SELECT event_id::text FROM webhook_deliveries WHERE tenant_id=$1 AND id=$2`,
			result.TenantID, result.DeliveryID).Scan(&eventID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrWebhookDeliveryNotFound
			}
			return err
		}
		// Serialize endpoint completions before changing either delivery or the parent aggregate.
		var lockedEventID string
		err := tx.QueryRow(ctx, `SELECT id::text FROM outbox_events WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
			result.TenantID, eventID).Scan(&lockedEventID)
		parentLocked := err == nil
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !parentLocked {
			deferred = true
		}
		status := "SENT"
		nextAttemptAt := time.Now().UTC()
		if result.Err != nil {
			if result.Permanent || (result.MaxAttempts > 0 && result.Attempt >= result.MaxAttempts) {
				status = "DEAD_LETTER"
			} else {
				status = "PENDING"
				if result.NextAttemptAt.IsZero() {
					return fmt.Errorf("%w: retry requires next attempt time", ErrInvalidWebhook)
				}
				nextAttemptAt = result.NextAttemptAt
			}
		}
		tag, err := tx.Exec(ctx, `
			UPDATE webhook_deliveries
			SET status=$3, attempts=$4, next_attempt_at=$5, locked_until=NULL,
				last_attempt_at=now(), last_error=$6, aggregate_dirty=$8
			WHERE tenant_id=$1 AND id=$2 AND status='PENDING' AND attempts=$7
			  AND locked_until IS NOT NULL AND locked_until > now()`,
			result.TenantID, result.DeliveryID, status, result.Attempt, nextAttemptAt, lastError, result.Attempt-1, !parentLocked)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrWebhookDeliveryNotFound
		}
		if parentLocked {
			updated, err := updateWebhookEventAggregateTx(ctx, tx, result.TenantID, lockedEventID)
			if err != nil {
				return err
			}
			if !updated {
				deferred = true
				if _, err := tx.Exec(ctx, `UPDATE webhook_deliveries SET aggregate_dirty=true WHERE tenant_id=$1 AND id=$2`,
					result.TenantID, result.DeliveryID); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if deferred {
		return ErrWebhookAggregateDeferred
	}
	return nil
}

func (s *Store) ReleaseWebhookDeliveries(ctx context.Context, tenantID string, deliveryIDs []string, nextAttemptAt time.Time) error {
	if len(deliveryIDs) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE webhook_deliveries
			SET locked_until=NULL, next_attempt_at=$3
			WHERE tenant_id=$1 AND id=ANY($2::uuid[]) AND locked_until IS NOT NULL`,
			tenantID, deliveryIDs, nextAttemptAt)
		return err
	})
}

func (s *Store) ReplayWebhookEvent(ctx context.Context, tenantID, eventID string) (int, error) {
	generation := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		var status, eventType string
		if err := tx.QueryRow(ctx, `SELECT status, type FROM outbox_events WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
			tenantID, eventID).Scan(&status, &eventType); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrWebhookNotFound
			}
			return err
		}
		if status != string(domain.WebhookEventDeadLetter) && status != string(domain.WebhookEventFailed) {
			return ErrWebhookNotDeadLetter
		}
		if err := tx.QueryRow(ctx, `
			SELECT COALESCE(max(generation), 0) + 1 FROM webhook_deliveries
			WHERE tenant_id=$1 AND event_id=$2`, tenantID, eventID).Scan(&generation); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO webhook_deliveries (tenant_id, event_id, endpoint_id, generation, next_attempt_at)
			SELECT w.tenant_id, $2, w.id, $3, now()
			FROM webhook_endpoints w
			WHERE w.tenant_id=$1 AND w.disabled_at IS NULL
			  AND (cardinality(w.event_types)=0 OR $4=ANY(w.event_types))
			ON CONFLICT DO NOTHING`, tenantID, eventID, generation, eventType)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrWebhookNotFound
		}
		if _, err := tx.Exec(ctx, `
			UPDATE outbox_events
			SET status='PENDING', attempts=0, last_attempt_at=NULL, last_error=''
			WHERE tenant_id=$1 AND id=$2`, tenantID, eventID); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "webhook.replay", "webhook_event", eventID, map[string]any{
			"generation": generation, "delivery_count": tag.RowsAffected(),
		})
	})
	return generation, err
}

func (s *Store) ReconcileWebhookAggregates(ctx context.Context, tenantID string, limit int) (int, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	repaired := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.event_id
			FROM webhook_deliveries d
			JOIN outbox_events e ON e.id=d.event_id AND e.tenant_id=d.tenant_id
			WHERE d.tenant_id=$1 AND d.aggregate_dirty
			ORDER BY d.id
			LIMIT $2
			FOR UPDATE OF e SKIP LOCKED`, tenantID, limit)
		if err != nil {
			return err
		}
		eventIDs := make([]string, 0)
		seen := make(map[string]bool)
		for rows.Next() {
			var eventID string
			if err := rows.Scan(&eventID); err != nil {
				rows.Close()
				return err
			}
			if !seen[eventID] {
				seen[eventID] = true
				eventIDs = append(eventIDs, eventID)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, eventID := range eventIDs {
			var lockedEventID string
			err := tx.QueryRow(ctx, `SELECT id::text FROM outbox_events WHERE tenant_id=$1 AND id=$2 FOR UPDATE`,
				tenantID, eventID).Scan(&lockedEventID)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			updated, err := updateWebhookEventAggregateTx(ctx, tx, tenantID, lockedEventID)
			if err != nil {
				return err
			}
			if updated {
				if _, err := tx.Exec(ctx, `
					UPDATE webhook_deliveries SET aggregate_dirty=false
					WHERE tenant_id=$1 AND event_id=$2 AND aggregate_dirty`, tenantID, eventID); err != nil {
					return err
				}
				repaired++
			}
		}
		return nil
	})
	return repaired, err
}

func updateWebhookEventAggregateTx(ctx context.Context, tx pgx.Tx, tenantID, eventID string) (bool, error) {
	tag, err := tx.Exec(ctx, `
		WITH latest AS (
			SELECT endpoint_id, max(generation) AS generation
			FROM webhook_deliveries WHERE tenant_id=$1 AND event_id=$2 GROUP BY endpoint_id
		), current AS (
			SELECT d.status, d.attempts, d.last_attempt_at, d.last_error
			FROM latest l JOIN webhook_deliveries d
			  ON d.event_id=$2 AND d.endpoint_id=l.endpoint_id AND d.generation=l.generation
		), summary AS (
			SELECT bool_and(status='SENT') AS all_sent,
				bool_and(status IN ('SENT', 'DEAD_LETTER')) AS all_terminal,
				COALESCE(sum(attempts), 0) AS attempts,
				max(last_attempt_at) AS last_attempt_at
			FROM current
		)
		UPDATE outbox_events e
		SET status=CASE
			WHEN s.all_sent THEN 'SENT'
			WHEN s.all_terminal THEN 'DEAD_LETTER'
			ELSE 'PENDING'
		END,
		attempts=s.attempts,
		last_attempt_at=s.last_attempt_at,
		last_error=COALESCE((
			SELECT c.last_error FROM current c WHERE c.last_error <> ''
			ORDER BY c.last_attempt_at DESC NULLS LAST LIMIT 1
		), '')
		FROM summary s
		WHERE e.tenant_id=$1 AND e.id=$2`, tenantID, eventID)
	return tag.RowsAffected() == 1, err
}

func webhookEventDestinations(event *WebhookEvent) []any {
	return []any{
		&event.EventID, &event.TenantID, &event.Type, &event.OccurredAt,
		&event.Payload, &event.Status, &event.Attempts, &event.LastAttemptAt, &event.LastError,
	}
}

func canonicalWebhookURL(value string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" ||
		(parsed.Scheme != "http" && parsed.Scheme != "https") || len(value) > 2048 {
		return "", fmt.Errorf("%w: URL must be an absolute HTTP(S) URL without user info or fragment", ErrInvalidWebhook)
	}
	return parsed.String(), nil
}

func canonicalWebhookEventTypes(values []WebhookEventType) ([]WebhookEventType, error) {
	if len(values) == 0 {
		return []WebhookEventType{}, nil
	}
	seen := make(map[WebhookEventType]bool, len(values))
	result := make([]WebhookEventType, 0, len(values))
	for _, value := range values {
		if !value.Valid() || seen[value] {
			return nil, fmt.Errorf("%w: invalid or duplicate event type", ErrInvalidWebhook)
		}
		seen[value] = true
		result = append(result, value)
	}
	return result, nil
}

func validWebhookEventStatus(value string) bool {
	switch domain.WebhookEventStatus(value) {
	case domain.WebhookEventPending, domain.WebhookEventSent, domain.WebhookEventFailed, domain.WebhookEventDeadLetter:
		return true
	default:
		return false
	}
}

func sanitizeWebhookError(err error) string {
	if err == nil {
		return ""
	}
	runes := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, err.Error()))
	if len(runes) > 512 {
		runes = runes[:512]
	}
	return string(runes)
}
