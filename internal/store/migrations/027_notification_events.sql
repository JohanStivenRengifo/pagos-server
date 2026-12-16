-- 027_notification_events.sql: durable queue of notification-worthy events
-- emitted inside business transactions (e.g. a cobro entering review).
-- A worker fans them out to people and channels outside the transaction, so
-- the producer never duplicates preference/recipient logic and never loses an
-- event to a rolled-back or failed side effect.

CREATE TABLE IF NOT EXISTS notification_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event text NOT NULL CHECK (event IN ('PAYMENT_CONFIRMED', 'PAYMENT_LATE', 'REVIEW_REQUIRED', 'FORWARDING_BROKEN', 'DAILY_SUMMARY')),
    dedupe_key text NOT NULL CHECK (char_length(dedupe_key) BETWEEN 1 AND 200),
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 2000),
    link_path text NOT NULL DEFAULT '' CHECK (char_length(link_path) <= 300),
    telegram_body text NOT NULL DEFAULT '' CHECK (char_length(telegram_body) <= 4096),
    email_subject text NOT NULL DEFAULT '' CHECK (char_length(email_subject) <= 200),
    created_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_until timestamptz,
    processed_at timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 512),
    CONSTRAINT notification_events_idempotency UNIQUE (tenant_id, event, dedupe_key)
);

CREATE INDEX IF NOT EXISTS notification_events_pending_idx
    ON notification_events (next_attempt_at, id) WHERE processed_at IS NULL;

ALTER TABLE notification_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_events FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_events_tenant_isolation ON notification_events
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY notification_events_system_access ON notification_events
    FOR ALL
    USING (current_setting('app.notification_system', true) = 'true')
    WITH CHECK (current_setting('app.notification_system', true) = 'true');

REVOKE UPDATE, DELETE, TRUNCATE ON notification_events FROM PUBLIC;

COMMENT ON TABLE notification_events IS 'Transactional outbox of notification events; one fan-out per (tenant, event, dedupe key).';
