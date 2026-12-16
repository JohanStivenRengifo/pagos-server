-- 026_notifications.sql: notification center, per-person channel preferences,
-- Telegram linking and delivery, and the daily-summary schedule.
-- Additive: nothing here changes an existing table.

CREATE TABLE IF NOT EXISTS notification_preferences (
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event text NOT NULL CHECK (event IN ('PAYMENT_CONFIRMED', 'PAYMENT_LATE', 'REVIEW_REQUIRED', 'FORWARDING_BROKEN', 'DAILY_SUMMARY')),
    channel text NOT NULL CHECK (channel IN ('PANEL', 'TELEGRAM', 'CORREO')),
    enabled boolean NOT NULL DEFAULT true,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, user_id, event, channel)
);

-- One row per (event, person, channel). The unique key is the idempotency
-- guarantee: a retried or replayed fan-out inserts nothing twice.
CREATE TABLE IF NOT EXISTS notifications (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event text NOT NULL CHECK (event IN ('PAYMENT_CONFIRMED', 'PAYMENT_LATE', 'REVIEW_REQUIRED', 'FORWARDING_BROKEN', 'DAILY_SUMMARY')),
    channel text NOT NULL CHECK (channel IN ('PANEL', 'TELEGRAM', 'CORREO')),
    dedupe_key text NOT NULL CHECK (char_length(dedupe_key) BETWEEN 1 AND 200),
    title text NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 2000),
    link_path text NOT NULL DEFAULT '' CHECK (char_length(link_path) <= 300),
    created_at timestamptz NOT NULL DEFAULT now(),
    read_at timestamptz,
    CONSTRAINT notifications_idempotency UNIQUE (tenant_id, user_id, event, channel, dedupe_key)
);

CREATE INDEX IF NOT EXISTS notifications_person_recent_idx
    ON notifications (tenant_id, user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS notifications_person_unread_idx
    ON notifications (tenant_id, user_id, created_at DESC)
    WHERE read_at IS NULL AND channel = 'PANEL';

-- A Telegram chat belongs to exactly one person and one home business.
CREATE TABLE IF NOT EXISTS telegram_links (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
    chat_id bigint NOT NULL UNIQUE,
    linked_at timestamptz NOT NULL DEFAULT now()
);

-- Single-use link tokens from the "Conectar Telegram" deep link. Only the
-- SHA-256 hash is stored; the raw token lives 15 minutes at most.
CREATE TABLE IF NOT EXISTS telegram_link_tokens (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT telegram_link_tokens_expiry CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS telegram_link_tokens_person_idx
    ON telegram_link_tokens (user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS telegram_outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    notification_id uuid NOT NULL UNIQUE REFERENCES notifications(id) ON DELETE CASCADE,
    chat_id bigint NOT NULL,
    body text NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4096),
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'FAILED', 'DEAD_LETTER')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    lease_until timestamptz,
    last_attempt_at timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 512),
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz
);

CREATE INDEX IF NOT EXISTS telegram_outbox_pending_idx
    ON telegram_outbox (next_attempt_at, id) WHERE status = 'PENDING';

-- Fixed-window counters for the global and per-chat Telegram limits.
CREATE TABLE IF NOT EXISTS notification_rate_windows (
    bucket text PRIMARY KEY CHECK (char_length(bucket) BETWEEN 1 AND 80),
    window_start timestamptz NOT NULL,
    request_count integer NOT NULL CHECK (request_count > 0)
);

CREATE TABLE IF NOT EXISTS tenant_notification_settings (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    daily_summary_hour integer NOT NULL DEFAULT 18 CHECK (daily_summary_hour BETWEEN 0 AND 23),
    -- Bogota date whose daily summary finished fanning out. A retry after a
    -- partial failure completes the missing recipients instead of skipping.
    daily_summary_sent_on date,
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE notification_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_preferences FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_preferences_tenant_isolation ON notification_preferences
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE notifications FORCE ROW LEVEL SECURITY;
CREATE POLICY notifications_tenant_isolation ON notifications
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE tenant_notification_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_notification_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_notification_settings_tenant_isolation ON tenant_notification_settings
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Telegram delivery is a platform concern: the worker and the bot webhook act
-- without a person session, guarded by the explicit system flag.
ALTER TABLE telegram_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE telegram_links FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_links_system_access ON telegram_links
    FOR ALL
    USING (current_setting('app.notification_system', true) = 'true')
    WITH CHECK (current_setting('app.notification_system', true) = 'true');

ALTER TABLE telegram_link_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE telegram_link_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_link_tokens_system_access ON telegram_link_tokens
    FOR ALL
    USING (current_setting('app.notification_system', true) = 'true')
    WITH CHECK (current_setting('app.notification_system', true) = 'true');

ALTER TABLE telegram_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE telegram_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY telegram_outbox_tenant_isolation ON telegram_outbox
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY telegram_outbox_system_access ON telegram_outbox
    FOR ALL
    USING (current_setting('app.notification_system', true) = 'true')
    WITH CHECK (current_setting('app.notification_system', true) = 'true');

ALTER TABLE notification_rate_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_rate_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_rate_windows_system_access ON notification_rate_windows
    FOR ALL
    USING (current_setting('app.notification_system', true) = 'true')
    WITH CHECK (current_setting('app.notification_system', true) = 'true');

REVOKE UPDATE, DELETE, TRUNCATE ON notification_preferences FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON notifications FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON telegram_links FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON telegram_link_tokens FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON telegram_outbox FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON notification_rate_windows FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON tenant_notification_settings FROM PUBLIC;

COMMENT ON TABLE notifications IS 'Idempotent notification rows per event, person and channel; unique (event, person, channel, dedupe key).';
COMMENT ON TABLE telegram_link_tokens IS 'Single-use 15 minute Telegram link tokens; only the SHA-256 hash is stored.';
COMMENT ON TABLE notification_rate_windows IS 'Fixed-window counters for the global and per-chat Telegram rate limits.';
