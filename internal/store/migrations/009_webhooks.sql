ALTER TABLE outbox_events
    ALTER COLUMN payment_intent_id DROP NOT NULL,
    ADD COLUMN inbound_message_id uuid REFERENCES inbound_messages(id) ON DELETE SET NULL,
    ADD COLUMN dedupe_key text,
    ADD COLUMN last_attempt_at timestamptz,
    ADD COLUMN last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 512);

-- Phase 0 can contain rows for every tenant and lifecycle status. The restricted
-- migration owner is subject to FORCE RLS, and earlier tenant-loop migrations leave
-- app.tenant_id set to only the last tenant. Suspend FORCE only for these two
-- backfills; the migration transaction restores it on commit or rollback.
ALTER TABLE outbox_events NO FORCE ROW LEVEL SECURITY;

UPDATE outbox_events
SET type = CASE type
    WHEN 'payment.confirmed' THEN 'payment_intent.matched'
    WHEN 'payment.late_matched' THEN 'payment_intent.late_matched'
    ELSE type
END;

UPDATE outbox_events
SET dedupe_key = CASE
    WHEN payment_intent_id IS NOT NULL THEN 'payment_intent:' || payment_intent_id::text || ':' || type
    ELSE 'legacy:' || id::text
END;

ALTER TABLE outbox_events FORCE ROW LEVEL SECURITY;
ALTER TABLE outbox_events ALTER COLUMN dedupe_key SET NOT NULL;
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_status_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_status_check
    CHECK (status IN ('PENDING', 'SENT', 'FAILED', 'DEAD_LETTER'));

CREATE UNIQUE INDEX uq_outbox_event_key ON outbox_events (tenant_id, dedupe_key);
CREATE UNIQUE INDEX uq_outbox_tenant_id ON outbox_events (tenant_id, id);
CREATE INDEX outbox_events_tenant_status_idx ON outbox_events (tenant_id, status, created_at DESC);

CREATE TABLE webhook_endpoints (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    url text NOT NULL CHECK (char_length(url) BETWEEN 1 AND 2048),
    secret text NOT NULL CHECK (char_length(secret) BETWEEN 32 AND 256),
    event_types text[] NOT NULL DEFAULT '{}' CHECK (
        event_types <@ ARRAY[
            'payment_intent.matched', 'payment_intent.late_matched', 'payment_intent.expired',
            'review_required', 'inbound.rejected', 'tenant.silent'
        ]::text[]
    ),
    created_at timestamptz NOT NULL DEFAULT now(),
    disabled_at timestamptz,
    CONSTRAINT uq_webhook_endpoints_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT webhook_endpoints_disable_time CHECK (disabled_at IS NULL OR disabled_at >= created_at)
);

CREATE INDEX webhook_endpoints_tenant_created_idx ON webhook_endpoints (tenant_id, created_at DESC);

CREATE TABLE webhook_deliveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    generation integer NOT NULL DEFAULT 1 CHECK (generation >= 1),
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'DEAD_LETTER')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    locked_until timestamptz,
    last_attempt_at timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 512),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_webhook_delivery_generation UNIQUE (event_id, endpoint_id, generation),
    CONSTRAINT webhook_deliveries_event_tenant_fk FOREIGN KEY (tenant_id, event_id)
        REFERENCES outbox_events (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT webhook_deliveries_endpoint_tenant_fk FOREIGN KEY (tenant_id, endpoint_id)
        REFERENCES webhook_endpoints (tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT webhook_deliveries_attempt_time CHECK (last_attempt_at IS NULL OR last_attempt_at >= created_at),
    CONSTRAINT webhook_deliveries_lock_time CHECK (locked_until IS NULL OR next_attempt_at IS NOT NULL)
);

CREATE INDEX webhook_deliveries_pending_idx
    ON webhook_deliveries (tenant_id, next_attempt_at, id)
    WHERE status = 'PENDING';
CREATE INDEX webhook_deliveries_event_idx ON webhook_deliveries (event_id, generation DESC);

ALTER TABLE webhook_endpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_endpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_endpoints_tenant_isolation ON webhook_endpoints
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE webhook_deliveries FORCE ROW LEVEL SECURITY;
CREATE POLICY webhook_deliveries_tenant_isolation ON webhook_deliveries
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON COLUMN webhook_endpoints.secret IS 'Worker-only HMAC secret; never returned by management reads, audit, or delivery records.';
