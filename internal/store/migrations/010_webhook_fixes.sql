ALTER TABLE webhook_endpoints DROP CONSTRAINT webhook_endpoints_event_types_check;
ALTER TABLE webhook_deliveries
    ADD COLUMN aggregate_dirty boolean NOT NULL DEFAULT false;

CREATE INDEX webhook_deliveries_tenant_event_idx
    ON webhook_deliveries (tenant_id, event_id, generation DESC);
CREATE INDEX webhook_deliveries_aggregate_dirty_idx
    ON webhook_deliveries (tenant_id, id) WHERE aggregate_dirty;

DO $$
DECLARE
    v_tenant_id uuid;
BEGIN
    FOR v_tenant_id IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', v_tenant_id::text, true);
        UPDATE outbox_events
        SET type='payment_intent.review_required',
            dedupe_key=replace(dedupe_key, ':review_required', ':payment_intent.review_required')
        WHERE tenant_id=v_tenant_id AND type='review_required';
        UPDATE webhook_endpoints w
        SET event_types=ARRAY(
            SELECT CASE WHEN event_type='review_required' THEN 'payment_intent.review_required' ELSE event_type END
            FROM unnest(w.event_types) AS event_type
        )
        WHERE w.tenant_id=v_tenant_id AND 'review_required'=ANY(w.event_types);
    END LOOP;
END $$;

ALTER TABLE webhook_endpoints ADD CONSTRAINT webhook_endpoints_event_types_check
    CHECK (
        event_types <@ ARRAY[
            'payment_intent.matched', 'payment_intent.late_matched', 'payment_intent.expired',
            'payment_intent.review_required', 'inbound.rejected', 'tenant.silent'
        ]::text[]
    );
