ALTER TABLE webhook_endpoints DROP CONSTRAINT webhook_endpoints_event_types_check;

UPDATE outbox_events
SET type='payment_intent.review_required',
    dedupe_key=replace(dedupe_key, ':review_required', ':payment_intent.review_required')
WHERE type='review_required';

UPDATE webhook_endpoints w
SET event_types=ARRAY(
    SELECT CASE WHEN event_type='review_required' THEN 'payment_intent.review_required' ELSE event_type END
    FROM unnest(w.event_types) AS event_type
)
WHERE 'review_required'=ANY(w.event_types);

ALTER TABLE webhook_endpoints ADD CONSTRAINT webhook_endpoints_event_types_check
    CHECK (
        event_types <@ ARRAY[
            'payment_intent.matched', 'payment_intent.late_matched', 'payment_intent.expired',
            'payment_intent.review_required', 'inbound.rejected', 'tenant.silent'
        ]::text[]
    );
