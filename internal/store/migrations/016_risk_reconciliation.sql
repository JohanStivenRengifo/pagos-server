ALTER TABLE payment_intents
    ADD COLUMN review_required boolean NOT NULL DEFAULT false,
    ADD COLUMN review_reason text NOT NULL DEFAULT '' CHECK (char_length(review_reason) <= 80),
    ADD CONSTRAINT payment_intents_review_reason CHECK (
        (review_required AND review_reason <> '') OR (NOT review_required AND review_reason = '')
    );

ALTER TABLE inbound_messages
    ADD COLUMN review_suggestion text NOT NULL DEFAULT '' CHECK (char_length(review_suggestion) <= 500);

CREATE TABLE risk_policies (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    review_threshold integer NOT NULL CHECK (review_threshold BETWEEN 1 AND 100),
    not_found_count integer NOT NULL CHECK (not_found_count BETWEEN 2 AND 100),
    velocity_count integer NOT NULL CHECK (velocity_count BETWEEN 2 AND 1000),
    velocity_window_seconds integer NOT NULL CHECK (velocity_window_seconds BETWEEN 1 AND 86400),
    weights jsonb NOT NULL CHECK (jsonb_typeof(weights) = 'object'),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_risk_policies_tenant_id UNIQUE (tenant_id)
);

CREATE TABLE risk_assessments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    payment_intent_id uuid NOT NULL,
    verification_request_id uuid NOT NULL,
    score integer NOT NULL CHECK (score BETWEEN 0 AND 600),
    threshold integer NOT NULL CHECK (threshold BETWEEN 1 AND 100),
    review_required boolean NOT NULL,
    triggered_rules jsonb NOT NULL CHECK (jsonb_typeof(triggered_rules) = 'array'),
    explanation text NOT NULL CHECK (char_length(explanation) BETWEEN 1 AND 4000),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_risk_assessments_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT uq_risk_assessments_verification UNIQUE (tenant_id, verification_request_id),
    CONSTRAINT risk_assessments_intent_tenant_fk FOREIGN KEY (tenant_id, payment_intent_id)
        REFERENCES payment_intents(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT risk_assessments_verification_tenant_fk FOREIGN KEY (tenant_id, verification_request_id)
        REFERENCES verification_requests(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT risk_assessments_review_threshold_consistency CHECK (review_required = (score >= threshold))
);

CREATE INDEX risk_assessments_tenant_intent_idx
    ON risk_assessments (tenant_id, payment_intent_id, created_at DESC);

CREATE TABLE payment_reconciliations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    payment_intent_id uuid NOT NULL,
    inbound_message_id uuid NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    status text NOT NULL CHECK (status IN ('MATCHED', 'LATE_MATCHED')),
    reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    actor_user_id uuid,
    actor_key_id uuid,
    actor_type text NOT NULL CHECK (actor_type IN ('system', 'admin_token', 'api_key')),
    ip text CHECK (ip IS NULL OR char_length(ip) <= 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_payment_reconciliations_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT uq_payment_reconciliations_transfer UNIQUE (tenant_id, inbound_message_id),
    CONSTRAINT payment_reconciliations_intent_tenant_fk FOREIGN KEY (tenant_id, payment_intent_id)
        REFERENCES payment_intents(tenant_id, id),
    CONSTRAINT payment_reconciliations_transfer_tenant_fk FOREIGN KEY (tenant_id, inbound_message_id)
        REFERENCES inbound_messages(tenant_id, id)
);

CREATE INDEX payment_reconciliations_tenant_intent_idx
    ON payment_reconciliations (tenant_id, payment_intent_id, created_at DESC);

CREATE INDEX verification_requests_tenant_created_idx
    ON verification_requests (tenant_id, created_at DESC);
CREATE INDEX inbound_messages_authentic_time_idx
    ON inbound_messages (tenant_id, message_date DESC)
    WHERE classification = 'RECEIVED_TRANSFER';
CREATE INDEX payment_intents_pending_window_idx
    ON payment_intents (tenant_id, grace_until)
    WHERE status = 'PENDING';

ALTER TABLE risk_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY risk_policies_tenant_isolation ON risk_policies
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE risk_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_assessments FORCE ROW LEVEL SECURITY;
CREATE POLICY risk_assessments_tenant_isolation ON risk_assessments
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE payment_reconciliations ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_reconciliations FORCE ROW LEVEL SECURITY;
CREATE POLICY payment_reconciliations_tenant_isolation ON payment_reconciliations
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE UPDATE, DELETE, TRUNCATE ON payment_reconciliations FROM PUBLIC;
CREATE FUNCTION prevent_payment_reconciliation_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'TRUNCATE' AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'payment_reconciliations is append-only';
END;
$$;
CREATE TRIGGER payment_reconciliations_no_update
    BEFORE UPDATE ON payment_reconciliations FOR EACH ROW
    EXECUTE FUNCTION prevent_payment_reconciliation_mutation();
CREATE TRIGGER payment_reconciliations_no_delete
    BEFORE DELETE ON payment_reconciliations FOR EACH ROW
    EXECUTE FUNCTION prevent_payment_reconciliation_mutation();
CREATE TRIGGER payment_reconciliations_no_truncate
    BEFORE TRUNCATE ON payment_reconciliations FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_payment_reconciliation_mutation();

COMMENT ON TABLE risk_policies IS 'Tenant-local configurable risk weights and review thresholds.';
COMMENT ON TABLE risk_assessments IS 'Immutable explanation snapshots for each verification request.';
COMMENT ON TABLE payment_reconciliations IS 'Append-only ADMIN manual reconciliation evidence and actor record.';
