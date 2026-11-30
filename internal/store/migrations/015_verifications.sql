CREATE UNIQUE INDEX uq_payment_intents_tenant_id ON payment_intents (tenant_id, id);
CREATE UNIQUE INDEX uq_inbound_messages_tenant_id ON inbound_messages (tenant_id, id);

CREATE TABLE verification_requests (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    payment_intent_id uuid NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    payer_name_hash bytea NOT NULL CHECK (octet_length(payer_name_hash) = 32),
    transfer_at timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('VERIFIED', 'PENDING', 'NOT_FOUND', 'ALREADY_USED', 'MISMATCH')),
    matched_transfer_id uuid,
    mismatch_fields text[] NOT NULL DEFAULT '{}' CHECK (
        mismatch_fields <@ ARRAY['amount_cents', 'transfer_at', 'payer_name']::text[]
    ),
    review_required boolean NOT NULL DEFAULT false,
    reason text NOT NULL DEFAULT '' CHECK (char_length(reason) <= 80),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_verification_requests_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT verification_requests_intent_tenant_fk FOREIGN KEY (tenant_id, payment_intent_id)
        REFERENCES payment_intents(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT verification_requests_transfer_tenant_fk FOREIGN KEY (tenant_id, matched_transfer_id)
        REFERENCES inbound_messages(tenant_id, id),
    CONSTRAINT verification_requests_review_reason CHECK (
        (review_required AND reason <> '') OR (NOT review_required AND reason = '')
    )
);

CREATE INDEX verification_requests_tenant_intent_idx
    ON verification_requests (tenant_id, payment_intent_id, created_at DESC);
CREATE INDEX verification_requests_tenant_transfer_idx
    ON verification_requests (tenant_id, matched_transfer_id)
    WHERE status = 'VERIFIED';

CREATE TABLE receipt_hashes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    verification_request_id uuid NOT NULL,
    payment_intent_id uuid NOT NULL,
    sha256 bytea NOT NULL CHECK (octet_length(sha256) = 32),
    dhash bytea NOT NULL CHECK (octet_length(dhash) = 8),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT receipt_hashes_request_tenant_fk FOREIGN KEY (tenant_id, verification_request_id)
        REFERENCES verification_requests(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT receipt_hashes_intent_tenant_fk FOREIGN KEY (tenant_id, payment_intent_id)
        REFERENCES payment_intents(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX receipt_hashes_tenant_exact_idx ON receipt_hashes (tenant_id, sha256);
CREATE INDEX receipt_hashes_tenant_intent_idx ON receipt_hashes (tenant_id, payment_intent_id);
CREATE INDEX inbound_messages_authentic_transfer_idx
    ON inbound_messages (tenant_id, amount_cents, message_date DESC)
    WHERE classification = 'RECEIVED_TRANSFER';

ALTER TABLE verification_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE verification_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY verification_requests_tenant_isolation ON verification_requests
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE receipt_hashes ENABLE ROW LEVEL SECURITY;
ALTER TABLE receipt_hashes FORCE ROW LEVEL SECURITY;
CREATE POLICY receipt_hashes_tenant_isolation ON receipt_hashes
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE verification_requests IS 'Client receipt claims evaluated only against authentic inbound transfer evidence.';
COMMENT ON COLUMN verification_requests.payer_name_hash IS 'SHA-256 of the normalized payer name; plaintext image and OCR text are never stored.';
COMMENT ON TABLE receipt_hashes IS 'Exact SHA-256 and 64-bit perceptual dHash only; receipt image bytes are never persisted.';
