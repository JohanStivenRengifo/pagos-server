CREATE TABLE tenants (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    registered_email text NOT NULL,
    account_suffix text NOT NULL CHECK (account_suffix ~ '^[0-9]{4}$'),
    inbound_token_hash bytea NOT NULL UNIQUE,
    api_key_hash bytea NOT NULL UNIQUE,
    inbound_domain text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_tenants_registered_email ON tenants (lower(registered_email));

CREATE TABLE payment_intents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    expected_amount_cents bigint NOT NULL CHECK (expected_amount_cents > 0),
    status text NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'PAID', 'EXPIRED')),
    idempotency_key text NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 128),
    request_hash bytea NOT NULL CHECK (octet_length(request_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    paid_at timestamptz,
    matched_message_id uuid,
    CONSTRAINT payment_intents_expiry CHECK (expires_at > created_at),
    CONSTRAINT uq_tenant_idempotency UNIQUE (tenant_id, idempotency_key)
);

CREATE UNIQUE INDEX uq_pending_amount
    ON payment_intents (tenant_id, expected_amount_cents)
    WHERE status = 'PENDING';

CREATE INDEX payment_intents_pending_match_idx
    ON payment_intents (tenant_id, expected_amount_cents, expires_at)
    WHERE status = 'PENDING';

CREATE INDEX payment_intents_tenant_created_idx
    ON payment_intents (tenant_id, created_at DESC);

CREATE TABLE inbound_messages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source text NOT NULL,
    message_id text,
    body_hash bytea NOT NULL CHECK (octet_length(body_hash) = 32),
    dkim_domain text,
    signed_headers text[] NOT NULL DEFAULT '{}',
    from_address text,
    to_addresses text[] NOT NULL DEFAULT '{}',
    message_date timestamptz,
    amount_cents bigint CHECK (amount_cents IS NULL OR amount_cents > 0),
    account_suffix text CHECK (account_suffix IS NULL OR account_suffix ~ '^[0-9]{4}$'),
    status text NOT NULL CHECK (status IN ('MATCHED', 'UNMATCHED', 'REVIEW')),
    reason text,
    raw_message bytea NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    matched_payment_intent_id uuid REFERENCES payment_intents(id)
);

CREATE UNIQUE INDEX uq_inbound_message_id
    ON inbound_messages (source, message_id)
    WHERE message_id IS NOT NULL;

CREATE UNIQUE INDEX uq_inbound_body_hash
    ON inbound_messages (source, body_hash);

CREATE INDEX inbound_messages_tenant_status_idx
    ON inbound_messages (tenant_id, status, received_at DESC);

ALTER TABLE payment_intents
    ADD CONSTRAINT payment_intents_matched_message_fk
    FOREIGN KEY (matched_message_id) REFERENCES inbound_messages(id);

CREATE TABLE gmail_confirmations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    code text NOT NULL CHECK (code ~ '^[0-9]{6,12}$'),
    sender text NOT NULL,
    subject text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX gmail_confirmations_tenant_received_idx
    ON gmail_confirmations (tenant_id, received_at DESC);

CREATE TABLE outbox_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    payment_intent_id uuid NOT NULL REFERENCES payment_intents(id) ON DELETE CASCADE,
    type text NOT NULL,
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'FAILED')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_outbox_intent_type UNIQUE (payment_intent_id, type)
);

CREATE INDEX outbox_events_pending_idx
    ON outbox_events (created_at)
    WHERE status = 'PENDING';
