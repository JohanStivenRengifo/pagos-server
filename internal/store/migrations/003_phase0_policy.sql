ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS intent_ttl_seconds integer NOT NULL DEFAULT 1800 CHECK (intent_ttl_seconds > 0),
    ADD COLUMN IF NOT EXISTS grace_window_seconds integer NOT NULL DEFAULT 3600 CHECK (grace_window_seconds >= 0),
    ADD COLUMN IF NOT EXISTS email_provider text NOT NULL DEFAULT 'GMAIL'
        CHECK (email_provider IN ('GMAIL', 'OUTLOOK', 'OTHER')),
    ADD COLUMN IF NOT EXISTS mail_policies jsonb NOT NULL DEFAULT '[
        {"from_domain":"notificacionesbancolombia.com","dkim_domain":"notificacionesbancolombia.com"},
        {"from_domain":"an.notificacionesbancolombia.com","dkim_domain":"notificacionesbancolombia.com"},
        {"from_domain":"ayn.notificacionesbancolombia.com","dkim_domain":"notificacionesbancolombia.com"}
    ]'::jsonb CHECK (jsonb_typeof(mail_policies) = 'array');

CREATE TABLE IF NOT EXISTS tenant_accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    bank text NOT NULL,
    acct_last4 text NOT NULL CHECK (acct_last4 ~ '^[0-9]{4}$'),
    account_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_tenant_account_number UNIQUE (tenant_id, bank, acct_last4)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_tenant_account_key
    ON tenant_accounts (tenant_id, bank, account_key)
    WHERE account_key <> '';

INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key)
SELECT id, 'BANCOLOMBIA', account_suffix, ''
FROM tenants
ON CONFLICT DO NOTHING;

ALTER TABLE payment_intents
    ADD COLUMN IF NOT EXISTS grace_until timestamptz;

UPDATE payment_intents
SET grace_until = expires_at + make_interval(secs => t.grace_window_seconds)
FROM tenants t
WHERE payment_intents.tenant_id = t.id AND grace_until IS NULL;

ALTER TABLE payment_intents ALTER COLUMN grace_until SET NOT NULL;

ALTER TABLE payment_intents DROP CONSTRAINT IF EXISTS payment_intents_grace_check;
ALTER TABLE payment_intents ADD CONSTRAINT payment_intents_grace_check CHECK (grace_until >= expires_at);

ALTER TABLE payment_intents DROP CONSTRAINT IF EXISTS payment_intents_status_check;
ALTER TABLE payment_intents ADD CONSTRAINT payment_intents_status_check
    CHECK (status IN ('PENDING', 'PAID', 'LATE_MATCHED', 'EXPIRED'));

ALTER TABLE inbound_messages
    ADD COLUMN IF NOT EXISTS payer_name text,
    ADD COLUMN IF NOT EXISTS account_key text,
    ADD COLUMN IF NOT EXISTS classification text,
    ADD COLUMN IF NOT EXISTS parser_version text;

ALTER TABLE inbound_messages DROP CONSTRAINT IF EXISTS inbound_messages_status_check;
ALTER TABLE inbound_messages ADD CONSTRAINT inbound_messages_status_check
    CHECK (status IN ('MATCHED', 'LATE_MATCHED', 'UNMATCHED', 'REVIEW', 'IGNORED', 'REJECTED_FOREIGN_ACCOUNT', 'REJECTED_AUTH', 'DKIM_BODY_MODIFIED'));
