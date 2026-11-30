ALTER TABLE tenants
    ADD COLUMN raw_retention_seconds integer NOT NULL DEFAULT 2592000
        CHECK (raw_retention_seconds BETWEEN 1 AND 315360000),
    ADD COLUMN parsed_retention_seconds integer NOT NULL DEFAULT 2592000
        CHECK (parsed_retention_seconds BETWEEN 1 AND 315360000);

CREATE TABLE retention_plans (
    plan text PRIMARY KEY CHECK (plan ~ '^[A-Z0-9_-]{1,32}$'),
    parsed_retention_seconds integer NOT NULL
        CHECK (parsed_retention_seconds BETWEEN 1 AND 315360000)
);

INSERT INTO retention_plans (plan, parsed_retention_seconds) VALUES
    ('FREE', 2592000),
    ('PRO', 7776000),
    ('ENTERPRISE', 31536000);

UPDATE tenants t
SET parsed_retention_seconds = p.parsed_retention_seconds
FROM retention_plans p
WHERE t.plan = p.plan;

ALTER TABLE inbound_messages
    ALTER COLUMN raw_message DROP NOT NULL,
    ADD COLUMN raw_key_version text,
    ADD COLUMN raw_nonce bytea,
    ADD COLUMN raw_purged_at timestamptz,
    ADD COLUMN parsed_purged_at timestamptz,
    ADD COLUMN payer_id text CHECK (payer_id IS NULL OR payer_id ~ '^[0-9a-f]{64}$'),
    ADD COLUMN raw_quota_bytes bigint NOT NULL DEFAULT 0
        CHECK (raw_quota_bytes BETWEEN 0 AND 1048576),
    ADD CONSTRAINT inbound_raw_metadata_check CHECK (
        (raw_message IS NULL AND raw_key_version IS NULL AND raw_nonce IS NULL)
        OR
        (raw_message IS NOT NULL AND raw_key_version IS NULL AND raw_nonce IS NULL)
        OR
        (raw_message IS NOT NULL AND raw_key_version IS NOT NULL AND raw_nonce IS NOT NULL
            AND char_length(raw_key_version) BETWEEN 1 AND 64
            AND octet_length(raw_nonce) = 12)
    );

CREATE INDEX inbound_messages_raw_retention_idx
    ON inbound_messages (tenant_id, received_at)
    WHERE raw_message IS NOT NULL;
CREATE INDEX inbound_messages_parsed_retention_idx
    ON inbound_messages (tenant_id, received_at)
    WHERE parsed_purged_at IS NULL;
CREATE INDEX inbound_messages_payer_idx
    ON inbound_messages (tenant_id, payer_id)
    WHERE payer_id IS NOT NULL;

COMMENT ON COLUMN tenants.raw_retention_seconds IS 'Configurable encrypted raw-evidence TTL; defaults to 30 days.';
COMMENT ON COLUMN tenants.parsed_retention_seconds IS 'Payer-identifying parsed-field TTL selected from retention_plans.';
COMMENT ON COLUMN inbound_messages.raw_message IS 'AES-256-GCM ciphertext after startup backfill; NULL means raw evidence was purged.';
COMMENT ON COLUMN inbound_messages.raw_key_version IS 'Key version used as AES-GCM associated data and stored alongside the ciphertext.';
COMMENT ON COLUMN inbound_messages.raw_nonce IS 'Fresh 96-bit AES-GCM nonce for this ciphertext.';
COMMENT ON COLUMN inbound_messages.payer_id IS 'Tenant-scoped SHA-256 pseudonym retained as a deletion tombstone after anonymization.';
COMMENT ON TABLE retention_plans IS 'Global plan defaults for parsed-field retention; contains no tenant-owned records.';
