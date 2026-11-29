ALTER TABLE tenants
    ADD COLUMN status text NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
    ADD COLUMN plan text NOT NULL DEFAULT 'FREE'
        CHECK (char_length(plan) BETWEEN 1 AND 32),
    ADD COLUMN api_rate_limit integer NOT NULL DEFAULT 60
        CHECK (api_rate_limit BETWEEN 1 AND 1000000),
    ADD COLUMN api_rate_window_seconds bigint NOT NULL DEFAULT 60
        CHECK (api_rate_window_seconds BETWEEN 1 AND 86400);

ALTER TABLE tenant_accounts
    ADD COLUMN verified boolean NOT NULL DEFAULT false,
    ADD COLUMN verified_at timestamptz;

-- Accounts created before ownership verification existed are explicitly trusted.
UPDATE tenant_accounts SET verified=true, verified_at=now() WHERE NOT verified;

ALTER TABLE tenant_accounts
    ADD CONSTRAINT tenant_accounts_verification_time
        CHECK ((verified AND verified_at IS NOT NULL) OR (NOT verified AND verified_at IS NULL)),
    ADD CONSTRAINT uq_tenant_account_id UNIQUE (tenant_id, id);

CREATE TABLE inbound_addresses (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT inbound_addresses_revocation_time CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX inbound_addresses_tenant_active_idx
    ON inbound_addresses (tenant_id, created_at DESC)
    WHERE revoked_at IS NULL;

INSERT INTO inbound_addresses (tenant_id, token_hash, created_at)
SELECT id, inbound_token_hash, created_at FROM tenants
ON CONFLICT (token_hash) DO NOTHING;

ALTER TABLE inbound_addresses ENABLE ROW LEVEL SECURITY;
ALTER TABLE inbound_addresses FORCE ROW LEVEL SECURITY;
CREATE POLICY inbound_addresses_tenant_isolation ON inbound_addresses
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Recipient resolution may select exactly one hash before the tenant is known.
CREATE POLICY inbound_addresses_credential_resolution ON inbound_addresses
    FOR SELECT
    USING (
        CASE WHEN current_setting('app.inbound_token_hash', true) ~ '^[0-9a-f]{64}$'
            THEN token_hash = decode(current_setting('app.inbound_token_hash', true), 'hex')
            ELSE false
        END
    );

CREATE TABLE account_verification_challenges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    account_id uuid NOT NULL,
    amount_cents bigint NOT NULL CHECK (amount_cents > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CONSTRAINT account_verification_challenges_expiry CHECK (expires_at > created_at),
    CONSTRAINT account_verification_challenges_consumed CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CONSTRAINT account_verification_challenges_account_tenant_fk
        FOREIGN KEY (tenant_id, account_id) REFERENCES tenant_accounts(tenant_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX uq_active_account_verification_challenge
    ON account_verification_challenges (tenant_id, account_id)
    WHERE consumed_at IS NULL;
CREATE INDEX account_verification_challenges_tenant_created_idx
    ON account_verification_challenges (tenant_id, created_at DESC);

ALTER TABLE account_verification_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE account_verification_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY account_verification_challenges_tenant_isolation ON account_verification_challenges
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE inbound_messages DROP CONSTRAINT IF EXISTS inbound_messages_status_check;
ALTER TABLE inbound_messages ADD CONSTRAINT inbound_messages_status_check
    CHECK (status IN (
        'MATCHED', 'LATE_MATCHED', 'UNMATCHED', 'REVIEW', 'IGNORED',
        'REJECTED_FOREIGN_ACCOUNT', 'REJECTED_AUTH', 'DKIM_BODY_MODIFIED',
        'ACCOUNT_UNVERIFIED', 'ACCOUNT_VERIFIED', 'TENANT_SUSPENDED'
    ));

-- Pending webhook work is invisible to the application role while a tenant is suspended.
DROP POLICY outbox_events_tenant_isolation ON outbox_events;
CREATE POLICY outbox_events_tenant_read ON outbox_events
    FOR SELECT
    USING (
        outbox_events.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=outbox_events.tenant_id AND t.status='ACTIVE')
    );
CREATE POLICY outbox_events_tenant_insert ON outbox_events
    FOR INSERT
    WITH CHECK (outbox_events.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY outbox_events_tenant_update ON outbox_events
    FOR UPDATE
    USING (
        outbox_events.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=outbox_events.tenant_id AND t.status='ACTIVE')
    )
    WITH CHECK (
        outbox_events.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        AND EXISTS (SELECT 1 FROM tenants t WHERE t.id=outbox_events.tenant_id AND t.status='ACTIVE')
    );
CREATE POLICY outbox_events_tenant_delete ON outbox_events
    FOR DELETE
    USING (outbox_events.tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON COLUMN tenant_accounts.verified IS 'False for new accounts; pre-007 accounts were explicitly trusted.';
COMMENT ON TABLE inbound_addresses IS 'Hashed rotatable SMTP recipients; future revoked_at values provide explicit overlap.';
COMMENT ON TABLE account_verification_challenges IS 'One active random centavo amount challenge per unverified account.';
