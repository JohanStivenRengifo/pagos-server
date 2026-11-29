CREATE TABLE users (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    display_name text NOT NULL DEFAULT '' CHECK (char_length(display_name) <= 120),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_users_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT uq_users_tenant_email UNIQUE (tenant_id, email)
);

CREATE TABLE memberships (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text NOT NULL CHECK (role IN ('OWNER', 'ADMIN', 'CASHIER', 'VIEWER')),
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_memberships_tenant_user UNIQUE (tenant_id, user_id),
    CONSTRAINT memberships_user_tenant_fk FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name text NOT NULL DEFAULT 'api-key' CHECK (char_length(name) BETWEEN 1 AND 80),
    prefix text NOT NULL CHECK (prefix ~ '^(pag|legacy)_[0-9a-f]{8}$'),
    key_hash bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
    scopes text[] NOT NULL CHECK (
        cardinality(scopes) BETWEEN 1 AND 4
        AND scopes <@ ARRAY['intents:write', 'intents:read', 'webhooks:manage', 'admin']::text[]
    ),
    created_by_user_id uuid,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT api_keys_created_by_tenant_fk FOREIGN KEY (tenant_id, created_by_user_id)
        REFERENCES users(tenant_id, id),
    CONSTRAINT api_keys_revocation_time CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX api_keys_tenant_created_idx ON api_keys (tenant_id, created_at DESC);
CREATE INDEX api_keys_tenant_active_idx ON api_keys (tenant_id, id) WHERE revoked_at IS NULL;
CREATE INDEX memberships_tenant_role_idx ON memberships (tenant_id, role);

CREATE TABLE audit_log (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_user_id uuid,
    actor_key_id uuid,
    actor_type text NOT NULL CHECK (actor_type IN ('system', 'admin_token', 'api_key')),
    action text NOT NULL CHECK (char_length(action) BETWEEN 1 AND 80),
    target_type text NOT NULL CHECK (char_length(target_type) BETWEEN 1 AND 40),
    target_id text NOT NULL CHECK (char_length(target_id) BETWEEN 1 AND 128),
    ip text CHECK (ip IS NULL OR char_length(ip) <= 64),
    diff jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (
        jsonb_typeof(diff) = 'object' AND octet_length(diff::text) <= 4096
    ),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_log_tenant_created_idx ON audit_log (tenant_id, created_at DESC, id DESC);

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY users_tenant_isolation ON users
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY memberships_tenant_isolation ON memberships
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE api_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY api_keys_tenant_isolation ON api_keys
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Credential resolution may select exactly one hash before the tenant is known.
CREATE POLICY api_keys_credential_resolution ON api_keys
    FOR SELECT
    USING (
        CASE WHEN current_setting('app.api_key_hash', true) ~ '^[0-9a-f]{64}$'
            THEN key_hash = decode(current_setting('app.api_key_hash', true), 'hex')
            ELSE false
        END
    );

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_log_tenant_isolation ON audit_log
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC;

CREATE FUNCTION prevent_audit_log_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    -- A database superuser retains emergency maintenance access; the app role does not.
    IF TG_OP = 'TRUNCATE' AND (SELECT rolsuper FROM pg_roles WHERE rolname=current_user) THEN
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;

CREATE TRIGGER audit_log_no_update
    BEFORE UPDATE ON audit_log FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();
CREATE TRIGGER audit_log_no_delete
    BEFORE DELETE ON audit_log FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();
CREATE TRIGGER audit_log_no_truncate
    BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_audit_log_mutation();

DO $$
DECLARE
    legacy record;
BEGIN
    FOR legacy IN
        SELECT id, api_key_hash FROM tenants WHERE api_key_hash IS NOT NULL
    LOOP
        PERFORM set_config('app.tenant_id', legacy.id::text, true);
        INSERT INTO api_keys (tenant_id, name, prefix, key_hash, scopes)
        VALUES (
            legacy.id,
            'bootstrap',
            'legacy_' || substr(replace(legacy.id::text, '-', ''), 1, 8),
            legacy.api_key_hash,
            ARRAY['admin']::text[]
        );
    END LOOP;
END;
$$;

COMMENT ON COLUMN tenants.api_key_hash IS 'Deprecated legacy hash; migrated api_keys are authoritative.';
COMMENT ON TABLE audit_log IS 'Append-only tenant audit trail; UPDATE, DELETE and TRUNCATE are rejected.';
