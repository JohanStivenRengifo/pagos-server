-- 024_team_invitations.sql: single-use email invitations and last-OWNER protection.

CREATE TABLE IF NOT EXISTS team_invitations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    role text NOT NULL CHECK (role IN ('ADMIN', 'CASHIER', 'VIEWER')),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    invited_by_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    expires_at timestamptz NOT NULL,
    accepted_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT team_invitations_expiry CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS team_invitations_tenant_created_idx
    ON team_invitations (tenant_id, created_at DESC);
-- One outstanding invitation per email and business; creating a new one revokes the old.
CREATE UNIQUE INDEX IF NOT EXISTS team_invitations_pending_email_idx
    ON team_invitations (tenant_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

ALTER TABLE team_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE team_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY team_invitations_tenant_isolation ON team_invitations
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- Accepting happens before login: the exact token hash is the credential.
CREATE POLICY team_invitations_token_lookup ON team_invitations
    FOR SELECT
    USING (
        CASE WHEN current_setting('app.invitation_token_hash', true) ~ '^[0-9a-f]{64}$'
            THEN token_hash = decode(current_setting('app.invitation_token_hash', true), 'hex')
            ELSE false
        END
    );

REVOKE UPDATE, DELETE, TRUNCATE ON team_invitations FROM PUBLIC;

-- A business always keeps at least one OWNER. The application service checks
-- this first; the trigger is the database-level backstop.
CREATE FUNCTION prevent_last_owner_removal() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.role <> 'OWNER' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND NEW.role = 'OWNER' THEN
        RETURN NEW;
    END IF;
    -- Serialize last-OWNER checks per tenant so two concurrent demotions
    -- cannot both observe another OWNER and leave the tenant with none.
    PERFORM pg_advisory_xact_lock(hashtext('memberships_last_owner:' || OLD.tenant_id::text));
    IF (SELECT count(*) FROM memberships WHERE tenant_id = OLD.tenant_id AND role = 'OWNER') <= 1 THEN
        RAISE EXCEPTION 'the last OWNER of a business cannot be removed or demoted'
            USING ERRCODE = 'check_violation';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER memberships_last_owner_guard
    BEFORE UPDATE OF role OR DELETE ON memberships
    FOR EACH ROW EXECUTE FUNCTION prevent_last_owner_removal();

COMMENT ON TABLE team_invitations IS 'Single-use email invitations with a 72h TTL; only the token hash is stored.';
COMMENT ON FUNCTION prevent_last_owner_removal() IS 'Rejects deleting or demoting the last OWNER membership of a tenant.';
