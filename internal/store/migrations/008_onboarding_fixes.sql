ALTER TABLE account_verification_challenges
    ADD COLUMN superseded_at timestamptz;

ALTER TABLE account_verification_challenges
    ADD CONSTRAINT account_verification_challenges_superseded_time
        CHECK (superseded_at IS NULL OR superseded_at >= created_at),
    ADD CONSTRAINT account_verification_challenges_terminal
        CHECK (consumed_at IS NULL OR superseded_at IS NULL);

DROP INDEX uq_active_account_verification_challenge;
CREATE UNIQUE INDEX uq_active_account_verification_challenge
    ON account_verification_challenges (tenant_id, account_id)
    WHERE consumed_at IS NULL AND superseded_at IS NULL;

DO $$
DECLARE
    cutoff timestamptz;
    tenant record;
BEGIN
    SELECT applied_at INTO STRICT cutoff
    FROM schema_migrations
    WHERE version = '007_tenant_onboarding';

    FOR tenant IN SELECT id FROM tenants LOOP
        PERFORM set_config('app.tenant_id', tenant.id::text, true);

        UPDATE tenant_accounts
        SET verified=true, verified_at=COALESCE(verified_at, cutoff)
        WHERE tenant_id=tenant.id AND created_at <= cutoff AND NOT verified;

        UPDATE account_verification_challenges
        SET superseded_at=clock_timestamp()
        WHERE tenant_id=tenant.id AND consumed_at IS NULL AND superseded_at IS NULL
          AND expires_at <= clock_timestamp();
    END LOOP;
END;
$$;

COMMENT ON COLUMN account_verification_challenges.superseded_at IS
    'Set when an expired challenge is replaced or superseded; excluded from the active unique index.';
