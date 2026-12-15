-- 022_onboarding_wizard.sql: guided onboarding wizard state, business profile, Bre-B key type, inbound risk.

ALTER TABLE tenants
    ADD COLUMN IF NOT EXISTS business_name text NOT NULL DEFAULT '' CHECK (char_length(business_name) <= 120),
    ADD COLUMN IF NOT EXISTS document_type text NOT NULL DEFAULT '' CHECK (document_type IN ('', 'NIT', 'CEDULA')),
    ADD COLUMN IF NOT EXISTS document_number text NOT NULL DEFAULT '' CHECK (char_length(document_number) <= 32),
    ADD COLUMN IF NOT EXISTS logo_content_type text NOT NULL DEFAULT '' CHECK (char_length(logo_content_type) <= 64),
    ADD COLUMN IF NOT EXISTS logo_data bytea,
    ADD COLUMN IF NOT EXISTS onboarding_completed_at timestamptz,
    ADD COLUMN IF NOT EXISTS inbound_risk text NOT NULL DEFAULT '' CHECK (inbound_risk IN ('', 'DKIM_BODY_MODIFIED')),
    ADD COLUMN IF NOT EXISTS inbound_address text NOT NULL DEFAULT '' CHECK (char_length(inbound_address) <= 320);

ALTER TABLE tenant_accounts
    ADD COLUMN IF NOT EXISTS breb_key_type text NOT NULL DEFAULT '' CHECK (breb_key_type IN ('', 'CELULAR', 'CEDULA', 'CORREO', 'ALIAS'));

CREATE TABLE IF NOT EXISTS onboarding_wizard (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    current_step smallint NOT NULL DEFAULT 1 CHECK (current_step BETWEEN 1 AND 5),
    provider_choice text NOT NULL DEFAULT '' CHECK (provider_choice IN ('', 'GMAIL', 'OUTLOOK', 'OTHER')),
    provider_risk_acknowledged boolean NOT NULL DEFAULT false,
    test_verification_started_at timestamptz,
    completed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE onboarding_wizard ENABLE ROW LEVEL SECURITY;
ALTER TABLE onboarding_wizard FORCE ROW LEVEL SECURITY;
CREATE POLICY onboarding_wizard_tenant_isolation ON onboarding_wizard
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Verification amounts must be unique among a tenant's pending verifications;
-- expired rows are superseded before a new challenge is inserted.
CREATE UNIQUE INDEX IF NOT EXISTS uq_active_verification_amount
    ON account_verification_challenges (tenant_id, amount_cents)
    WHERE consumed_at IS NULL AND superseded_at IS NULL;

COMMENT ON TABLE onboarding_wizard IS 'Per-tenant guided onboarding progress; current_step is the pending step to resume.';
COMMENT ON COLUMN tenants.inbound_risk IS 'Provider/body-modification risk acknowledged during onboarding (e.g. DKIM_BODY_MODIFIED).';
