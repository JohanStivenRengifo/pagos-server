-- 023_tenant_branding.sql: move the logo out of the hot tenants row.
-- Chosen as a new migration (not an edit of 022) because 022 may already be
-- applied in review/CI environments; Migrate rejects changed checksums.

CREATE TABLE IF NOT EXISTS tenant_branding (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    logo_content_type text NOT NULL DEFAULT '' CHECK (char_length(logo_content_type) <= 64),
    logo_data bytea,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO tenant_branding (tenant_id, logo_content_type, logo_data)
SELECT id, logo_content_type, logo_data
FROM tenants
WHERE logo_content_type <> '' OR logo_data IS NOT NULL
ON CONFLICT (tenant_id) DO NOTHING;

ALTER TABLE tenants
    DROP COLUMN IF EXISTS logo_content_type,
    DROP COLUMN IF EXISTS logo_data;

ALTER TABLE tenant_branding ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_branding FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_branding_tenant_isolation ON tenant_branding
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE tenant_branding IS 'Per-tenant branding (logo) kept out of the tenants row so tenant reads stay lean.';
