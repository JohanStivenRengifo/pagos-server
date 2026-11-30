CREATE TABLE tenant_api_rate_windows (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    window_start timestamptz NOT NULL,
    request_count bigint NOT NULL CHECK (request_count > 0)
);

ALTER TABLE tenant_api_rate_windows ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_api_rate_windows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_api_rate_windows_tenant_isolation ON tenant_api_rate_windows
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

COMMENT ON TABLE tenant_api_rate_windows IS 'One atomic fixed-window request counter per tenant, isolated by RLS.';
