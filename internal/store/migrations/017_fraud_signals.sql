CREATE TABLE fraud_signal_network_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    hmac_salt bytea CHECK (hmac_salt IS NULL OR octet_length(hmac_salt) = 32),
    terms_version text NOT NULL CHECK (char_length(terms_version) BETWEEN 1 AND 80),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fraud_signal_network_enabled_requires_salt CHECK (NOT enabled OR hmac_salt IS NOT NULL)
);

INSERT INTO fraud_signal_network_config (singleton, enabled, hmac_salt, terms_version)
VALUES (true, false, NULL, '2026-11-30');

REVOKE ALL ON fraud_signal_network_config FROM PUBLIC;

CREATE TABLE fraud_signal_consents (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    terms_version text NOT NULL CHECK (char_length(terms_version) BETWEEN 1 AND 80),
    accepted_at timestamptz NOT NULL DEFAULT now(),
    withdrawn_at timestamptz,
    CONSTRAINT fraud_signal_consent_withdrawal_time CHECK (withdrawn_at IS NULL OR withdrawn_at >= accepted_at)
);

ALTER TABLE fraud_signal_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud_signal_consents FORCE ROW LEVEL SECURITY;
CREATE POLICY fraud_signal_consents_tenant_isolation ON fraud_signal_consents
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY fraud_signal_consents_network_aggregate ON fraud_signal_consents
    FOR SELECT
    USING (current_user = (
        SELECT pg_catalog.pg_get_userbyid(relowner)
        FROM pg_catalog.pg_class
        WHERE oid = 'fraud_signal_consents'::regclass
    ));

CREATE TABLE fraud_signal_reports (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    verification_request_id uuid NOT NULL,
    signal_kind text NOT NULL CHECK (signal_kind IN ('PHONE', 'WHATSAPP', 'RECEIPT_HASH')),
    signal_hash bytea NOT NULL CHECK (octet_length(signal_hash) = 32),
    status text NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'EXPIRED', 'DISPUTED', 'WITHDRAWN')),
    reason text NOT NULL DEFAULT '' CHECK (
        (status IN ('ACTIVE', 'EXPIRED') AND reason = '')
        OR (status IN ('DISPUTED', 'WITHDRAWN') AND char_length(btrim(reason)) BETWEEN 1 AND 500)
    ),
    reported_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_fraud_signal_reports_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT fraud_signal_reports_verification_tenant_fk FOREIGN KEY (tenant_id, verification_request_id)
        REFERENCES verification_requests(tenant_id, id) ON DELETE CASCADE,
    CONSTRAINT fraud_signal_reports_expiry_window CHECK (
        expires_at > reported_at AND expires_at <= reported_at + interval '180 days'
    )
);

CREATE UNIQUE INDEX uq_fraud_signal_reports_active_tenant_hash
    ON fraud_signal_reports (tenant_id, signal_kind, signal_hash)
    WHERE status = 'ACTIVE';
CREATE INDEX fraud_signal_reports_network_idx
    ON fraud_signal_reports (signal_kind, signal_hash, expires_at)
    WHERE status = 'ACTIVE';
CREATE INDEX fraud_signal_reports_tenant_created_idx
    ON fraud_signal_reports (tenant_id, reported_at DESC, id DESC);

ALTER TABLE fraud_signal_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE fraud_signal_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY fraud_signal_reports_tenant_isolation ON fraud_signal_reports
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
-- The security-definer threshold function runs as the table owner. Runtime SQL
-- remains tenant-scoped, while the function returns only threshold aggregates.
CREATE POLICY fraud_signal_reports_network_aggregate ON fraud_signal_reports
    FOR SELECT
    USING (current_user = (
        SELECT pg_catalog.pg_get_userbyid(relowner)
        FROM pg_catalog.pg_class
        WHERE oid = 'fraud_signal_reports'::regclass
    ));

CREATE FUNCTION fraud_signal_threshold(
    requesting_tenant_id uuid,
    reported_kind text,
    reported_hash bytea,
    as_of timestamptz
)
RETURNS TABLE (
    reporting_tenants integer,
    first_reported_at timestamptz,
    last_reported_at timestamptz
)
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
    SELECT count(DISTINCT reports.tenant_id)::integer, min(reports.reported_at), max(reports.reported_at)
    FROM fraud_signal_reports reports
    CROSS JOIN fraud_signal_network_config config
    JOIN fraud_signal_consents reporter_consent ON reporter_consent.tenant_id = reports.tenant_id
    WHERE config.singleton
      AND config.enabled
      AND config.terms_version <> ''
      AND reports.signal_kind = reported_kind
      AND reports.signal_hash = reported_hash
      AND reports.status = 'ACTIVE'
      AND reports.expires_at > as_of
      AND reports.tenant_id <> requesting_tenant_id
      AND reporter_consent.withdrawn_at IS NULL
      AND reporter_consent.terms_version = config.terms_version
      AND EXISTS (
          SELECT 1 FROM fraud_signal_consents requester_consent
          WHERE requester_consent.tenant_id = requesting_tenant_id
            AND requester_consent.withdrawn_at IS NULL
            AND requester_consent.terms_version = config.terms_version
      )
    GROUP BY reports.signal_kind, reports.signal_hash
    HAVING count(DISTINCT reports.tenant_id) >= 3
$$;

REVOKE ALL ON FUNCTION fraud_signal_threshold(uuid, text, bytea, timestamptz) FROM PUBLIC;

-- Pin the function to the migration schema and keep temporary objects last.
DO $$
DECLARE
    schema_name text := current_schema();
BEGIN
    EXECUTE format(
        'ALTER FUNCTION %I.fraud_signal_threshold(uuid, text, bytea, timestamptz) SET search_path = pg_catalog, %I, pg_temp',
        schema_name, schema_name
    );
END
$$;

COMMENT ON TABLE fraud_signal_network_config IS 'Global opt-in flag, draft terms version, and owner-provisioned HMAC salt. Disabled by default.';
COMMENT ON COLUMN fraud_signal_network_config.hmac_salt IS 'Secret global HMAC-SHA256 key; rotation invalidates existing pseudonyms. Never expose through the API.';
COMMENT ON TABLE fraud_signal_consents IS 'Tenant acceptance and withdrawal of the current fraud signal terms.';
COMMENT ON TABLE fraud_signal_reports IS 'Tenant-scoped HMAC-SHA256 pseudonyms only. Plaintext phone, WhatsApp, receipt, and name data are never stored.';
COMMENT ON FUNCTION fraud_signal_threshold(uuid, text, bytea, timestamptz) IS 'Returns count and age only for at least three distinct other consenting tenants; never returns verdicts or reporter identities.';
