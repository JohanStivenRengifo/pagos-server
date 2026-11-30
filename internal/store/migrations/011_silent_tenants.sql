ALTER TABLE inbound_messages DROP CONSTRAINT inbound_messages_status_check;
ALTER TABLE inbound_messages ADD CONSTRAINT inbound_messages_status_check
    CHECK (status IN (
        'MATCHED', 'LATE_MATCHED', 'UNMATCHED', 'REVIEW', 'IGNORED',
        'REJECTED_FOREIGN_ACCOUNT', 'REJECTED_AUTH', 'DKIM_BODY_MODIFIED',
        'ACCOUNT_UNVERIFIED', 'ACCOUNT_VERIFIED', 'TENANT_SUSPENDED', 'PARSE_FAILED'
    ));

CREATE INDEX inbound_messages_detector_idx
    ON inbound_messages (tenant_id, received_at DESC)
    INCLUDE (status, parser_version)
    WHERE source = 'bancolombia';

CREATE TABLE tenant_silent_state (
    tenant_id uuid PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    incident_active boolean NOT NULL DEFAULT false,
    incident_number bigint NOT NULL DEFAULT 0 CHECK (incident_number >= 0),
    reason text NOT NULL DEFAULT ''
        CHECK (reason IN ('', 'SILENCE', 'PARSE_FAILURE_RATE')),
    incident_started_at timestamptz,
    recovered_at timestamptz,
    last_evaluated_at timestamptz NOT NULL DEFAULT now(),
    last_parsed_at timestamptz,
    parse_attempts integer NOT NULL DEFAULT 0 CHECK (parse_attempts >= 0),
    parse_failures integer NOT NULL DEFAULT 0 CHECK (parse_failures >= 0 AND parse_failures <= parse_attempts),
    evaluations bigint NOT NULL DEFAULT 0 CHECK (evaluations >= 0),
    CONSTRAINT tenant_silent_state_incident_check CHECK (
        (incident_active AND incident_number > 0
            AND reason IN ('SILENCE', 'PARSE_FAILURE_RATE')
            AND incident_started_at IS NOT NULL AND recovered_at IS NULL)
        OR
        (NOT incident_active AND reason = ''
            AND ((incident_number = 0 AND incident_started_at IS NULL AND recovered_at IS NULL)
                OR (incident_number > 0 AND incident_started_at IS NOT NULL AND recovered_at IS NOT NULL)))
    )
);

CREATE INDEX tenant_silent_state_active_idx ON tenant_silent_state (tenant_id) WHERE incident_active;

ALTER TABLE tenant_silent_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_silent_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_silent_state_tenant_isolation ON tenant_silent_state
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Global operational counters contain no tenant rows and are updated in the
-- same transaction as each tenant-scoped state transition.
CREATE TABLE silent_tenant_metrics (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    evaluations bigint NOT NULL DEFAULT 0 CHECK (evaluations >= 0),
    incidents_opened bigint NOT NULL DEFAULT 0 CHECK (incidents_opened >= 0),
    recoveries bigint NOT NULL DEFAULT 0 CHECK (recoveries >= 0),
    silent_tenants bigint NOT NULL DEFAULT 0 CHECK (silent_tenants >= 0),
    last_evaluated_at timestamptz
);

INSERT INTO silent_tenant_metrics (singleton) VALUES (true);

COMMENT ON TABLE tenant_silent_state IS 'Persisted per-tenant silent incident state; tenant-scoped through RLS.';
COMMENT ON TABLE silent_tenant_metrics IS 'Global detector counters; contains no tenant-owned records.';
