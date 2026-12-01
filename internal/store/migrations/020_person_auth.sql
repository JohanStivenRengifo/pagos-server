-- 020_person_auth.sql: person auth (OTP), persistent sessions, mail outbox.

CREATE TABLE IF NOT EXISTS otp_challenges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    email text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    code_hash bytea NOT NULL CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    request_ip text NOT NULL DEFAULT '' CHECK (char_length(request_ip) <= 64),
    CONSTRAINT otp_challenges_expiry CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS otp_challenges_email_created_idx
    ON otp_challenges (email, created_at DESC);
CREATE INDEX IF NOT EXISTS otp_challenges_expires_idx
    ON otp_challenges (expires_at);

-- Rate limit buckets for OTP issuance. Keyed by kind+value (email or ip).
CREATE TABLE IF NOT EXISTS otp_rate_limits (
    kind text NOT NULL CHECK (kind IN ('email', 'ip')),
    value text NOT NULL CHECK (char_length(value) BETWEEN 1 AND 254),
    window_start timestamptz NOT NULL,
    count integer NOT NULL DEFAULT 0 CHECK (count >= 0),
    PRIMARY KEY (kind, value, window_start)
);

CREATE INDEX IF NOT EXISTS otp_rate_limits_window_idx
    ON otp_rate_limits (window_start);

CREATE TABLE IF NOT EXISTS person_sessions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    csrf_token text NOT NULL CHECK (char_length(csrf_token) BETWEEN 32 AND 128),
    email text NOT NULL CHECK (char_length(email) BETWEEN 3 AND 254 AND email = lower(email)),
    active_tenant_id uuid REFERENCES tenants(id) ON DELETE SET NULL,
    active_user_id uuid,
    active_role text CHECK (active_role IS NULL OR active_role IN ('OWNER', 'ADMIN', 'CASHIER', 'VIEWER')),
    active_scopes text[] NOT NULL DEFAULT '{}'::text[],
    created_at timestamptz NOT NULL DEFAULT now(),
    last_activity_at timestamptz NOT NULL DEFAULT now(),
    inactivity_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text NOT NULL DEFAULT '' CHECK (char_length(revoke_reason) <= 120),
    ip text NOT NULL DEFAULT '' CHECK (char_length(ip) <= 64),
    user_agent text NOT NULL DEFAULT '' CHECK (char_length(user_agent) <= 512),
    CONSTRAINT person_sessions_expiry CHECK (absolute_expires_at > created_at AND inactivity_expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS person_sessions_email_idx
    ON person_sessions (email, created_at DESC);
CREATE INDEX IF NOT EXISTS person_sessions_active_tenant_idx
    ON person_sessions (active_tenant_id, created_at DESC) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS person_sessions_last_activity_idx
    ON person_sessions (last_activity_at) WHERE revoked_at IS NULL;

-- Simple mail outbox for non-OTP mail (retries).
CREATE TABLE IF NOT EXISTS mail_outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id uuid REFERENCES tenants(id) ON DELETE CASCADE,
    to_email text NOT NULL CHECK (char_length(to_email) BETWEEN 3 AND 254),
    subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 200),
    body_text text NOT NULL,
    body_html text NOT NULL DEFAULT '',
    status text NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'SENT', 'FAILED', 'DEAD_LETTER')),
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts integer NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_attempt_at timestamptz,
    last_error text NOT NULL DEFAULT '' CHECK (char_length(last_error) <= 512),
    created_at timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz,
    dedupe_key text NOT NULL DEFAULT '' CHECK (char_length(dedupe_key) <= 128)
);

CREATE INDEX IF NOT EXISTS mail_outbox_pending_idx
    ON mail_outbox (next_attempt_at, id) WHERE status = 'PENDING';
CREATE INDEX IF NOT EXISTS mail_outbox_tenant_idx
    ON mail_outbox (tenant_id, created_at DESC);

-- RLS: otp_challenges and otp_rate_limits are pre-auth; keep them inaccessible by default
-- through tenant RLS by not enabling tenant policies. They are accessed by runtime role
-- with direct table privileges; no tenant isolation row applies. We do NOT enable RLS here
-- to allow login flow without tenant context. mail_outbox has optional tenant_id - enable RLS
-- only if we can scope; for simplicity keep it without RLS but restrict via app role grants is not
-- our pattern. Instead enable RLS with policy allowing tenant-scoped rows and system access via no tenant?
-- Simpler: enable RLS on mail_outbox with tenant isolation for tenant rows, and allow NULL tenant rows
-- only when app.tenant_id is also null? No, that's unsafe. Better: require tenant_id NOT NULL for tenant mail;
-- allow system rows via a specific setting. But keep simple: make tenant_id NOT NULL DEFAULT-less and always set.
-- For now we'll make mail_outbox tenant-scoped when tenant_id is present; pre-auth mails can use a sentinel? No.
-- Pragmatic: mail_outbox.tenant_id nullable, RLS allows access when tenant matches OR app.mail_outbox_system = 'true'.
ALTER TABLE mail_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE mail_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY mail_outbox_tenant_isolation ON mail_outbox
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY mail_outbox_system_access ON mail_outbox
    FOR ALL
    USING (current_setting('app.mail_system', true) = 'true')
    WITH CHECK (current_setting('app.mail_system', true) = 'true');

-- person_sessions: lookup by token hash before tenant is known (like api_keys).
ALTER TABLE person_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE person_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY person_sessions_tenant_isolation ON person_sessions
    FOR ALL
    USING (active_tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (active_tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY person_sessions_token_lookup ON person_sessions
    FOR SELECT
    USING (
        CASE WHEN current_setting('app.session_token_hash', true) ~ '^[0-9a-f]{64}$'
            THEN token_hash = decode(current_setting('app.session_token_hash', true), 'hex')
            ELSE false
        END
    );
-- allow managing own sessions by email for "close all my sessions" / list; set via app.session_email
CREATE POLICY person_sessions_email_access ON person_sessions
    FOR ALL
    USING (
        current_setting('app.session_email', true) <> ''
        AND email = lower(current_setting('app.session_email', true))
    )
    WITH CHECK (
        current_setting('app.session_email', true) <> ''
        AND email = lower(current_setting('app.session_email', true))
    );

CREATE POLICY person_sessions_auth_system ON person_sessions
    FOR ALL
    USING (current_setting('app.auth_system', true) = 'true')
    WITH CHECK (current_setting('app.auth_system', true) = 'true');

-- otp tables: pre-auth, no tenant. Enable RLS and allow access only with explicit system flag.
ALTER TABLE otp_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE otp_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY otp_challenges_system_access ON otp_challenges
    FOR ALL
    USING (current_setting('app.auth_system', true) = 'true')
    WITH CHECK (current_setting('app.auth_system', true) = 'true');

ALTER TABLE otp_rate_limits ENABLE ROW LEVEL SECURITY;
ALTER TABLE otp_rate_limits FORCE ROW LEVEL SECURITY;
CREATE POLICY otp_rate_limits_system_access ON otp_rate_limits
    FOR ALL
    USING (current_setting('app.auth_system', true) = 'true')
    WITH CHECK (current_setting('app.auth_system', true) = 'true');

REVOKE UPDATE, DELETE, TRUNCATE ON otp_challenges FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON otp_rate_limits FROM PUBLIC;
REVOKE TRUNCATE ON person_sessions FROM PUBLIC;
REVOKE TRUNCATE ON mail_outbox FROM PUBLIC;

-- Auth system cross-tenant lookup for login (read-only).
CREATE POLICY users_auth_system_select ON users
    FOR SELECT
    USING (current_setting('app.auth_system', true) = 'true');
CREATE POLICY memberships_auth_system_select ON memberships
    FOR SELECT
    USING (current_setting('app.auth_system', true) = 'true');
CREATE POLICY tenants_auth_system_select ON tenants
    FOR SELECT
    USING (current_setting('app.auth_system', true) = 'true');
