-- Task 0: harden public payment tokens.
-- Adds token_version for deterministic HMAC tokens, enables RLS/FORCE RLS,
-- removes PUBLIC grants, and provides SECURITY DEFINER functions with fixed
-- search_path, schema-qualified names, table-owner ownership, and tenant checks.

ALTER TABLE payment_intent_public_tokens
    ADD COLUMN IF NOT EXISTS token_version integer NOT NULL DEFAULT 1;

-- Legacy 018 rows were random tokens whose plaintext cannot be recalculated from
-- PUBLIC_TOKEN_KEY. Mark them as version 0 so replay/ensure never overwrites
-- their hash and the previously issued link keeps resolving until revoked/expired.
-- Guard: only on first 019 application (018 did not create ensure_public_payment_token).
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
          FROM pg_catalog.pg_proc p
          JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
         WHERE p.proname = 'ensure_public_payment_token'
           AND n.nspname = current_schema()
    ) THEN
        UPDATE payment_intent_public_tokens
           SET token_version = 0
         WHERE token_version = 1;
    END IF;
END
$$;

ALTER TABLE payment_intent_public_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_intent_public_tokens FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS payment_intent_public_tokens_tenant_isolation ON payment_intent_public_tokens;
CREATE POLICY payment_intent_public_tokens_tenant_isolation ON payment_intent_public_tokens
    FOR ALL
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- Allow the resolve function to read the specific token hash it is resolving.
-- Knowing the 32-byte token hash is the access capability for the public page.
DROP POLICY IF EXISTS payment_intent_public_tokens_resolve_lookup ON payment_intent_public_tokens;
CREATE POLICY payment_intent_public_tokens_resolve_lookup ON payment_intent_public_tokens
    FOR SELECT
    USING (
        token_hash = decode(NULLIF(current_setting('app.public_token_lookup_hash', true), ''), 'hex')
    );

REVOKE ALL ON payment_intent_public_tokens FROM PUBLIC;

DO $$
DECLARE
    schema_name text := current_schema();
    owner_name text;
BEGIN
    SELECT pg_catalog.pg_get_userbyid(c.relowner)
      INTO owner_name
      FROM pg_catalog.pg_class c
      JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relname = 'payment_intent_public_tokens'
       AND n.nspname = schema_name;

    IF owner_name IS NULL THEN
        RAISE EXCEPTION 'payment_intent_public_tokens owner not found';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_roles r
         WHERE r.rolname = owner_name
           AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'pagos_definer_owner') THEN
            EXECUTE 'CREATE ROLE pagos_definer_owner NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT';
        ELSE
            EXECUTE 'ALTER ROLE pagos_definer_owner NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT';
        END IF;
        EXECUTE format('ALTER TABLE %I.payment_intent_public_tokens OWNER TO pagos_definer_owner', schema_name);
        owner_name := 'pagos_definer_owner';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM pg_catalog.pg_roles r
         WHERE r.rolname = owner_name
           AND (r.rolsuper OR r.rolbypassrls)
    ) THEN
        RAISE EXCEPTION 'payment_intent_public_tokens owner % must not be superuser or BYPASSRLS', owner_name;
    END IF;

    EXECUTE format('GRANT USAGE ON SCHEMA %I TO %I', schema_name, owner_name);
    EXECUTE format('GRANT SELECT ON %I.payment_intents TO %I', schema_name, owner_name);
    EXECUTE format('GRANT SELECT ON %I.tenant_accounts TO %I', schema_name, owner_name);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON %I.payment_intent_public_tokens TO %I', schema_name, owner_name);

    EXECUTE format($fn$
        CREATE OR REPLACE FUNCTION %1$I.ensure_public_payment_token(
            p_intent_id uuid,
            p_token_hash bytea,
            p_expires_at timestamptz
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $body$
        DECLARE
            v_tenant_id uuid;
            v_intent_tenant_id uuid;
            v_version integer;
        BEGIN
            v_tenant_id := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
            IF v_tenant_id IS NULL THEN
                RAISE EXCEPTION 'app.tenant_id is required';
            END IF;

            SELECT pi.tenant_id
              INTO v_intent_tenant_id
              FROM %1$I.payment_intents pi
             WHERE pi.id = p_intent_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'payment intent not found';
            END IF;
            IF v_intent_tenant_id <> v_tenant_id THEN
                RAISE EXCEPTION 'payment intent tenant mismatch';
            END IF;

            INSERT INTO %1$I.payment_intent_public_tokens (
                token_hash, tenant_id, payment_intent_id, expires_at, token_version
            ) VALUES (
                p_token_hash, v_tenant_id, p_intent_id, p_expires_at, 1
            )
            ON CONFLICT (payment_intent_id) DO NOTHING
            RETURNING token_version INTO v_version;

            IF v_version IS NULL THEN
                SELECT t.token_version
                  INTO v_version
                  FROM %1$I.payment_intent_public_tokens t
                 WHERE t.payment_intent_id = p_intent_id
                   AND t.tenant_id = v_tenant_id;
            END IF;

            IF v_version IS NULL THEN
                RAISE EXCEPTION 'public payment token not found';
            END IF;
            RETURN v_version;
        END;
        $body$
    $fn$, schema_name);
    EXECUTE format('ALTER FUNCTION %I.ensure_public_payment_token(uuid, bytea, timestamptz) OWNER TO %I', schema_name, owner_name);
    EXECUTE format('ALTER FUNCTION %I.ensure_public_payment_token(uuid, bytea, timestamptz) SET search_path = pg_catalog, pg_temp', schema_name);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.ensure_public_payment_token(uuid, bytea, timestamptz) FROM PUBLIC', schema_name);

    EXECUTE format($fn$
        CREATE OR REPLACE FUNCTION %1$I.revoke_public_payment_token(
            p_intent_id uuid,
            p_token_hash bytea,
            p_expires_at timestamptz
        )
        RETURNS integer
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $body$
        DECLARE
            v_tenant_id uuid;
            v_intent_tenant_id uuid;
            v_version integer;
        BEGIN
            v_tenant_id := NULLIF(current_setting('app.tenant_id', true), '')::uuid;
            IF v_tenant_id IS NULL THEN
                RAISE EXCEPTION 'app.tenant_id is required';
            END IF;

            SELECT pi.tenant_id
              INTO v_intent_tenant_id
              FROM %1$I.payment_intents pi
             WHERE pi.id = p_intent_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'payment intent not found';
            END IF;
            IF v_intent_tenant_id <> v_tenant_id THEN
                RAISE EXCEPTION 'payment intent tenant mismatch';
            END IF;

            UPDATE %1$I.payment_intent_public_tokens t
               SET token_hash = p_token_hash,
                   token_version = t.token_version + 1,
                   created_at = now(),
                   expires_at = p_expires_at
             WHERE t.payment_intent_id = p_intent_id
               AND t.tenant_id = v_tenant_id
            RETURNING t.token_version INTO v_version;

            IF v_version IS NULL THEN
                RAISE EXCEPTION 'public payment token not found';
            END IF;
            RETURN v_version;
        END;
        $body$
    $fn$, schema_name);
    EXECUTE format('ALTER FUNCTION %I.revoke_public_payment_token(uuid, bytea, timestamptz) OWNER TO %I', schema_name, owner_name);
    EXECUTE format('ALTER FUNCTION %I.revoke_public_payment_token(uuid, bytea, timestamptz) SET search_path = pg_catalog, pg_temp', schema_name);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.revoke_public_payment_token(uuid, bytea, timestamptz) FROM PUBLIC', schema_name);

    EXECUTE format('DROP FUNCTION IF EXISTS %I.resolve_public_payment(bytea)', schema_name);
    EXECUTE format($fn$
        CREATE OR REPLACE FUNCTION %1$I.resolve_public_payment(p_token_hash bytea)
        RETURNS TABLE (
            payment_intent_id uuid,
            tenant_id uuid,
            expected_amount_cents bigint,
            status text,
            created_at timestamptz,
            expires_at timestamptz,
            grace_until timestamptz,
            paid_at timestamptz,
            review_required boolean,
            review_reason text,
            bank text,
            account_last4 text,
            account_key text
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        AS $body$
        DECLARE
            v_tenant_id uuid;
            v_intent_id uuid;
        BEGIN
            PERFORM pg_catalog.set_config('app.public_token_lookup_hash', pg_catalog.encode(p_token_hash, 'hex'), true);

            SELECT t.tenant_id, t.payment_intent_id
              INTO v_tenant_id, v_intent_id
              FROM %1$I.payment_intent_public_tokens t
             WHERE t.token_hash = p_token_hash;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            PERFORM pg_catalog.set_config('app.tenant_id', v_tenant_id::text, true);

            RETURN QUERY
            SELECT pi.id,
                   pi.tenant_id,
                   pi.expected_amount_cents,
                   pi.status,
                   pi.created_at,
                   pi.expires_at,
                   pi.grace_until,
                   pi.paid_at,
                   pi.review_required,
                   COALESCE(pi.review_reason, ''),
                   COALESCE(ta.bank, ''),
                   COALESCE(ta.acct_last4, ''),
                   COALESCE(ta.account_key, '')
              FROM %1$I.payment_intents pi
              LEFT JOIN LATERAL (
                  SELECT a.bank, a.acct_last4, a.account_key
                    FROM %1$I.tenant_accounts a
                   WHERE a.tenant_id = pi.tenant_id
                   ORDER BY a.verified DESC, a.id
                   LIMIT 1
              ) ta ON true
             WHERE pi.id = v_intent_id
               AND pi.tenant_id = v_tenant_id;
        END;
        $body$
    $fn$, schema_name);
    EXECUTE format('ALTER FUNCTION %I.resolve_public_payment(bytea) OWNER TO %I', schema_name, owner_name);
    EXECUTE format('ALTER FUNCTION %I.resolve_public_payment(bytea) SET search_path = pg_catalog, pg_temp', schema_name);
    EXECUTE format('REVOKE ALL ON FUNCTION %I.resolve_public_payment(bytea) FROM PUBLIC', schema_name);
END
$$;
