CREATE TABLE IF NOT EXISTS payment_intent_public_tokens (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    payment_intent_id uuid NOT NULL REFERENCES payment_intents(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    CONSTRAINT uq_payment_intent_public_token UNIQUE (payment_intent_id)
);

CREATE INDEX IF NOT EXISTS payment_intent_public_tokens_tenant_idx
    ON payment_intent_public_tokens (tenant_id, expires_at);

DROP FUNCTION IF EXISTS resolve_public_payment(bytea);
CREATE OR REPLACE FUNCTION resolve_public_payment(p_token_hash bytea)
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
) LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE
    v_tenant_id uuid;
    v_intent_id uuid;
BEGIN
    SELECT t.tenant_id, t.payment_intent_id
      INTO v_tenant_id, v_intent_id
    FROM payment_intent_public_tokens t
    WHERE t.token_hash = p_token_hash;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    PERFORM set_config('app.tenant_id', v_tenant_id::text, true);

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
    FROM payment_intents pi
    LEFT JOIN LATERAL (
        SELECT a.bank, a.acct_last4, a.account_key
        FROM tenant_accounts a
        WHERE a.tenant_id = pi.tenant_id
        ORDER BY a.verified DESC, a.id
        LIMIT 1
    ) ta ON true
    WHERE pi.id = v_intent_id;
END;
$$;

GRANT INSERT ON payment_intent_public_tokens TO PUBLIC;
GRANT EXECUTE ON FUNCTION resolve_public_payment(bytea) TO PUBLIC;
