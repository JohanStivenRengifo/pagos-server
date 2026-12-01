-- 021_auth_audit_actor_types.sql: allow person-auth actor types in audit_log.
ALTER TABLE audit_log DROP CONSTRAINT IF EXISTS audit_log_actor_type_check;
ALTER TABLE audit_log ADD CONSTRAINT audit_log_actor_type_check
    CHECK (actor_type IN ('system', 'admin_token', 'api_key', 'user', 'anonymous'));
