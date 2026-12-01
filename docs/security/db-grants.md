# DB grants and RLS audit (Task 0, 2026-11-30)

Scope: `internal/store/migrations/*.sql` audited on branch `feat/producto-web` at Task 0. This report covers the brief-required checks: `GRANT ... TO PUBLIC`, `SECURITY DEFINER` functions without fixed `search_path`, and tables without `ENABLE ROW LEVEL SECURITY` / `FORCE ROW LEVEL SECURITY`.

## Audit queries

```sql
-- Grants to PUBLIC
SELECT grantee, table_schema, table_name, privilege_type
FROM information_schema.role_table_grants
WHERE grantee = 'PUBLIC';

SELECT n.nspname, p.proname, pg_get_function_identity_arguments(p.oid) AS args,
       has_function_privilege('PUBLIC', p.oid, 'EXECUTE') AS public_execute
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public';

-- SECURITY DEFINER without fixed search_path
SELECT n.nspname, p.proname, p.prosecdef, p.proconfig
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE p.prosecdef
  AND (p.proconfig IS NULL OR NOT EXISTS (
    SELECT 1 FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%'
  ));

-- Tables without RLS enabled/forced
SELECT n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind = 'r'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema')
  AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity)
ORDER BY c.relname;
```

## Findings

### 1) `GRANT ... TO PUBLIC` (migration source)

| Migration | Finding | Status |
|---|---|---|
| `018_public_payment_tokens.sql:70` | `GRANT INSERT ON payment_intent_public_tokens TO PUBLIC` | **Remediated by `019_public_payment_token_hardening.sql`** (`REVOKE ALL ON payment_intent_public_tokens FROM PUBLIC`) |
| `018_public_payment_tokens.sql:71` | `GRANT EXECUTE ON FUNCTION resolve_public_payment(bytea) TO PUBLIC` | **Remediated by `019_public_payment_token_hardening.sql`** (`REVOKE ALL ... FROM PUBLIC`) |

`018` remains immutable as an applied migration; `019` performs the runtime hardening.

### 2) `SECURITY DEFINER` functions

| Migration | Function | Fixed `search_path` | Owner non-superuser/no BYPASSRLS | PUBLIC execute revoked | Tenant/intent check | Status |
|---|---|---:|---:|---:|---:|---|
| `017_fraud_signals.sql` | `fraud_signal_threshold(text, bytea)` | Yes (`pg_catalog, <schema>, pg_temp`) | No explicit `ALTER FUNCTION ... OWNER TO` in migration | Yes | Uses `app.tenant_id` and consent checks | OK (owner hardening recommended) |
| `018_public_payment_tokens.sql` | `resolve_public_payment(bytea)` | No | Not pinned | No (PUBLIC) | Sets tenant from token; no app.tenant_id ownership check needed for public lookup | **Hardened by 019** |
| `019_public_payment_token_hardening.sql` | `ensure_public_payment_token(uuid, bytea, timestamptz)` | Yes (`pg_catalog, pg_temp`) | Yes (pinned to table owner; migration auto-remediates unsafe superuser/BYPASSRLS owner to `pagos_definer_owner` and fails if still unsafe) | Yes | **Yes**: verifies intent belongs to `app.tenant_id`; never overwrites existing `token_hash` (legacy `v0` preserved) | OK |
| `019_public_payment_token_hardening.sql` | `revoke_public_payment_token(uuid, bytea, timestamptz)` | Yes (`pg_catalog, pg_temp`) | Yes (pinned to table owner; same remediation/check) | Yes | **Yes**: verifies intent belongs to `app.tenant_id` | OK |
| `019_public_payment_token_hardening.sql` | `resolve_public_payment(bytea)` | Yes (`pg_catalog, pg_temp`) | Yes (pinned to table owner; same remediation/check) | Yes | Public lookup by token hash; sets `app.tenant_id` after resolving token row | OK |

All Task 0 SECURITY DEFINER functions use schema-qualified names in function bodies and fixed `search_path`.

### 3) Tables without RLS enabled/forced

| Table | RLS enabled | FORCE RLS | Assessment |
|---|---:|---:|---|
| `tenants` | No | No | Root table; not tenant-scoped by `tenant_id` row ownership. Access is controlled by application queries and privileged admin/runtime roles. Consider dedicated RLS in a future hardening pass if multi-tenant row access patterns change. |
| `fraud_signal_network_config` | No | No | Global singleton config (no `tenant_id`), revoked from PUBLIC in 017; runtime gets SELECT only. RLS not applicable by tenant row. |
| `silent_tenant_metrics` | No | No | Global detector counters, no tenant-owned rows. Access restricted by grants. |
| `retention_plans` | No | No | Global reference table, no tenant-owned rows. Access restricted by grants. |

`payment_intent_public_tokens` was missing RLS in 018 and is hardened in 019 with `ENABLE/FORCE ROW LEVEL SECURITY`, tenant isolation policy, and a narrow resolve-lookup SELECT policy scoped to the exact token hash being resolved.

## Task 0 remediation summary

- Added `019_public_payment_token_hardening.sql`.
- Added `token_version` to `payment_intent_public_tokens` for deterministic token derivation/revocation. Legacy 018 random-token rows are marked `token_version=0` on first 019 upgrade so their hashes are never overwritten.
- Enabled and forced RLS on `payment_intent_public_tokens`.
- Revoked PUBLIC table/function privileges introduced by 018.
- Added `ensure_public_payment_token` and `revoke_public_payment_token` SECURITY DEFINER functions with tenant/intent ownership checks, fixed `search_path`, schema-qualified names, and owner pinning. Migration enforces non-superuser/no-BYPASSRLS owner (auto-remediates unsafe owner to `pagos_definer_owner` where possible; fails if still unsafe).
- `ensure_public_payment_token` never overwrites an existing `token_hash`; legacy `v0` rows remain resolvable until revoked/expired.
- Hardened `resolve_public_payment` with fixed `search_path`, schema-qualified names, owner pinning, and PUBLIC execute revocation.
- Added store/http tests covering no-privilege role and runtime-role-wrong-tenant-context denial for foreign-intent token creation, and legacy v0 replay preservation.
