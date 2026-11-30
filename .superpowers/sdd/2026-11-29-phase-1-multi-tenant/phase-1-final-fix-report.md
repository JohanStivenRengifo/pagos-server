# Phase 1 final-review fix report

- Date: 2026-11-29
- Branch: `phase-1-multi-tenant`
- Base: `b370526`
- Status: **PASS**. All three final-review findings are fixed and verified.
- Commit: included in the final fix commit; the exact hash is supplied in the handoff.
- Report path: `.superpowers/sdd/2026-11-29-phase-1-multi-tenant/phase-1-final-fix-report.md`
- No subagents were dispatched.
- Unrelated untracked Phase 2 and Phase 3 documents were left untouched and were not staged.

## Finding 1: migration 009 could not upgrade all outbox rows

### Root cause

Migrations run in one transaction. Earlier tenant-loop migrations leave the transaction-local `app.tenant_id` set to the last tenant. Migration 009 performed unqualified updates to `outbox_events` while `FORCE ROW LEVEL SECURITY` applied to the restricted migration owner. Rows for other tenants, including non-active tenants, stayed unchanged. Their new `dedupe_key` remained `NULL`, so `SET NOT NULL` failed with SQLSTATE `23502`.

### Fix

`internal/store/migrations/009_webhooks.sql` now:

1. Disables `FORCE ROW LEVEL SECURITY` only for the two legacy backfill statements.
2. Rewrites event types and dedupe keys for every tenant and existing outbox status.
3. Restores `FORCE ROW LEVEL SECURITY` before committing the migration.

The `ALTER TABLE` statements take an exclusive table lock, and the migration transaction restores the prior setting on rollback. No runtime connection can observe the temporary setting.

Migrations `001` through `008` were not changed. Migration `009` is unreleased on this branch and was amended as permitted. The dedicated local `pagos_test.public` schema was reset once because it contained the old migration checksum.

### Regression test

Added `internal/store/webhooks_009_upgrade_integration_test.go`:

- `TestPhaseZeroToOneMigrationBackfillsEveryOutboxRowUnderForcedRLS`
- Creates a `NOSUPERUSER NOBYPASSRLS` owner role and dedicated schema.
- Applies the complete migration sequence in one transaction.
- Seeds multiple tenants after migration 005, then assigns `ACTIVE`, `SUSPENDED`, and `DELETED` lifecycle states after migration 007.
- Seeds legacy `payment.confirmed` and `payment.late_matched` outbox rows with `PENDING`, `SENT`, and `FAILED` statuses.
- Verifies migration 008 leaves a nonempty tenant context before migration 009 runs.
- Verifies every row has the expected new type, dedupe key, and unchanged status.
- Verifies no `NULL` dedupe keys remain, `FORCE RLS` is restored, and all migration ledger entries are present.

Observed red before the fix:

```text
apply migration 009_webhooks: ERROR: column "dedupe_key" of relation "outbox_events" contains null values (SQLSTATE 23502)
```

Observed green after the fix: PASS.

## Finding 2: the runtime table owner could disable RLS and audit triggers

### Root cause

`store.New` migrated and served through the same pool. The previous runtime check only rejected direct superusers and `BYPASSRLS` roles. A non-superuser table owner still passed validation even though that owner could execute `ALTER TABLE ... NO FORCE ROW LEVEL SECURITY` and disable audit triggers.

### Fix

#### Configuration and startup

- Added required `MIGRATION_DATABASE_URL` to `internal/config/config.go` and `.env.example`.
- `DATABASE_URL` is now the runtime DML URL.
- `MIGRATION_DATABASE_URL` is the migration-owner URL.
- `cmd/server` now calls `store.MigrateAndBackfill` with the owner URL, lets that pool close, and then calls `store.NewRuntime` with the runtime URL.
- `NewRuntime` pings and validates the role but never migrates or runs the legacy backfill.
- `store.New` remains available for tests that need the old combined flow.

#### Runtime role validation

`internal/store/rls.go` now rejects a runtime role that:

- Is `SUPERUSER` or `BYPASSRLS`.
- Is `CREATEROLE` or `CREATEDB`.
- Owns any non-system application table in the database.
- Is a direct or transitive member of a role with any of those unsafe attributes.
- Is a direct or transitive member of an application table owner, including `NOINHERIT` roles that could still use `SET ROLE`.

Validation happens inside `NewRuntime`, before workers, HTTP, or SMTP listeners start. Unsafe roles have their pool closed before the error is returned.

#### Grants and documentation

Updated `README.md`, `.env.example`, and `docs/runbooks/phase-1-operations.md` with:

- Separate owner and runtime role creation SQL.
- Exact DML grants for every application table.
- `SELECT`/`INSERT` only on `audit_log`.
- No runtime access to `schema_migrations`.
- No runtime schema `CREATE` privilege.
- Startup order and pre-deployment checks.
- Fresh-database bootstrap instructions that keep traffic disabled until grants are applied.

The existing silent-worker restricted-role fixture was migrated to the same split flow instead of weakening validation.

### Regression tests

Added `internal/store/runtime_role_integration_test.go`:

- Rejects direct table ownership.
- Rejects direct and transitive table-owner membership.
- Rejects direct and transitive `CREATEROLE`/`CREATEDB` escalation.
- Migrates and backfills with a restricted owner, then serves DML through a separate restricted runtime role.
- Proves the runtime pool cannot read `schema_migrations`, so `NewRuntime` cannot be relying on migrations.
- Proves SQLSTATE `42501` for:
  - `ALTER TABLE outbox_events NO FORCE ROW LEVEL SECURITY`
  - `ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update`
  - `ALTER TABLE audit_log DISABLE TRIGGER USER`
- Verifies `FORCE RLS` and the audit trigger remain enabled after those attempts.
- Rejects the migration owner when it is accidentally supplied as the runtime role.

Extended `internal/store/rls_integration_test.go` to cover direct `CREATEROLE` and `CREATEDB` roles.

Added `cmd/server` integration tests proving:

- Production uses the owner URL for migrations and opens the runtime URL without migrations.
- An unsafe runtime role is rejected before invalid listener addresses are reached.

Observed red before the fix:

```text
ValidateRuntimeRole() error = <nil>, want application table ownership rejection
ValidateRuntimeRole() error = <nil>, want inherited CREATEROLE rejection
run() error = create migration ledger: ERROR: permission denied for schema ... (SQLSTATE 42501)
```

Observed green after the fix: PASS.

## Finding 3: endpoint backfill could miss concurrent emissions or replays

### Root cause

Endpoint creation already locked the tenant row, but direct emission, expiration-triggered emission, and replay did not consistently take that lock. Replay also copied only endpoints that existed in the previous delivery generation, so an endpoint created immediately before replay could miss the replayed event.

### Fix

`internal/store/webhooks.go` now:

- Uses the shared `lockTenant` helper for endpoint creation.
- Takes the same tenant-row lock in `enqueueWebhookEventTx`, covering direct emission and every business-transaction enqueue path.
- Takes the tenant lock at the start of `expireIntents`, before locking payment intents.
- Takes the tenant lock before replay locks the outbox event.
- Creates replay deliveries for all current active endpoints whose subscriptions match the event, not only endpoints present in the previous generation.

Taking the expiration lock before payment intents preserves the global order `tenant -> payment intents -> outbox`. Without that ordering, the new enqueue lock could invert the existing payment-intent creation lock order and cause a deadlock.

### Regression tests

Added `internal/store/webhooks_concurrency_integration_test.go`:

- `TestWebhookEndpointCreationSerializesExpirationEmission`
  - Uses two independent single-connection pools.
  - Pauses endpoint creation after its backfill but before commit using a test-only audit trigger and advisory lock.
  - Forces expiration to run concurrently.
  - Proves expiration waits on the tenant row and exactly one delivery exists afterward.
- `TestWebhookEndpointCreationSerializesReplayAndIncludesNewEndpoint`
  - Pauses a new endpoint creation before commit while replay runs.
  - Proves generation 2 contains exactly one delivery for both the original and new endpoint.
- `TestExpirationTakesTenantLockBeforeLockingPaymentIntents`
  - Holds the tenant row on another connection.
  - Proves expiration does not acquire a `RowExclusiveLock` on `payment_intents` before the tenant lock.

Observed red before the fix:

```text
operation webhook-expire-create waited on "INSERT INTO outbox_events ..." instead of the tenant row lock
generation 2 deliveries by endpoint = map[original-id:1], want original and newly created endpoint once each
expiration locked payment_intents before the tenant row, allowing an inverse lock-order deadlock
```

Observed green after the fix: PASS. The three forced concurrency tests also passed ten consecutive runs.

## Verification

PostgreSQL: local `postgres:17-alpine` test container on `127.0.0.1:55432`.

Focused store verification:

```powershell
$env:TEST_DATABASE_URL='postgres://pagos:pagos_test_only@127.0.0.1:55432/pagos_test?sslmode=disable'
go test ./internal/store -run 'TestPhaseZeroToOneMigration|TestProductionStartup|TestValidateRuntimeRole|TestWebhookEndpointCreationSerializes|TestWebhookFixesMigration|TestDeadLetterReplay|TestRequiredWebhook' -count=1 -v
```

Result: PASS.

Related startup, config, worker, and HTTP packages:

```powershell
go test ./cmd/server ./internal/config ./internal/webhook ./internal/httpapi -count=1
```

Result: PASS.

Forced concurrency repetition:

```powershell
go test ./internal/store -run 'TestExpirationTakesTenantLockBeforeLockingPaymentIntents|TestWebhookEndpointCreationSerializes' -count=10
```

Result: PASS.

Full suite:

```powershell
go test -count=1 ./...
```

Result: PASS for every package.

Full race suite:

```sh
docker run --rm \
  -e TEST_DATABASE_URL='postgres://pagos:pagos_test_only@host.docker.internal:55432/pagos_test?sslmode=disable' \
  -v "${PWD}:/src" -w /src golang:1.26 \
  sh -c 'CGO_ENABLED=1 go test -race -count=1 ./...'
```

Result: PASS for every package, with no race reports.

Static and supply-chain checks:

```text
go vet ./...          PASS
go build ./...        PASS
govulncheck ./...     No vulnerabilities found.
git diff --check      PASS
```

Migration immutability check:

```text
git diff --exit-code -- internal/store/migrations/001_init.sql ... 008_onboarding_fixes.sql
PASS
```

A query after the final suite found no leftover test roles or schemas created by this fix wave.

## Review notes

The first full-suite run after the runtime validation change found one legacy silent-worker fixture that still used the same role for migration and serving. The fixture was converted to the split owner/runtime flow. The subsequent full and race suites passed.

Self-review covered all callers of the changed store constructors, the runtime-role SQL, webhook lock ordering, replay semantics, migration transaction behavior, test cleanup, and documentation. No blocking findings remain.

## Concerns and operational notes

1. Runtime DML grants are deployment-managed rather than granted by the server. On a fresh database, start behind a firewall or in maintenance mode, let the owner apply migrations, apply the runbook grants, and only then enable traffic. On upgrades, apply grants before restarting writers.
2. Replay now includes currently active matching endpoints even if they were created after the original delivery generation. This is intentional and closes the endpoint-creation/replay race.
3. Migration 009 was amended only because it is unreleased on this branch. Any environment that recorded the old checksum must use a controlled reset or migration-ledger reconciliation; normal released deployments must continue to append migrations instead of editing them.
4. No deferred Minor findings were otherwise changed.
