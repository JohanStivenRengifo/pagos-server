# Phase 1 Multi-Tenant Operable Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Add the production multi-tenant control plane and operational safeguards while preserving Phase 0 reconciliation.

**Architecture:** Domain ports define identity, tenant, audit, webhook, retention, and quota contracts. PostgreSQL adapters enforce tenant filters plus RLS; HTTP/SMTP/webhook adapters remain outside the domain.

**Tech Stack:** Existing Go/Postgres/stdlib dependencies only.

**Spec:** `docs/specs/phase-1-multi-tenant.md`

## Global Constraints

- Branch `phase-1-multi-tenant`; base `cd4f731`.
- TDD with real PostgreSQL; conventional commits per task.
- No new dependency without an ADR.
- Domain imports no HTTP/SMTP/SQL.
- Tenant filters plus RLS with `SET LOCAL app.tenant_id`.
- App role without `BYPASSRLS`; cross-tenant RLS test mandatory.
- UTC DB timestamps; money int64 centavos.
- Phase acceptance requires tests, vet, govulncheck, build, and container race.

## Review Focus

- A query missing `tenant_id` still cannot cross RLS boundaries.
- API-key rotation never leaves zero valid keys and revocation is immediate.
- Suspended tenants cannot reconcile through SMTP or use the API.
- A replayed webhook is rejected by timestamp/signature and delivery is idempotent.
- Encryption-key rotation and purge never expose or partially delete raw mail.

---

### Task 1: RLS foundation and tenant-scoped store transactions

**Files:** migrations `004_rls_identity.sql` and `005_tenant_inbound_dedupe.sql`, `internal/store/rls.go`, tenant-owned repositories/tests, test role setup.
**Interfaces:** `withTenantTx(ctx, tenantID, fn)`; every tenant-owned read/write sets `app.tenant_id` locally and keeps explicit filters.
- [ ] Write failing cross-tenant RLS tests using a dedicated non-BYPASSRLS role.
- [ ] Implement RLS policies on `tenant_accounts`, `payment_intents`, `inbound_messages`, `gmail_confirmations`, `outbox_events` and new tenant-owned tables.
- [ ] Refactor store methods to transactions with `SET LOCAL`; keep global credential lookups controlled.
- [ ] Run tests and commit `feat: enforce tenant row level security`.

### Task 2: Users, memberships, API keys, scopes, rotation, and audit

**Files:** migration `006_identity_keys_audit.sql`, domain identity ports/types, store identity adapter, HTTP admin/key endpoints/tests, ADR.
**Interfaces:** `domain.User`, `Membership`, `APIKey`, `Scope`, `AuditEntry`; key resolution returns tenant, scopes, key ID; append-only audit port.
- [ ] Write failing tests for roles/scopes, two-key rotation overlap, immediate revocation, last_used_at, and audit immutability.
- [ ] Implement 256-bit key secrets with visible prefix and SHA-256 storage; migrate legacy tenant key.
- [ ] Implement user/membership management and key endpoints with admin/scope authorization.
- [ ] Add append-only audit triggers/privileges and audit writes for key/account/tenant changes.
- [ ] Run tests and commit `feat: add tenant identity and API key management`.

### Task 3: Tenant state, verified accounts, and onboarding rotation

**Files:** migration `007_tenant_onboarding.sql`, domain onboarding ports, store/service/HTTP/SMTP changes/tests.
**Interfaces:** tenant `ACTIVE|SUSPENDED|DELETED`, plan/quotas; account `verified`; inbound address rotation; verification challenge amount.
- [ ] Write failing tests for suspension API 403/SMTP TENANT_SUSPENDED, unverified-account rejection, address rotation, and end-to-end Gmail + transfer verification.
- [ ] Implement status/quota columns and verified accounts; new accounts start unverified, migrated accounts are explicitly trusted.
- [ ] Implement random verification amount challenge, authenticated A1 match marks account verified, and only verified accounts reconcile.
- [ ] Implement inbound-address rotation with old/new overlap policy and audit.
- [ ] Run tests and commit `feat: add verified tenant onboarding and suspension`.

### Task 4: Signed webhook delivery with retries and replay

**Files:** migrations `009_webhooks.sql` and `010_webhook_fixes.sql`, domain webhook ports, store outbox adapter, worker/delivery adapter, HTTP management/tests.
**Interfaces:** webhook endpoint/secret, event envelope `event_id`, HMAC-SHA256 timestamp signature, retry policy, dead-letter and manual replay.
- [ ] Write failing receiver tests for signature/timestamp/replay, retry/backoff/jitter, dead-letter, manual replay, and idempotent event IDs.
- [ ] Rename/emit required event types transactionally: `payment_intent.matched`, `.late_matched`, `.expired`, `payment_intent.review_required`, `inbound.rejected`, `tenant.silent`.
- [ ] Implement bounded worker, exponential backoff with jitter, attempt/dead-letter state, and paused suspended tenants.
- [ ] Implement authenticated webhook management/replay endpoints and audit.
- [ ] Run tests and commit `feat: deliver signed tenant webhooks`.

### Task 5: Silent-tenant detector

**Files:** `internal/store/migrations/011_silent_tenants.sql`, domain detector port, store metrics adapter, scheduler/job, HTTP metrics/tests.
**Interfaces:** configurable silence hours and parse-failure threshold; emits `tenant.silent` once per incident with metric.
- [ ] Write failing tests for historical tenant silence, parse-failure rate, recovery/reset, and duplicate suppression.
- [ ] Implement bounded detector job over parsed inbound activity and outbox emission.
- [ ] Expose operational metrics and document thresholds.
- [ ] Run tests and commit `feat: detect silent tenants`.

### Task 6: Encrypted raw-mail retention and payer deletion

**Files:** ADR, migration `012_retention.sql`, domain cipher/retention ports, AES-GCM adapter, purge/deletion jobs, HTTP endpoint/tests.
**Interfaces:** 32-byte env key + key version, AES-256-GCM encrypt/decrypt, configurable TTL default 30 days, idempotent purge, payer-data deletion.
- [ ] Write failing tests for round-trip encryption, key-version rotation, TTL purge/idempotency, and payer deletion/anonymization.
- [ ] Implement ciphertext columns and adapter; never log/return plaintext outside authorized detail paths.
- [ ] Implement purge job and tenant-scoped payer deletion endpoint with audit.
- [ ] Update config/docs and commit `feat: encrypt and purge retained inbound mail`.

### Task 7: API rate limits and tenant quotas

**Files:** domain quota ports, store counters, HTTP middleware/tests.
**Interfaces:** standard `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`; per-tenant configurable quotas.
- [ ] Write failing tests for limit headers, 429, per-tenant isolation, reset, and quota exhaustion.
- [ ] Implement bounded in-process/DB-backed limiter and apply to authenticated API routes.
- [ ] Run tests and commit `feat: add tenant API rate limits`.

### Task 8: Phase 1 integration and verification

- [ ] Add one real-store onboarding→signed A1→verified account→intent→webhook outbox integration test.
- [ ] Run full tests, vet, govulncheck, build, and `golang:1.26` cgo race.
- [ ] Obtain fresh whole-phase review and fix Critical/Important findings with RED→GREEN tests.
- [ ] Update README/runbook and commit `test: verify phase one multi-tenant operations`.
