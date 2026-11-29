# Phase 0 Reconciliation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Correct Bancolombia reconciliation for real latency/templates and complete the deferred API/security fixes without starting later phases.

**Architecture:** Core payment/tenant contracts move to `internal/domain`; mail parsing/authentication and Postgres remain adapters. Tenant policy and registered accounts drive ingestion, while a grace window keeps unique amounts reserved for late authentic payments.

**Tech Stack:** Go stdlib, existing go-smtp/go-msgauth/pgx/x-net/x-text, PostgreSQL 14+.

**Spec:** `docs/specs/phase-0-reconciliation.md`

## Global Constraints

- Branch: `phase-0-reconciliation`; baseline commit: `9afaa47`.
- TDD: real Postgres for store tests; each production change has a watched failing test.
- No new dependencies.
- Money remains integer centavos; DB timestamps UTC; `America/Bogota` only in the new parser/presentation.
- Domain packages must not import `net/http`, SMTP, or SQL drivers.
- Conventional commits per task; no merge/push.
- Later-phase features remain out of scope.

## Review Focus

- A 31-minute authentic email must late-match a 30-minute intent while its amount remains reserved during grace.
- A valid DKIM signature from an unconfigured From/DKIM domain pair must be rejected.
- A1-style comma-thousands amounts must not be parsed by the legacy Colombian normalizer.
- Authentic mail for another account/key must never reconcile.
- Outlook-modified bodies must be distinguished from invalid signatures and must never auto-confirm.

---

### Task 1: Domain contracts, tenant policy, accounts, and grace schema

**Files:**
- Create: `internal/domain/tenant.go`, `internal/domain/payment.go`, `internal/domain/ports.go`
- Modify: `internal/store/types.go`, `internal/store/tenants.go`, `internal/store/payments.go`
- Create: `internal/store/migrations/003_phase0_policy.sql`
- Test: `internal/store/payment_intents_integration_test.go`, `internal/store/migrate_integration_test.go`

**Interfaces:**
- Produces domain `Tenant`, `TenantAccount`, `MailSenderPolicy`, `ParsedTransfer`, `PaymentIntent`, `InboundMessage`, `BankMessage`, `ReviewMessage`, `IngestResult`.
- Store types become aliases to domain types for compatibility.
- `Tenant` gains `IntentTTL`, `GraceWindow`, `EmailProvider`, `MailPolicies`, and `Accounts`.
- `PaymentIntent` gains `GraceUntil`; statuses include `LATE_MATCHED`.

- [ ] **Step 1: Write failing integration tests for tenant defaults/policies/accounts and grace reservation.**
- [ ] **Step 2: Run tests and verify failure for missing fields/migration behavior.**
- [ ] **Step 3: Add domain contracts and migration 003; backfill tenant accounts from existing suffixes.** Defaults: TTL 1800 s, grace 3600 s, provider `GMAIL`, three From domains paired with the root DKIM domain.
- [ ] **Step 4: Implement policy/account loading and grace-aware expiration/allocation.** `expireIntents` only expires when `grace_until <= now`; `CreatePaymentIntent` accepts tenant default when TTL is zero.
- [ ] **Step 5: Run focused/full tests and commit `feat: add tenant policy and grace schema`.**

### Task 2: Real `recibida-llave/v1` parser and fixtures

**Files:**
- Create: `internal/mail/recibida_llave.go`, `internal/mail/recibida_llave_test.go`
- Create: `internal/mail/testdata/recibida-llave/A1.eml` through `A9.eml`
- Modify: `internal/mail/parser.go` to alias legacy `Payment` to the domain transfer type.

**Interfaces:**
- Produces `mail.NewBancolombiaRecibidaLlaveV1() domain.Parser`.
- Produces `domain.RECEIVED_TRANSFER` and `domain.IGNORED` classifications with payer, amount, last4, key, UTC occurrence time, message ID, and normalized body.

- [ ] **Step 1: Add A1–A9 synthetic HTML `.eml` fixtures and failing parser tests with literal expected values.**
- [ ] **Step 2: Run tests and verify the new parser is missing.**
- [ ] **Step 3: Implement HTML text extraction, explicit ignored-template classification, template-specific US-style amount parsing, and Bogota date/time conversion.**
- [ ] **Step 4: Run focused/full tests and commit `feat: parse Bancolombia received-key template`.**

### Task 3: Configurable DKIM policy, body-modified result, and observability

**Files:**
- Modify: `internal/mail/auth.go`, `internal/mail/auth_test.go`
- Create: `internal/observability/mail.go`, `internal/observability/mail_test.go`
- Modify: `internal/inbound/service.go`

**Interfaces:**
- Produces `mail.AuthenticatePolicy(ctx, raw, lookup, policies []domain.MailSenderPolicy)`.
- Produces `mail.ErrDKIMBodyModified` and `mail.ObservedDKIMDomains(raw)`.
- Produces atomic mail counters for accepted/rejected/body-modified by observed domain.

- [ ] **Step 1: Add failing tests for an/ayn policies, mismatched pairs, duplicate headers, and body-hash-only modification.**
- [ ] **Step 2: Run tests and verify failure.**
- [ ] **Step 3: Implement pair matching and differentiated body-hash errors; add structured logging/counters without new dependencies.**
- [ ] **Step 4: Run focused/full tests and commit `feat: add configurable mail authentication policy`.**

### Task 4: Inbound outcomes and registered-account enforcement

**Files:**
- Modify: `internal/inbound/service.go`, `internal/inbound/service_test.go`
- Modify: `internal/store/inbound.go`, `internal/store/types.go`, `internal/store/migrations/003_phase0_policy.sql`
- Test: `internal/store/inbound_integration_test.go`

**Interfaces:**
- Service persists `IGNORED`, `REJECTED_FOREIGN_ACCOUNT`, `REJECTED_AUTH`, or `DKIM_BODY_MODIFIED` without calling payment ingestion.
- Valid received transfers must match both account last4 and normalized key.

- [ ] **Step 1: Add failing service/store tests for A10, A11, ignored templates, wrong key, and Outlook body modification.**
- [ ] **Step 2: Run tests and verify failure.**
- [ ] **Step 3: Implement classification/account checks and new inbound statuses/parsed fields.**
- [ ] **Step 4: Run focused/full tests and commit `feat: enforce registered accounts and mail outcomes`.**

### Task 5: Late reconciliation and grace reservation

**Files:**
- Modify: `internal/store/inbound.go`, `internal/store/payments.go`, `internal/store/migrations/003_phase0_policy.sql`
- Test: `internal/store/inbound_integration_test.go`, `internal/store/payment_intents_integration_test.go`

**Interfaces:**
- Normal match remains `MATCHED`/`PAID` with `payment.confirmed`.
- Late match returns `LATE_MATCHED`, sets intent `LATE_MATCHED`, and writes `payment.late_matched`.

- [ ] **Step 1: Add failing 31-minute late-match and within-grace non-reuse tests.**
- [ ] **Step 2: Run tests and verify failure.**
- [ ] **Step 3: Match through `grace_until`, classify late by arrival/message date after expiry, and emit the late event transactionally.**
- [ ] **Step 4: Run focused/full tests and commit `feat: reconcile authentic late payments`.**

### Task 6: HTTP policy/onboarding, deferred fixes, and real-store integration tests

**Files:**
- Modify: `internal/httpapi/server.go`, `internal/httpapi/auth.go`, `internal/httpapi/handlers.go`, `internal/httpapi/server_test.go`
- Create: `internal/httpapi/integration_test.go`
- Modify: `internal/mail/extract.go`, `internal/mail/body.go`, `internal/mail/extract_test.go`, `internal/mail/body_test.go`
- Modify: `README.md`

**Interfaces:**
- `POST /v1/admin/tenants` accepts account key/provider/policy/TTL/grace and returns `outlook_warning`.
- `PUT /v1/admin/tenants/{id}/mail-policy` updates allowed pairs.
- `GET /v1/admin/mail-metrics` returns counters.
- All sensitive responses set `Cache-Control: no-store`; invalid UUID/domain input returns 400.

- [ ] **Step 1: Add failing unit tests for validation/cache headers/Outlook warning/policy endpoint and MIME case-insensitivity.**
- [ ] **Step 2: Add failing real-store HTTP tests covering every route.**
- [ ] **Step 3: Run tests and verify failure.**
- [ ] **Step 4: Implement handlers, typed validation errors, policy storage/update, metrics endpoint, and MIME normalization.**
- [ ] **Step 5: Run focused/full tests and commit `fix: complete phase zero API and MIME handling`.**

### Task 7: Phase verification, race container, review, and phase commit

**Files:**
- Modify: `README.md`, `docs/specs/phase-0-reconciliation.md`

- [ ] **Step 1: Run `go test -count=1 ./...`, `go vet ./...`, `govulncheck ./...`, and `go build ./...` against real Postgres.**
- [ ] **Step 2: Run `go test -race ./...` in `golang:1.26` with cgo and a Postgres test service.**
- [ ] **Step 3: Dispatch a fresh read-only reviewer for the phase diff and fix Critical/Important findings with RED→GREEN tests.**
- [ ] **Step 4: Update evidence/risks in README/spec and commit `test: verify phase zero reconciliation`.**
