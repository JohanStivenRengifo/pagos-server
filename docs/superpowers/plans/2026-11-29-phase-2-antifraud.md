# Phase 2 Antifraud Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development.

**Goal:** Add authentic-transfer verification, explainable fraud controls, audited manual reconciliation, and privacy-preserving cross-tenant signals.

**Spec:** `docs/specs/phase-2-antifraud.md`

## Global Constraints

- TDD with real Postgres; domain free of HTTP/SMTP/SQL.
- Tenant filters plus Phase 1 RLS.
- Money int64 centavos; timestamps UTC.
- No new dependencies without ADR; image hashing uses stdlib only.
- Conventional commits per task.

## Review Focus

- A receipt/image can never move a payment to paid without an authentic bank alert.
- Hash/perceptual reuse is detected across orders but not across tenant boundaries without consent.
- Risk explanations exactly match persisted triggered rules/weights.
- Manual reconciliation is ADMIN-only and append-only audited.
- Fraud signals remain invisible below three distinct tenants and when the feature flag is off.

---

### Task 1: Verification engine and receipt hashes

- Add migration `015_verifications.sql`, `verification_requests`, receipt exact/perceptual hashes, domain verification ports/types.
- Implement all five statuses with amount/time/name matching against authentic inbound transfers.
- Add stdlib dHash and exact SHA-256; duplicate hashes mark review reason `RECEIPT_REUSED`.
- Commit `feat: verify receipts against authentic transfers`.

### Task 2: Explainable risk scoring, partial payments, and manual reconciliation

- Add migration `016_risk_reconciliation.sql` with configurable risk rules/weights/threshold and persisted explanations.
- Partial/excess suggestions remain REVIEW.
- ADMIN-only manual assignment with required reason and audit; CASHIER denied.
- Commit `feat: add explainable fraud review and reconciliation`.

### Task 3: Opt-in cross-tenant fraud signal network

- Add migration `017_fraud_signals.sql` with tenant consent/terms, global HMAC salt, reports, threshold query, expiry, dispute/withdrawal, feature flag.
- Add `docs/legal.md` TODO requiring attorney review.
- Commit `feat: add privacy-preserving fraud signals`.

### Task 4: Phase 2 integration and verification

- Add end-to-end tests for every verifier response, reuse, scoring, roles, and 2/3 signal threshold.
- Run tests/vet/govulncheck/build/container race; fresh whole-phase review and fixes.
- Commit `test: verify phase two antifraud controls`.
