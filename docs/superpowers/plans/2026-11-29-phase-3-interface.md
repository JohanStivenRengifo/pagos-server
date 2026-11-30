# Phase 3 Server-Rendered Interface Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development.

**Goal:** Deliver a secure minimal tenant dashboard and public payment page without a frontend build.

**Spec:** `docs/specs/phase-3-interface.md`

## Global Constraints

- `html/template` + `embed`; no JS framework/build.
- Sessions HttpOnly/Secure/SameSite=Lax; CSRF on POST; strict CSP.
- Tenant/role isolation in handlers and templates; public page exposes only its intent.
- TDD with HTTP tests; conventional commits.

## Review Focus

- Public token cannot enumerate or leak payer/other-intent data.
- Every dashboard POST validates CSRF and role.
- SSE streams only the authenticated tenant and closes cleanly.
- Templates escape all tenant/bank content and preserve accessible focus/labels.

---

### Task 1: Session, CSRF, CSP, and embedded UI foundation

- Add secure session store/cookies, CSRF middleware/token helpers, CSP headers, embedded templates/static assets.
- Add login/logout and HTTP security tests.
- Commit `feat: add secure server-rendered UI foundation`.

### Task 2: Tenant dashboard and live intent/review actions

- Add dashboard, SSE intent stream, onboarding, verifier, keys/webhooks, audit views.
- Enforce role-specific actions and CSRF; test each view/action.
- Commit `feat: add tenant operations dashboard`.

### Task 3: Public payment page and accessibility

- Add random public token, `/p/{token}`, countdown/SSE status, bank/key display, explicit no-screenshot message.
- Add public isolation, escaping, mobile/focus/label tests.
- Commit `feat: add public payment status page`.

### Task 4: Phase 3 verification and final review

- Run full tests/vet/govulncheck/build/container race and fresh whole-phase review.
- Update README, `docs/runbook.md`, `docs/legal.md`, decisions and final residual-risk summary.
- Commit `test: verify phase three interface`.
