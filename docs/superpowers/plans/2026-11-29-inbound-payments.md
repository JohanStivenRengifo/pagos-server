# Inbound Payments Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a Go `/v1` API and SMTP ingress that authenticates forwarded Bancolombia emails, confirms matching payment intents transactionally, and quarantines uncertain messages.

**Architecture:** A standard-library HTTP server exposes tenant-scoped APIs. A `go-smtp` server accepts only secret per-tenant recipients, extracts and DKIM-authenticates the original message inside Gmail forwards, then uses a versioned parser and a Postgres transaction for dedupe, matching, and outbox creation.

**Tech Stack:** Go 1.25+, PostgreSQL 14+, pgx v5.13.0, go-smtp v0.26.0, go-msgauth v0.7.1, `golang.org/x/net/html`.

**Spec:** `docs/superpowers/specs/2026-11-29-inbound-payments-design.md`

## Global Constraints

- Module name: `pagos`; HTTP prefix: `/v1`.
- SMTP defaults: `:25`, domain `in.tudominio.co`, one recipient, 1 MiB per message.
- Trusted bank domain: exactly `notificacionesbancolombia.com`; trusted bank sender: exactly `alertasynotificaciones@notificacionesbancolombia.com`.
- Bank DKIM must sign `from`, `to`, `date`, and `message-id`; SPF is not used.
- Money is stored as integer COP centavos in `BIGINT`; no floating point.
- Pending amount uniqueness is enforced by a partial Postgres unique index, not only application checks.
- Expired pending intents move to `EXPIRED` lazily before allocation/matching/reads, releasing their amount.
- `POST /v1/payment-intents` requires an `Idempotency-Key`; identical retries return the original intent and changed parameters conflict.
- Unknown content fails closed to `REVIEW`; it never confirms a payment.
- API keys and inbound tokens are returned once and stored only as SHA-256 hashes.
- No public review-approval endpoint, UI, WhatsApp client, or outbox dispatcher in this scope.
- The workspace is not a Git repository; do not initialize Git or create commits.
- Every task ends with `gofmt`, its focused tests, and `go test ./...`.

## Review Focus

- Gmail wraps the original as `message/rfc822` or an inline forwarded block: Task 2 verifies the nested original, never the wrapper.
- A valid bank DKIM signature omits `to`, `date`, or `message-id` from `h=`: Task 2 rejects it for automatic confirmation.
- An ambiguous amount such as `$1,234` or an unrecognized HTML template: Task 3 returns a parse error and Task 5 records `REVIEW`.
- Concurrent duplicate delivery races with matching/outbox insertion: Task 4's integration test proves one inbound row, one paid intent, and one outbox event.
- A tenant guesses another tenant's ID or presents an invalid API key: Task 6 returns `401`/`404` without leaking the other tenant's data or secrets.

---

### Task 1: Foundation, configuration, and Postgres schema

**Files:**
- Create: `go.mod`, `go.sum`
- Create: `internal/config/config.go`, `internal/config/config_test.go`
- Create: `internal/store/store.go`, `internal/store/migrate.go`
- Create: `internal/store/migrations/001_init.sql`
- Test: `internal/store/migrate_integration_test.go`

**Interfaces:**
- Produces: `config.Config`, `config.Load() (Config, error)`.
- Produces: `store.New(ctx context.Context, databaseURL string) (*store.Store, error)`, `(*store.Store).Close()`, `store.Migrate(ctx context.Context, pool *pgxpool.Pool) error`.

- [ ] **Step 1: Write failing configuration and migration tests**

`config_test.go` asserts missing `DATABASE_URL` or `ADMIN_TOKEN` fails, `ADMIN_TOKEN` shorter than 32 bytes fails, and defaults are `HTTP_ADDR=:8080`, `SMTP_ADDR=:25`, `SMTP_DOMAIN=in.tudominio.co`.

`migrate_integration_test.go` skips unless `TEST_DATABASE_URL` is set, runs `Migrate` twice, and asserts the second run is a no-op. A schema subtest inserts two pending intents for one tenant with the same amount and asserts the second insert violates `uq_pending_amount`; the same amount for another tenant succeeds.

- [ ] **Step 2: Run tests and verify they fail**

Run: `go test ./internal/config ./internal/store -run 'TestLoad|TestMigrate' -v`
Expected: FAIL because packages/functions do not exist.

- [ ] **Step 3: Add pinned dependencies and implement configuration/store bootstrap**

Run `go get github.com/emersion/go-smtp@v0.26.0 github.com/emersion/go-msgauth@v0.7.1 github.com/jackc/pgx/v5@v5.13.0 golang.org/x/net/html` after reviewing the dependency change with the supply-chain-security skill. Use `pgxpool`, a five-second connect timeout, and embedded migrations.

- [ ] **Step 4: Create the schema**

Create `tenants`, `payment_intents`, `inbound_messages`, `gmail_confirmations`, `outbox_events`, and `schema_migrations` exactly as described in the spec. Store only the inbound token hash/domain, not the full address. Add checks for positive amounts, four-digit account suffixes, valid states, `expires_at > created_at`, the partial pending-amount index, unique `(tenant_id, idempotency_key)`, unique `(source, message_id)`, unique `(source, body_hash)`, and unique `(payment_intent_id, type)`. Serialize migrations with a transaction-scoped Postgres advisory lock and store a checksum per version.

- [ ] **Step 5: Run focused and full tests**

Run: `go test ./internal/config ./internal/store -run 'TestLoad|TestMigrate' -v`
Run: `go test ./...`
Expected: PASS; the integration schema test passes when `TEST_DATABASE_URL` points to an empty dedicated database.

---

### Task 2: Original-message extraction and DKIM authentication

**Files:**
- Create: `internal/mail/auth.go`, `internal/mail/extract.go`
- Create: `internal/mail/auth_test.go`, `internal/mail/extract_test.go`
- Create: `internal/testutil/dkim.go`

**Interfaces:**
- Produces: `mail.LookupTXT func(domain string) ([]string, error)`.
- Produces: `mail.AuthenticatedMessage` with `Raw []byte`, `Message *mail.Message`, `Domain string`, and `SignedHeaders []string`.
- Produces: `mail.Authenticate(raw []byte, lookup LookupTXT, trustedDomain, expectedFrom string) (*AuthenticatedMessage, error)`.
- Produces: `mail.ExtractOriginals(raw []byte) ([][]byte, error)`.
- Produces: `mail.AuthenticateGmailConfirmation(raw []byte, lookup LookupTXT) (*mail.Message, error)`.

- [ ] **Step 1: Write failing DKIM tests with a deterministic DNS stub**

`internal/testutil/dkim.go` generates an RSA-2048 signer and returns a signed RFC 5322 message plus a `LookupTXT` function serving its public key. Tests assert:
- A correctly signed bank message with all required headers authenticates.
- A valid signature from another domain is rejected.
- A signature without `to`, `date`, or `message-id` in `h=` is rejected.
- Changing one body byte or the signed `To` value is rejected.
- More than three DKIM signatures is rejected even if one is valid.

- [ ] **Step 2: Write failing extraction tests**

Tests cover a direct original, a `message/rfc822` attachment, and an inline `---------- Forwarded message ---------` block. The attached original authenticates while the Gmail wrapper's own `From`/`To` are ignored. A modified attached body does not authenticate.

- [ ] **Step 3: Run tests and verify they fail**

Run: `go test ./internal/mail -run 'TestAuthenticate|TestExtract' -v`
Expected: FAIL because functions do not exist.

- [ ] **Step 4: Implement bounded extraction and strict verification**

Try the direct bytes first, then at most three nested originals no larger than 1 MiB. Use `dkim.VerifyWithOptions` with `MaxVerifications: 3`. Require `v.Err == nil`, an exact trusted domain, the exact expected sender, and all required signed headers. Reject any top-level verification error. Gmail confirmation authentication requires DKIM `gmail.com`, signed required headers, exact sender `forwarding-noreply@google.com`, and subject containing `Gmail Forwarding Confirmation`.

- [ ] **Step 5: Run focused and full tests**

Run: `go test ./internal/mail -run 'TestAuthenticate|TestExtract' -v`
Run: `go test ./...`
Expected: PASS.

---

### Task 3: Versioned Bancolombia parser and body normalization

**Files:**
- Create: `internal/mail/parser.go`, `internal/mail/body.go`
- Create: `internal/mail/parser_test.go`, `internal/mail/body_test.go`

**Interfaces:**
- Produces: `mail.Payment{AmountCents int64, AccountSuffix string, Date time.Time, MessageID string, NormalizedBody []byte}`.
- Produces: `mail.Parser` with `Parse(*mail.Message) (Payment, error)`.
- Produces: `mail.NewBancolombiaV1() Parser`.
- Produces: `mail.NormalizeBody(msg *mail.Message) ([]byte, error)`.

- [ ] **Step 1: Write failing parser tests**

Table tests assert:
- `Monto: $ 1.234.567,89` and `Valor: 1234567.89` both produce `123456789` centavos.
- `Cuenta destino: 4321` and a longer account ending in `4321` produce suffix `4321`.
- Missing/ambiguous amount, missing account, multiple conflicting labeled values, malformed `Date`, and missing `Message-ID` return errors.
- Equivalent CRLF/LF and repeated whitespace produce the same normalized-body hash.

- [ ] **Step 2: Write failing MIME body tests**

Tests assert `text/plain` is preferred, quoted-printable is decoded, HTML is converted to text, script/style content is ignored, and unsupported or empty bodies return an error.

- [ ] **Step 3: Run tests and verify they fail**

Run: `go test ./internal/mail -run 'TestBancolombia|TestNormalize|TestBody' -v`
Expected: FAIL because functions do not exist.

- [ ] **Step 4: Implement `bancolombia/1` conservatively**

Parse labeled amount and destination-account fields from normalized text. Parse money with integer arithmetic; never guess an ambiguous separator convention. Use `net/mail` for `Date` and `Message-ID`. Convert HTML with `golang.org/x/net/html`. Return the normalized body bytes for SHA-256 dedupe.

- [ ] **Step 5: Run focused and full tests**

Run: `go test ./internal/mail -run 'TestBancolombia|TestNormalize|TestBody' -v`
Run: `go test ./...`
Expected: PASS.

---

### Task 4: Tenant repository, unique intents, transactional ingest, and outbox

**Files:**
- Create: `internal/store/types.go`, `internal/store/tenants.go`, `internal/store/payments.go`, `internal/store/inbound.go`
- Test: `internal/store/payments_integration_test.go`, `internal/store/inbound_integration_test.go`

**Interfaces:**
- Produces: `store.Tenant`, `store.NewTenant`, `store.CreatedTenant`, `store.PaymentIntent`, `store.BankMessage`, `store.ReviewMessage`, `store.InboundMessage`, `store.IngestResult`.
- Produces: `(*store.Store).CreateTenant(ctx, NewTenant) (CreatedTenant, error)`.
- Produces: `(*store.Store).TenantByInboundAddress(ctx, address string) (Tenant, bool, error)`.
- Produces: `(*store.Store).TenantByAPIKey(ctx, key string) (Tenant, bool, error)`.
- Produces: `(*store.Store).CreatePaymentIntent(ctx, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (PaymentIntent, error)`, `store.ErrNoUniqueAmount`, and `store.ErrIdempotencyConflict`.
- Produces: `(*store.Store).ExpireTenantIntents(ctx, tenantID string, now time.Time) error`.
- Produces: `(*store.Store).IngestBankMessage(ctx, BankMessage) (IngestResult, error)`.
- Produces: `(*store.Store).RecordReview(ctx, ReviewMessage) error`.
- Produces: `(*store.Store).SaveGmailConfirmation(ctx, tenantID, code string, receivedAt time.Time) error` and `LatestGmailConfirmation(ctx, tenantID string, now time.Time) (string, bool, error)`.

- [ ] **Step 1: Write failing tenant and payment integration tests**

Tests assert inbound tokens and API keys are unique, plaintext secrets/full inbound addresses are not stored, a created key resolves to its tenant, and a wrong key does not. For base `100000`, the first intent gets `100001`; a second gets `100002`. The same idempotency key and parameters return the first intent; changed parameters return `store.ErrIdempotencyConflict`. After an intent expires, allocation can reuse its amount. Pre-populate `base+1` through `base+99` as unexpired pending intents and assert creation returns `store.ErrNoUniqueAmount` without inserting another row.

- [ ] **Step 2: Write failing ingest integration tests**

Tests assert a matching signed-message input changes the intent to `PAID` and creates one `payment.confirmed` outbox row in the same transaction. No match yields `UNMATCHED`; stale dates yield `UNMATCHED`; duplicate `Message-ID` and duplicate normalized body each yield `Duplicate: true` without another event. Two concurrent deliveries of the same message produce one row/event.

- [ ] **Step 3: Run tests and verify they fail**

Run: `go test ./internal/store -run 'TestTenant|TestCreatePayment|TestIngest' -v`
Expected: FAIL because methods do not exist.

- [ ] **Step 4: Implement repositories and amount allocation**

Generate 128-bit random inbound/API tokens, store SHA-256 hashes plus the non-secret inbound domain, and canonicalize emails. Validate idempotency keys, positive amounts, and TTL. In one transaction, expire the tenant's overdue pending intents, return an existing idempotent intent only when its request hash matches, then try candidates `base+1` through `base+99`, retrying only a `uq_pending_amount` unique violation.

- [ ] **Step 5: Implement atomic ingest**

Insert the inbound row with `ON CONFLICT DO NOTHING`; if it was not inserted, return the existing result as a duplicate. For a new row, first expire overdue pending intents for the tenant, then lock the unique pending intent matching tenant, amount, `created_at <= message date <= expires_at`, and `expires_at > now`. Update it to `PAID`, insert the unique outbox event with payload `{"payment_intent_id":"...","amount_cents":123,"paid_at":"RFC3339"}`, and mark the inbound row `MATCHED` in one transaction. No candidate produces `UNMATCHED`. Review records use the same dedupe constraints. Gmail codes expire after 15 minutes.

- [ ] **Step 6: Run focused, race, and full tests**

Run: `go test ./internal/store -run 'TestTenant|TestCreatePayment|TestIngest' -v`
Run: `go test -race ./internal/store -run 'TestIngest'`
Run: `go test ./...`
Expected: PASS against a dedicated Postgres test database.

---

### Task 5: Inbound domain service and non-relaying SMTP backend

**Files:**
- Create: `internal/inbound/service.go`, `internal/inbound/backend.go`
- Create: `internal/inbound/service_test.go`, `internal/inbound/backend_test.go`

**Interfaces:**
- Produces: `inbound.Repository` implemented by `*store.Store`.
- Produces: `inbound.NewService(repo Repository, lookup mail.LookupTXT) *Service`.
- Produces: `(*Service).Ingest(ctx context.Context, tenantID string, raw []byte) error`.
- Produces: `inbound.Backend`, `inbound.NewBackend(resolver TenantResolver, sink TransferSink) *Backend` implementing `smtp.Backend`.
- Consumes: `smtp.Session` methods `Mail`, `Rcpt`, `Data`, `Reset`, and `Logout`.

- [ ] **Step 1: Write failing service tests**

Using signed fixtures and a fake repository, assert automatic ingest only when DKIM, exact sender, signed original `To`, registered tenant email, account suffix, amount, and date all pass. Assert wrong tenant email, unsigned `To`, wrong suffix, modified body, unknown parser, and stale mail call `RecordReview` and never `IngestBankMessage`. A signed Gmail confirmation saves its extracted code for the resolved tenant; a forged Gmail sender does not.

- [ ] **Step 2: Write failing SMTP backend tests**

Assert unknown RCPT returns SMTP `550`, known RCPT proceeds, `Reset` clears tenant state, messages over 1 MiB return `552`, and a repository failure returns temporary `451`. Assert content-validation failures are acknowledged only after being persisted for review.

- [ ] **Step 3: Run tests and verify they fail**

Run: `go test ./internal/inbound -v`
Expected: FAIL because packages/functions do not exist.

- [ ] **Step 4: Implement the service**

Resolve the tenant, authenticate the bank original, parse it, require exactly one original `To` address equal to the registered email, and pass validated data to the repository. On any authentication/validation/parser failure, try Gmail confirmation authentication; extract a standalone 6–12 digit code from its normalized text, otherwise record a reason-coded review without secrets. Distinguish temporary repository errors from accepted content failures.

- [ ] **Step 5: Implement the SMTP backend**

Reject unknown recipients case-insensitively, keep tenant state only for the current transaction, read at most `1<<20 + 1` bytes, and never implement outgoing relay or AUTH. Return `451` for temporary storage errors and `550` for unknown recipients.

- [ ] **Step 6: Run focused and full tests**

Run: `go test ./internal/inbound -v`
Run: `go test ./...`
Expected: PASS.

---

### Task 6: Authenticated `/v1` HTTP API

**Files:**
- Create: `internal/httpapi/server.go`, `internal/httpapi/auth.go`, `internal/httpapi/handlers.go`
- Create: `internal/httpapi/server_test.go`, `internal/httpapi/auth_test.go`

**Interfaces:**
- Produces: `httpapi.New(store APIStore, adminToken string) http.Handler`.
- Consumes: `APIStore` methods from Tasks 4 and 5 plus `Ping(ctx) error`, `ListPaymentIntents(ctx, tenantID string, limit, offset int) ([]store.PaymentIntent, error)`, `GetPaymentIntent(ctx, tenantID, id string) (store.PaymentIntent, bool, error)`, `ListInboundMessages(ctx, tenantID, status string, limit, offset int) ([]store.InboundMessage, error)`, and `GetInboundMessage(ctx, tenantID, id string) (store.InboundMessage, bool, error)`.
- Routes: `GET /v1/health`, `POST /v1/admin/tenants`, `POST /v1/payment-intents`, `GET /v1/payment-intents`, `GET /v1/payment-intents/{id}`, `GET /v1/inbound-messages`, `GET /v1/inbound-messages/{id}`, `GET /v1/gmail-confirmation`.

- [ ] **Step 1: Write failing handler and authorization tests**

Tests assert:
- Missing/invalid tenant credentials return `401`; missing/invalid admin token returns `401`.
- Admin creation returns `201` and includes inbound address/API key exactly once.
- Intent creation requires a 1–128 character `Idempotency-Key`, returns `201`, validates positive centavos and TTL, returns the original intent on identical retries, and maps exhaustion or idempotency mismatch to `409`.
- Tenant A cannot read Tenant B's intent/message by ID (`404`).
- Gmail confirmation is tenant-scoped and returns `404` when absent/expired.
- Health returns `503` when Postgres ping fails.
- JSON bodies over 16 KiB and malformed input return `400`.

- [ ] **Step 2: Run tests and verify they fail**

Run: `go test ./internal/httpapi -v`
Expected: FAIL because package/functions do not exist.

- [ ] **Step 3: Implement routing, middleware, and handlers**

Use Go 1.22+ `http.ServeMux` method/path patterns. Compare admin tokens in constant time; resolve bearer API keys by hash. Derive tenant identity only from authenticated credentials and include `tenant_id` in every query. Require and validate `Idempotency-Key` on intent creation and expire overdue intents before list/get/allocation operations. Limit request bodies, reject unknown JSON fields, set JSON content types, and use generic errors that do not reveal account/token data.

- [ ] **Step 4: Add repository list/get methods**

Payment and inbound list methods accept tenant ID plus bounded limit/offset and optional inbound status. Get methods require both tenant ID and record ID. Inbound detail includes review evidence and raw original only for the owning tenant.

- [ ] **Step 5: Run focused and full tests**

Run: `go test ./internal/httpapi -v`
Run: `go test ./...`
Expected: PASS.

---

### Task 7: Executable server, operational documentation, and final verification

**Files:**
- Create: `cmd/server/main.go`
- Create: `.env.example`, `README.md`
- Modify: `internal/config/config.go` only if Task 1's tests expose missing operational settings.

**Interfaces:**
- Produces: executable `pagos-server` from `go build -o bin/pagos-server ./cmd/server`.

- [ ] **Step 1: Write a startup/shutdown test or extractable run function**

Create `run(ctx context.Context, cfg config.Config) error` and test that canceled context returns cleanly. Keep listener construction testable without binding privileged ports in unit tests.

- [ ] **Step 2: Run the test and verify it fails**

Run: `go test ./cmd/server -v`
Expected: FAIL because `run` does not exist.

- [ ] **Step 3: Implement process startup and graceful shutdown**

Open Postgres, run migrations, construct repositories/services/handlers, and start HTTP/SMTP concurrently. Configure SMTP domain, `:25`, one recipient, 1 MiB, and 30-second read/write timeouts. On SIGINT/SIGTERM, stop accepting work and allow five seconds for graceful HTTP/SMTP shutdown, then close the pool.

- [ ] **Step 4: Document setup and security boundaries**

`.env.example` contains `DATABASE_URL`, `ADMIN_TOKEN`, `HTTP_ADDR`, `SMTP_ADDR`, and `SMTP_DOMAIN` with safe placeholders. `README.md` covers local build/run, Postgres migration-on-start, idempotent tenant/intent creation, Gmail filter/forwarding setup, confirmation-code retrieval, MX/PTR/firewall requirements, lazy expiration, manual-review behavior, absence of automatic email deletion, and the need for a real redacted Bancolombia sample plus a retention policy before production.

- [ ] **Step 5: Run final verification**

Run:
```powershell
gofmt -w .
go test ./...
go vet ./...
go build -o bin/pagos-server ./cmd/server
```
With `TEST_DATABASE_URL` set to an empty dedicated Postgres database, also run:
```powershell
go test -race ./internal/store ./internal/inbound ./internal/httpapi
```
Expected: all commands PASS; `bin/pagos-server` builds when the explicit output build is run.
