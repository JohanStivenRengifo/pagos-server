package silent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestDetectorEmitsOncePerIncidentAndResetsAfterRecoveryWithRealPostgres(t *testing.T) {
	repo, tenant := newSilentWorkerFixture(t)
	ctx := context.Background()
	for i := 0; i < 16; i++ {
		seedSilentWorkerMessage(t, repo, tenant.ID, "REVIEW", "bancolombia/1")
	}
	for i := 0; i < 5; i++ {
		seedSilentWorkerMessage(t, repo, tenant.ID, "PARSE_FAILED", "")
	}
	cfg := DefaultConfig()
	cfg.Now = func() time.Time { return time.Now().UTC().Add(time.Minute) }
	detector, err := New(repo, cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := detector.RunOnce(ctx); err != nil {
		t.Fatalf("first RunOnce() error = %v", err)
	}
	if err := detector.RunOnce(ctx); err != nil {
		t.Fatalf("duplicate RunOnce() error = %v", err)
	}
	if got := silentEventCount(t, repo, tenant.ID); got != 1 {
		t.Fatalf("silent event count after duplicate run = %d, want 1", got)
	}
	metrics, err := repo.SilentTenantMetrics(ctx)
	if err != nil || metrics.IncidentsOpened != 1 || metrics.SilentTenants != 1 || metrics.Recoveries != 0 {
		t.Fatalf("incident metrics = %+v, %v", metrics, err)
	}

	for i := 0; i < 20; i++ {
		seedSilentWorkerMessage(t, repo, tenant.ID, "REVIEW", "bancolombia/1")
	}
	if err := detector.RunOnce(ctx); err != nil {
		t.Fatalf("recovery RunOnce() error = %v", err)
	}
	metrics, err = repo.SilentTenantMetrics(ctx)
	if err != nil || metrics.Recoveries != 1 || metrics.SilentTenants != 0 {
		t.Fatalf("recovery metrics = %+v, %v", metrics, err)
	}

	for i := 0; i < 5; i++ {
		seedSilentWorkerMessage(t, repo, tenant.ID, "PARSE_FAILED", "")
	}
	if err := detector.RunOnce(ctx); err != nil {
		t.Fatalf("second incident RunOnce() error = %v", err)
	}
	if got := silentEventCount(t, repo, tenant.ID); got != 2 {
		t.Fatalf("silent event count after second incident = %d, want 2", got)
	}
	metrics, err = repo.SilentTenantMetrics(ctx)
	if err != nil || metrics.IncidentsOpened != 2 || metrics.Recoveries != 1 || metrics.SilentTenants != 1 {
		t.Fatalf("second incident metrics = %+v, %v", metrics, err)
	}
}

func TestDetectorRunsEndToEndWithNonBypassRole(t *testing.T) {
	repo, tenant, failuresOnly := newRestrictedSilentWorkerFixture(t)
	ctx := context.Background()
	if err := repo.ValidateRuntimeRole(ctx); err != nil {
		t.Fatalf("restricted runtime role validation: %v", err)
	}
	for i := 0; i < 16; i++ {
		seedSilentWorkerMessage(t, repo, tenant.ID, "REVIEW", "bancolombia/1")
	}
	for i := 0; i < 5; i++ {
		seedSilentWorkerMessage(t, repo, tenant.ID, "PARSE_FAILED", "")
		seedSilentWorkerMessage(t, repo, failuresOnly.ID, "PARSE_FAILED", "")
	}
	cfg := DefaultConfig()
	cfg.Now = func() time.Time { return time.Now().UTC().Add(time.Minute) }
	detector, err := New(repo, cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := detector.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce() under restricted role: %v", err)
	}
	if got := silentEventCount(t, repo, tenant.ID); got != 1 {
		t.Fatalf("restricted-role silent event count = %d, want 1", got)
	}
	if got := silentEventCount(t, repo, failuresOnly.ID); got != 0 {
		t.Fatalf("failure-only tenant silent event count = %d, want 0", got)
	}
	metrics, err := repo.SilentTenantMetrics(ctx)
	if err != nil || metrics.Evaluations != 1 || metrics.IncidentsOpened != 1 || metrics.SilentTenants != 1 {
		t.Fatalf("restricted-role metrics = %+v, %v", metrics, err)
	}
}

func newRestrictedSilentWorkerFixture(t *testing.T) (*store.Store, store.CreatedTenant, store.CreatedTenant) {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	role := fmt.Sprintf("pagos_silent_rls_%d", time.Now().UnixNano())
	password := role + "_password"
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("silent_worker_rls_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(context.Background(), `DROP OWNED BY `+quotedRole)
		_, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+quotedRole)
	})
	ownerURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	ownerQuery := ownerURL.Query()
	ownerQuery.Set("search_path", schema)
	ownerURL.RawQuery = ownerQuery.Encode()
	runtimeURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	runtimeURL.User = url.UserPassword(role, password)
	runtimeQuery := runtimeURL.Query()
	runtimeQuery.Set("search_path", schema)
	runtimeURL.RawQuery = runtimeQuery.Encode()
	cipher := testutil.RawMailCipher(t)
	if err := store.MigrateAndBackfill(ctx, ownerURL.String(), cipher, testutil.PublicTokenKey(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT USAGE ON SCHEMA `+quotedSchema+` TO `+quotedRole); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA `+quotedSchema+` TO `+quotedRole); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `REVOKE ALL ON `+quotedSchema+`.schema_migrations FROM `+quotedRole); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `REVOKE UPDATE, DELETE, TRUNCATE ON `+quotedSchema+`.audit_log FROM `+quotedRole); err != nil {
		t.Fatal(err)
	}
	repo, err := store.NewRuntime(ctx, runtimeURL.String(), cipher, testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "silent-rls@example.com", AccountSuffix: "4321",
		AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	failuresOnly, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "silent-rls-no-history@example.com", AccountSuffix: "4321",
		AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo, tenant, failuresOnly
}

func newSilentWorkerFixture(t *testing.T) (*store.Store, store.CreatedTenant) {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("silent_worker_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	})
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	repo, err := store.New(ctx, databaseURL+separator+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "silent-worker@example.com", AccountSuffix: "4321",
		AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return repo, tenant
}

var silentWorkerSequence atomic.Uint64

func seedSilentWorkerMessage(t *testing.T, repo *store.Store, tenantID, status, parserVersion string) {
	t.Helper()
	seed := fmt.Sprintf("%s-%s-%d", tenantID, status, silentWorkerSequence.Add(1))
	raw := []byte(seed)
	if err := repo.RecordReview(context.Background(), store.ReviewMessage{
		TenantID: tenantID, Source: "bancolombia", MessageID: "<" + seed + "@example.com>",
		BodyHash: sha256.Sum256(raw), Status: status, Reason: "detector fixture",
		ParserVersion: parserVersion, Raw: raw,
	}); err != nil {
		t.Fatalf("RecordReview(%s) error = %v", status, err)
	}
}

func silentEventCount(t *testing.T, repo *store.Store, tenantID string) int {
	t.Helper()
	events, err := repo.ListWebhookEvents(context.Background(), tenantID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, event := range events {
		if event.Type == domain.WebhookEventTenantSilent {
			count++
		}
	}
	return count
}
