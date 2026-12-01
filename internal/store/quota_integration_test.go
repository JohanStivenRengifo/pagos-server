package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

func newQuotaTestStore(t *testing.T) (*Store, *pgxpool.Pool, string) {
	t.Helper()
	ctx := context.Background()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("quota_test_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	cfg, err := pgxpool.ParseConfig(databaseURL + separator + "search_path=" + schema)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanupCtx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`); err != nil {
			t.Errorf("drop quota test schema: %v", err)
		}
		admin.Close()
	})
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	return &Store{pool: pool, publicTokenKey: testPublicTokenKey(t)}, admin, schema
}

func createQuotaTenant(t *testing.T, repo *Store, name string) string {
	t.Helper()
	tenant, err := repo.CreateTenant(context.Background(), NewTenant{
		RegisteredEmail: name + "@quota.example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	return tenant.ID
}

func TestConsumeAPIRateLimitResetsAndIsolatesTenants(t *testing.T) {
	repo, _, _ := newQuotaTestStore(t)
	ctx := context.Background()
	tenantA := createQuotaTenant(t, repo, "tenant-a")
	tenantB := createQuotaTenant(t, repo, "tenant-b")
	start := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	first, err := repo.ConsumeAPIRateLimit(ctx, tenantA, 2, time.Minute, start)
	if err != nil {
		t.Fatalf("first consume: %v", err)
	}
	if !first.Allowed || first.Limit != 2 || first.Remaining != 1 || !first.ResetAt.Equal(start.Add(time.Minute)) {
		t.Fatalf("first decision = %+v", first)
	}
	second, err := repo.ConsumeAPIRateLimit(ctx, tenantA, 2, time.Minute, start.Add(10*time.Second))
	if err != nil {
		t.Fatalf("second consume: %v", err)
	}
	if !second.Allowed || second.Remaining != 0 || !second.ResetAt.Equal(start.Add(time.Minute)) {
		t.Fatalf("second decision = %+v", second)
	}
	exhausted, err := repo.ConsumeAPIRateLimit(ctx, tenantA, 2, time.Minute, start.Add(20*time.Second))
	if err != nil {
		t.Fatalf("exhausted consume: %v", err)
	}
	if exhausted.Allowed || exhausted.Remaining != 0 || !exhausted.ResetAt.Equal(start.Add(time.Minute)) {
		t.Fatalf("exhausted decision = %+v", exhausted)
	}

	other, err := repo.ConsumeAPIRateLimit(ctx, tenantB, 2, time.Minute, start.Add(20*time.Second))
	if err != nil {
		t.Fatalf("other tenant consume: %v", err)
	}
	if !other.Allowed || other.Remaining != 1 || !other.ResetAt.Equal(start.Add(80*time.Second)) {
		t.Fatalf("other tenant decision = %+v", other)
	}

	reset, err := repo.ConsumeAPIRateLimit(ctx, tenantA, 2, time.Minute, start.Add(time.Minute))
	if err != nil {
		t.Fatalf("post-reset consume: %v", err)
	}
	if !reset.Allowed || reset.Remaining != 1 || !reset.ResetAt.Equal(start.Add(2*time.Minute)) {
		t.Fatalf("post-reset decision = %+v", reset)
	}
}

func TestConsumeAPIRateLimitIsAtomicUnderConcurrency(t *testing.T) {
	repo, _, _ := newQuotaTestStore(t)
	ctx := context.Background()
	tenantID := createQuotaTenant(t, repo, "concurrent")
	start := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	const limit = 5
	const attempts = 20

	decisions := make(chan domain.APIRateLimitDecision, attempts)
	errs := make(chan error, attempts)
	var wg sync.WaitGroup
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			decision, err := repo.ConsumeAPIRateLimit(ctx, tenantID, limit, time.Minute, start)
			if err != nil {
				errs <- err
				return
			}
			decisions <- decision
		}()
	}
	wg.Wait()
	close(decisions)
	close(errs)
	for err := range errs {
		t.Errorf("concurrent consume: %v", err)
	}

	allowed := 0
	remainingSeen := make(map[int]bool)
	for decision := range decisions {
		if !decision.ResetAt.Equal(start.Add(time.Minute)) {
			t.Errorf("reset = %v, want %v", decision.ResetAt, start.Add(time.Minute))
		}
		if decision.Allowed {
			allowed++
			remainingSeen[decision.Remaining] = true
		} else if decision.Remaining != 0 {
			t.Errorf("denied remaining = %d, want 0", decision.Remaining)
		}
	}
	if allowed != limit {
		t.Fatalf("allowed requests = %d, want %d", allowed, limit)
	}
	for remaining := 0; remaining < limit; remaining++ {
		if !remainingSeen[remaining] {
			t.Errorf("allowed remaining value %d was not observed", remaining)
		}
	}
}

func TestConsumeAPIRateLimitEnforcesTenantRLS(t *testing.T) {
	repo, admin, schema := newQuotaTestStore(t)
	ctx := context.Background()
	tenantA := createQuotaTenant(t, repo, "rls-a")
	tenantB := createQuotaTenant(t, repo, "rls-b")
	rlsPool := newQuotaRLSRolePool(t, admin, schema)
	restricted := &Store{pool: rlsPool, publicTokenKey: testPublicTokenKey(t)}
	start := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

	for _, tenantID := range []string{tenantA, tenantB} {
		decision, err := restricted.ConsumeAPIRateLimit(ctx, tenantID, 1, time.Minute, start)
		if err != nil || !decision.Allowed {
			t.Fatalf("restricted consume for %s = %+v, %v", tenantID, decision, err)
		}
	}

	var visible int
	if err := rlsPool.QueryRow(ctx, `SELECT count(*) FROM tenant_api_rate_windows`).Scan(&visible); err != nil {
		t.Fatalf("unscoped read: %v", err)
	}
	if visible != 0 {
		t.Fatalf("unscoped visible rows = %d, want 0", visible)
	}

	tx, err := rlsPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantA); err != nil {
		t.Fatal(err)
	}
	var visibleTenant string
	if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM tenant_api_rate_windows`).Scan(&visibleTenant); err != nil {
		t.Fatalf("tenant-scoped read: %v", err)
	}
	if visibleTenant != tenantA {
		t.Fatalf("visible tenant = %q, want %q", visibleTenant, tenantA)
	}
	tag, err := tx.Exec(ctx, `UPDATE tenant_api_rate_windows SET request_count=99 WHERE tenant_id=$1`, tenantB)
	if err != nil {
		t.Fatalf("cross-tenant update: %v", err)
	}
	if tag.RowsAffected() != 0 {
		t.Fatalf("cross-tenant update affected %d rows", tag.RowsAffected())
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO tenant_api_rate_windows (tenant_id, window_start, request_count)
		VALUES ($1, $2, 1)`, tenantB, start)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("cross-tenant insert error = %v, want RLS violation", err)
	}

	for tenantID, want := range map[string]int64{tenantA: 1, tenantB: 1} {
		var count int64
		if err := admin.QueryRow(ctx, `SELECT request_count FROM `+pgx.Identifier{schema, "tenant_api_rate_windows"}.Sanitize()+` WHERE tenant_id=$1`, tenantID).Scan(&count); err != nil {
			t.Fatalf("read persisted count for %s: %v", tenantID, err)
		}
		if count != want {
			t.Errorf("persisted count for %s = %d, want %d", tenantID, count, want)
		}
	}
}

func newQuotaRLSRolePool(t *testing.T, admin *pgxpool.Pool, schema string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	role := fmt.Sprintf("pagos_quota_rls_test_%d", time.Now().UnixNano())
	password := role + "_password"
	if _, err := admin.Exec(ctx, `CREATE ROLE `+pgx.Identifier{role}.Sanitize()+` LOGIN PASSWORD '`+password+`'`); err != nil {
		t.Fatalf("create RLS role: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanupCtx, `DROP OWNED BY `+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("drop RLS role privileges: %v", err)
		}
		if _, err := admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("drop RLS role: %v", err)
		}
	})

	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `GRANT USAGE ON SCHEMA `+pgx.Identifier{schema}.Sanitize()+` TO `+quotedRole); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT, INSERT, UPDATE ON `+pgx.Identifier{schema, "tenant_api_rate_windows"}.Sanitize()+` TO `+quotedRole); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `GRANT SELECT ON `+pgx.Identifier{schema, "tenants"}.Sanitize()+` TO `+quotedRole); err != nil {
		t.Fatal(err)
	}
	var superuser, bypassRLS bool
	if err := admin.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=$1`, role).Scan(&superuser, &bypassRLS); err != nil {
		t.Fatal(err)
	}
	if superuser || bypassRLS {
		t.Fatalf("RLS role privileges: superuser=%v bypassrls=%v", superuser, bypassRLS)
	}

	separator := "?"
	if strings.Contains(os.Getenv("TEST_DATABASE_URL"), "?") {
		separator = "&"
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL") + separator + "search_path=" + schema)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect RLS role: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}
