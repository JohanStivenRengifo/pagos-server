package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOnboardingFixMigrationTrustsLegacyAccountsUnderRestrictedOwnerRole(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	schema := fmt.Sprintf("onboarding_owner_%d", time.Now().UnixNano())
	role := fmt.Sprintf("pagos_onboarding_owner_%d", time.Now().UnixNano())
	password := role + "_password"
	if _, err := admin.Exec(ctx, `CREATE ROLE `+pgx.Identifier{role}.Sanitize()+` LOGIN PASSWORD '`+password+`'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanupCtx, `DROP SCHEMA IF EXISTS `+pgx.Identifier{schema}.Sanitize()+` CASCADE`); err != nil {
			t.Errorf("drop onboarding schema: %v", err)
		}
		if _, err := admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Errorf("drop onboarding role: %v", err)
		}
	})
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()+` AUTHORIZATION `+pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.User = role
	cfg.ConnConfig.Password = password
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 1
	cfg.MinConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	var superuser, bypassRLS bool
	if err := pool.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&superuser, &bypassRLS); err != nil || superuser || bypassRLS {
		t.Fatalf("restricted role attributes = superuser:%v bypass:%v, %v", superuser, bypassRLS, err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (version text PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"001_init.sql", "002_review_storage_quota.sql", "003_phase0_policy.sql",
		"004_rls_identity.sql", "005_tenant_inbound_dedupe.sql", "006_identity_keys_audit.sql",
	} {
		applyOnboardingMigration(t, pool, name)
	}
	var owner string
	if err := pool.QueryRow(ctx, `SELECT tableowner FROM pg_tables WHERE schemaname=$1 AND tablename='tenant_accounts'`, schema).Scan(&owner); err != nil || owner != role {
		t.Fatalf("tenant_accounts owner = %q, %v, want restricted role %q", owner, err, role)
	}
	legacyTenantID := createMigrationAccount(t, pool, "restricted-legacy@example.com", "4321", time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	// A valid but unrelated tenant context makes the forced-RLS update affect zero rows,
	// matching the production failure without triggering the empty-GUC UUID cast error.
	if _, err := pool.Exec(ctx, `SELECT set_config('app.tenant_id', '00000000-0000-0000-0000-000000000000', false)`); err != nil {
		t.Fatal(err)
	}
	applyOnboardingMigration(t, pool, "007_tenant_onboarding.sql")

	repo := &Store{pool: pool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	// ListTenantAccounts selects columns added by later migrations, so read the
	// legacy row directly under a transaction-local tenant context.
	checkTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer checkTx.Rollback(ctx)
	if _, err := checkTx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, legacyTenantID); err != nil {
		t.Fatal(err)
	}
	var legacyVerified bool
	var legacyCount int
	if err := checkTx.QueryRow(ctx, `SELECT count(*), coalesce(bool_or(verified), false) FROM tenant_accounts WHERE tenant_id=$1`, legacyTenantID).Scan(&legacyCount, &legacyVerified); err != nil || legacyCount != 1 {
		t.Fatalf("legacy accounts after migration 007 = count:%d verified:%v, %v", legacyCount, legacyVerified, err)
	}
	if legacyVerified {
		t.Fatal("migration 007 unexpectedly trusted the account under forced RLS; test no longer reproduces the finding")
	}
	if err := checkTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	postTenantID := createMigrationAccount(t, pool, "restricted-post@example.com", "9876", time.Now().UTC())

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() under restricted owner role: %v", err)
	}
	legacyAccounts, err := repo.ListTenantAccounts(ctx, legacyTenantID)
	if err != nil || len(legacyAccounts) != 1 || !legacyAccounts[0].Verified || legacyAccounts[0].VerifiedAt == nil {
		t.Fatalf("legacy account after migration 008 = %+v, %v", legacyAccounts, err)
	}
	postAccounts, err := repo.ListTenantAccounts(ctx, postTenantID)
	if err != nil || len(postAccounts) != 1 || postAccounts[0].Verified {
		t.Fatalf("post-007 account after migration 008 = %+v, %v, want unverified", postAccounts, err)
	}
}

func applyOnboardingMigration(t *testing.T, pool *pgxpool.Pool, name string) {
	t.Helper()
	raw, err := migrationsFS.ReadFile("migrations/" + name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if _, err := pool.Exec(context.Background(), string(raw)); err != nil {
		t.Fatalf("apply %s: %v", name, err)
	}
	sum := sha256.Sum256(raw)
	version := name[:len(name)-len(".sql")]
	if _, err := pool.Exec(context.Background(), `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, version, hex.EncodeToString(sum[:])); err != nil {
		t.Fatalf("record %s: %v", name, err)
	}
}

func createMigrationAccount(t *testing.T, pool *pgxpool.Pool, email, last4 string, createdAt time.Time) string {
	t.Helper()
	ctx := context.Background()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	var tenantID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO tenants (registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain)
		VALUES ($1, $2, sha256(convert_to($1, 'UTF8')), sha256(convert_to($1 || '-api', 'UTF8')), 'in.example.com')
		RETURNING id`, email, last4).Scan(&tenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key, created_at)
		VALUES ($1, 'BANCOLOMBIA', $2, '3000000000', $3)`, tenantID, last4, createdAt); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return tenantID
}
