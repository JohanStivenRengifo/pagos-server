package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func openTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("connect test database: %v", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		t.Fatalf("ping test database: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestMigrateIsRepeatable(t *testing.T) {
	pool := openTestPool(t)
	ctx := context.Background()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("first Migrate() error = %v", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("second Migrate() error = %v", err)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("count migrations: %v", err)
	}
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		t.Fatalf("read migrations: %v", err)
	}
	want := 0
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".sql") {
			want++
		}
	}
	if count != want {
		t.Fatalf("migration count = %d, want %d", count, want)
	}
}

func TestFraudSignalNetworkDefaultsOffOnFreshMigration(t *testing.T) {
	pool := openTestPool(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	var enabled bool
	var salt []byte
	var termsVersion string
	if err := pool.QueryRow(ctx, `SELECT enabled, coalesce(hmac_salt, ''::bytea), terms_version FROM fraud_signal_network_config WHERE singleton`).Scan(&enabled, &salt, &termsVersion); err != nil {
		t.Fatalf("read fraud signal defaults: %v", err)
	}
	if enabled || len(salt) != 0 {
		t.Fatalf("default fraud signal config enabled=%t salt bytes=%d, want false/0", enabled, len(salt))
	}
	if termsVersion != "2026-11-30" {
		t.Fatalf("default terms version = %q, want 2026-11-30", termsVersion)
	}
}

func TestPendingAmountUniqueIndexIsTenantScoped(t *testing.T) {
	pool := openTestPool(t)
	ctx := context.Background()
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := pool.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}

	var tenantA, tenantB string
	for target, email := range map[*string]string{&tenantA: "amount-a@example.com", &tenantB: "amount-b@example.com"} {
		err := pool.QueryRow(ctx, `
			INSERT INTO tenants (registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain)
			VALUES ($1, '1234', sha256($2::bytea), sha256($3::bytea), 'in.example.com')
			RETURNING id`, email, email+"-in", email+"-api").Scan(target)
		if err != nil {
			t.Fatalf("create tenant %s: %v", email, err)
		}
	}

	insertIntent := func(tenantID, key string) error {
		_, err := pool.Exec(ctx, `
			INSERT INTO payment_intents (tenant_id, expected_amount_cents, idempotency_key, request_hash, expires_at, grace_until)
			VALUES ($1, 100001, $2, sha256(convert_to($2, 'UTF8')), now() + interval '1 hour', now() + interval '2 hours')`, tenantID, key)
		return err
	}

	if err := insertIntent(tenantA, "first"); err != nil {
		t.Fatalf("insert first intent: %v", err)
	}
	err := insertIntent(tenantA, "second")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23505" || pgErr.ConstraintName != "uq_pending_amount" {
		t.Fatalf("duplicate amount error = %v, want uq_pending_amount unique violation", err)
	}
	if err := insertIntent(tenantB, "first"); err != nil {
		t.Fatalf("same amount for another tenant should succeed: %v", err)
	}
}
