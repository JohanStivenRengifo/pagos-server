package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWebhookFixesMigrationUpgradeUnderRestrictedOwnerRole(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	role := fmt.Sprintf("pagos_webhook_upgrade_%d", time.Now().UnixNano())
	password := role + "_password"
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("webhook_upgrade_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema+` AUTHORIZATION `+quotedRole); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(context.Background(), `DROP OWNED BY `+quotedRole)
		_, _ = admin.Exec(context.Background(), `DROP ROLE IF EXISTS `+quotedRole)
	}()
	var superuser, bypassRLS bool
	if err := admin.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=$1`, role).Scan(&superuser, &bypassRLS); err != nil {
		t.Fatal(err)
	}
	if superuser || bypassRLS {
		t.Fatalf("upgrade role privileges: superuser=%t bypassrls=%t", superuser, bypassRLS)
	}
	parsedURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	parsedURL.User = url.UserPassword(role, password)
	query := parsedURL.Query()
	query.Set("search_path", schema)
	parsedURL.RawQuery = query.Encode()
	pool, err := pgxpool.New(ctx, parsedURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			version text PRIMARY KEY,
			checksum text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatal(err)
	}
	entries, err := fs.Glob(migrationsFS, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		version := strings.TrimSuffix(strings.TrimPrefix(entry, "migrations/"), ".sql")
		if version == "010_webhook_fixes" {
			continue
		}
		raw, err := migrationsFS.ReadFile(entry)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(raw)); err != nil {
			tx.Rollback(ctx)
			t.Fatalf("apply old migration %s: %v", version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, version, hex.EncodeToString(sum[:])); err != nil {
			tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var ownedTables int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname=$1 AND tableowner=current_user`, schema).Scan(&ownedTables); err != nil {
		t.Fatal(err)
	}
	if ownedTables == 0 {
		t.Fatal("restricted upgrade role does not own the migrated tables")
	}
	var forced bool
	if err := pool.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid='outbox_events'::regclass`).Scan(&forced); err != nil || !forced {
		t.Fatalf("outbox FORCE RLS = %t, %v", forced, err)
	}

	repo := &Store{pool: pool}
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "migration@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO webhook_endpoints (tenant_id, url, secret, event_types)
			VALUES ($1, 'https://example.com/webhook', '01234567890123456789012345678901', ARRAY['review_required'])`, tenant.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO outbox_events (tenant_id, type, payload, dedupe_key)
			VALUES ($1, 'review_required', '{}'::jsonb, 'inbound:migration:review_required')`, tenant.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("009 -> 010 upgrade under restricted owner: %v", err)
	}
	if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		var eventType, dedupeKey string
		if err := tx.QueryRow(ctx, `SELECT type, dedupe_key FROM outbox_events WHERE tenant_id=$1`, tenant.ID).Scan(&eventType, &dedupeKey); err != nil {
			return err
		}
		if eventType != "payment_intent.review_required" || dedupeKey != "inbound:migration:payment_intent.review_required" {
			t.Fatalf("migrated event = %q, %q", eventType, dedupeKey)
		}
		var eventTypes []string
		if err := tx.QueryRow(ctx, `SELECT event_types FROM webhook_endpoints WHERE tenant_id=$1`, tenant.ID).Scan(&eventTypes); err != nil {
			return err
		}
		if len(eventTypes) != 1 || eventTypes[0] != "payment_intent.review_required" {
			t.Fatalf("migrated subscription = %+v", eventTypes)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
