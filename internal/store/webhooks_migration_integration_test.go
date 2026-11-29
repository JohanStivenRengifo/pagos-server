package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestWebhookFixesMigrationRenamesStoredReviewEventsAndSubscriptions(t *testing.T) {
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
	schema := fmt.Sprintf("webhook_fixes_migration_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema); err != nil {
		t.Fatal(err)
	}
	defer admin.Exec(ctx, `DROP SCHEMA `+quotedSchema+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	pool, err := pgxpool.New(ctx, databaseURL+separator+"search_path="+schema)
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
		t.Fatal(err)
	}
	var eventType, dedupeKey string
	if err := pool.QueryRow(ctx, `SELECT type, dedupe_key FROM outbox_events WHERE tenant_id=$1`, tenant.ID).Scan(&eventType, &dedupeKey); err != nil {
		t.Fatal(err)
	}
	if eventType != "payment_intent.review_required" || dedupeKey != "inbound:migration:payment_intent.review_required" {
		t.Fatalf("migrated event = %q, %q", eventType, dedupeKey)
	}
	var eventTypes []string
	if err := pool.QueryRow(ctx, `SELECT event_types FROM webhook_endpoints WHERE tenant_id=$1`, tenant.ID).Scan(&eventTypes); err != nil {
		t.Fatal(err)
	}
	if len(eventTypes) != 1 || eventTypes[0] != "payment_intent.review_required" {
		t.Fatalf("migrated subscription = %+v", eventTypes)
	}
}
