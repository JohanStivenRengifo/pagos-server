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

func TestPhaseZeroToOneMigrationBackfillsEveryOutboxRowUnderForcedRLS(t *testing.T) {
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

	role := fmt.Sprintf("pagos_phase0_upgrade_%d", time.Now().UnixNano())
	password := role + "_password"
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("phase0_upgrade_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema+` AUTHORIZATION `+quotedRole); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(cleanupCtx, `DROP OWNED BY `+quotedRole)
		_, _ = admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+quotedRole)
	})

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

	var superuser, bypassRLS bool
	if err := pool.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&superuser, &bypassRLS); err != nil || superuser || bypassRLS {
		t.Fatalf("upgrade role attributes = superuser:%t bypassrls:%t, error:%v", superuser, bypassRLS, err)
	}

	type outboxFixture struct {
		eventID  string
		status   string
		wantType string
		wantKey  string
	}
	tenantSpecs := []struct {
		email  string
		status string
	}{
		{"phase0-active@example.com", "ACTIVE"},
		{"phase0-suspended@example.com", "SUSPENDED"},
		{"phase0-deleted@example.com", "DELETED"},
	}
	outboxStatuses := []string{"PENDING", "SENT", "FAILED"}
	fixtures := make([]outboxFixture, 0, len(tenantSpecs)*2)

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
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
		raw, err := migrationsFS.ReadFile(entry)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply migration %s: %v", version, err)
		}
		sum := sha256.Sum256(raw)
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, version, hex.EncodeToString(sum[:])); err != nil {
			t.Fatalf("record migration %s: %v", version, err)
		}

		switch version {
		case "005_tenant_inbound_dedupe":
			for tenantIndex, spec := range tenantSpecs {
				var tenantID string
				if err := tx.QueryRow(ctx, `
					INSERT INTO tenants (registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain)
					VALUES ($1, '4321', sha256(convert_to($1, 'UTF8')), sha256(convert_to($1 || '-api', 'UTF8')), 'in.example.com')
					RETURNING id`, spec.email).Scan(&tenantID); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID); err != nil {
					t.Fatal(err)
				}
				for rowIndex, status := range []string{outboxStatuses[tenantIndex%len(outboxStatuses)], outboxStatuses[(tenantIndex+2)%len(outboxStatuses)]} {
					oldType := "payment.confirmed"
					wantType := "payment_intent.matched"
					if rowIndex == 1 {
						oldType = "payment.late_matched"
						wantType = "payment_intent.late_matched"
					}
					var intentID, eventID string
					idempotencyKey := fmt.Sprintf("phase0-%d-%d", tenantIndex, rowIndex)
					if err := tx.QueryRow(ctx, `
						INSERT INTO payment_intents (tenant_id, expected_amount_cents, idempotency_key, request_hash, expires_at, grace_until)
						VALUES ($1, $2, $3, sha256(convert_to($3, 'UTF8')), now() + interval '1 hour', now() + interval '2 hours')
						RETURNING id`, tenantID, 100001+tenantIndex*2+rowIndex, idempotencyKey).Scan(&intentID); err != nil {
						t.Fatal(err)
					}
					if err := tx.QueryRow(ctx, `
						INSERT INTO outbox_events (tenant_id, payment_intent_id, type, payload, status)
						VALUES ($1, $2::uuid, $3, jsonb_build_object('payment_intent_id', $2::uuid), $4)
						RETURNING id`, tenantID, intentID, oldType, status).Scan(&eventID); err != nil {
						t.Fatal(err)
					}
					fixtures = append(fixtures, outboxFixture{
						eventID: eventID, status: status, wantType: wantType,
						wantKey: "payment_intent:" + intentID + ":" + wantType,
					})
				}
			}
		case "007_tenant_onboarding":
			for _, spec := range tenantSpecs {
				var tenantID string
				if err := tx.QueryRow(ctx, `SELECT id FROM tenants WHERE registered_email=$1`, spec.email).Scan(&tenantID); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, `UPDATE tenants SET status=$2 WHERE id=$1`, tenantID, spec.status); err != nil {
					t.Fatal(err)
				}
			}
		case "008_onboarding_fixes":
			var tenantContext string
			if err := tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&tenantContext); err != nil {
				t.Fatal(err)
			}
			if tenantContext == "" {
				t.Fatal("migration 008 did not leave the last tenant in app.tenant_id")
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit Phase 0 to 1 migration transaction: %v", err)
	}

	table := pgx.Identifier{schema, "outbox_events"}.Sanitize()
	for _, fixture := range fixtures {
		var gotType, gotKey, gotStatus string
		if err := admin.QueryRow(ctx, `SELECT type, dedupe_key, status FROM `+table+` WHERE id=$1`, fixture.eventID).Scan(&gotType, &gotKey, &gotStatus); err != nil {
			t.Fatal(err)
		}
		if gotType != fixture.wantType || gotKey != fixture.wantKey || gotStatus != fixture.status {
			t.Errorf("event %s = type:%q key:%q status:%q; want type:%q key:%q status:%q", fixture.eventID, gotType, gotKey, gotStatus, fixture.wantType, fixture.wantKey, fixture.status)
		}
	}
	var nullKeys int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM `+table+` WHERE dedupe_key IS NULL`).Scan(&nullKeys); err != nil || nullKeys != 0 {
		t.Fatalf("NULL dedupe keys = %d, error:%v", nullKeys, err)
	}
	var forced bool
	if err := admin.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid=$1::regclass`, pgx.Identifier{schema, "outbox_events"}.Sanitize()).Scan(&forced); err != nil || !forced {
		t.Fatalf("outbox FORCE RLS after upgrade = %t, error:%v", forced, err)
	}
	var migrationCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM `+pgx.Identifier{schema, "schema_migrations"}.Sanitize()).Scan(&migrationCount); err != nil || migrationCount != len(entries) {
		t.Fatalf("migration count = %d, error:%v", migrationCount, err)
	}
}
