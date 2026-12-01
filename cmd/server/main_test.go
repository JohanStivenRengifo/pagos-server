package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/config"
	"pagos/internal/store"
	"pagos/internal/testutil"
)

func TestWaitForWorkerReportsWhetherGracefulShutdownFinished(t *testing.T) {
	done := make(chan struct{})
	close(done)
	if err := waitForWorker(done, time.Second); err != nil {
		t.Fatalf("closed worker wait = %v", err)
	}
	neverDone := make(chan struct{})
	if err := waitForWorker(neverDone, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unfinished worker wait = %v, want deadline exceeded", err)
	}
}

func TestRunHonorsCanceledContextBeforeOpeningDatabase(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := run(ctx, config.Config{DatabaseURL: "not-a-database", AdminToken: "unused"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("run() error = %v, want context.Canceled", err)
	}
}

func TestRunMigratesWithOwnerThenOpensRuntimeWithoutMigrations(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	suffix := time.Now().UnixNano()
	schema := fmt.Sprintf("server_split_startup_%d", suffix)
	role := fmt.Sprintf("pagos_server_runtime_%d", suffix)
	password := role + "_password"
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `CREATE ROLE `+quotedRole+` LOGIN PASSWORD '`+password+`' NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOINHERIT`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = admin.Exec(cleanupCtx, `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
		_, _ = admin.Exec(cleanupCtx, `DROP ROLE IF EXISTS `+quotedRole)
	})
	ownerURL, err := databaseURLWithSchema(databaseURL, schema, "", "")
	if err != nil {
		t.Fatal(err)
	}
	runtimeURL, err := databaseURLWithSchema(databaseURL, schema, role, password)
	if err != nil {
		t.Fatal(err)
	}
	cipher := testutil.RawMailCipher(t)
	if err := store.MigrateAndBackfill(ctx, ownerURL, cipher, testutil.PublicTokenKey(t)); err != nil {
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

	err = run(ctx, config.Config{
		DatabaseURL:                     runtimeURL,
		MigrationDatabaseURL:            ownerURL,
		AdminToken:                      strings.Repeat("a", 32),
		HTTPAddr:                        "not-a-listen-address",
		SMTPAddr:                        "not-a-listen-address",
		VerificationMinCents:            100,
		VerificationMaxCents:            9999,
		WebhookMaxAttempts:              5,
		WebhookRetryBase:                time.Second,
		WebhookRetryMax:                 time.Minute,
		WebhookPollInterval:             time.Second,
		WebhookRequestTimeout:           time.Second,
		SilentTenantHours:               24,
		SilentTenantParseFailurePercent: 20,
		SilentTenantPollInterval:        time.Minute,
		RawMailKey:                      []byte(strings.Repeat("k", 32)),
		RawMailKeyVersion:               "v1",
		RetentionPollInterval:           time.Hour,
		PublicTokenKey:                  []byte(strings.Repeat("p", 32)),
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "missing port in address") {
		t.Fatalf("run() error = %v, want listener startup after successful split database startup", err)
	}
}

func databaseURLWithSchema(databaseURL, schema, role, password string) (string, error) {
	parsedURL, err := url.Parse(databaseURL)
	if err != nil {
		return "", err
	}
	if role != "" {
		parsedURL.User = url.UserPassword(role, password)
	}
	query := parsedURL.Query()
	query.Set("search_path", schema)
	parsedURL.RawQuery = query.Encode()
	return parsedURL.String(), nil
}

func TestRunRejectsUnsafeRuntimeBeforeOpeningListeners(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("server_runtime_guard_%d", time.Now().UnixNano())
	quotedSchema := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+quotedSchema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+quotedSchema+` CASCADE`)
	})
	parsedURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	query := parsedURL.Query()
	query.Set("search_path", schema)
	parsedURL.RawQuery = query.Encode()

	err = run(ctx, config.Config{
		DatabaseURL:          parsedURL.String(),
		MigrationDatabaseURL: parsedURL.String(),
		AdminToken:           strings.Repeat("a", 32),
		HTTPAddr:             "not-a-listen-address",
		SMTPAddr:             "not-a-listen-address",
		RawMailKey:           []byte(strings.Repeat("k", 32)),
		RawMailKeyVersion:    "v1",
		PublicTokenKey:       []byte(strings.Repeat("p", 32)),
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "runtime database role") {
		t.Fatalf("run() error = %v, want unsafe runtime role rejection before listener startup", err)
	}
}
