package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestRetentionWriteBarrierRejectsLegacyRawAndAllowsEncryptedWrites(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "write-barrier@example.com")
	if err := repo.encryptLegacyRawMail(ctx); err != nil {
		t.Fatalf("legacy backfill before barrier regression: %v", err)
	}
	legacyHash := sha256.Sum256([]byte("legacy insert after backfill"))
	_, err := repo.pool.Exec(ctx, `
		INSERT INTO inbound_messages (tenant_id, source, message_id, body_hash, status, raw_message)
		VALUES ($1, 'bancolombia', '<legacy-after-backfill@example.com>', $2, 'REVIEW', convert_to('legacy plaintext', 'UTF8'))`,
		tenant.ID, legacyHash[:])
	assertRawMailBarrierViolation(t, err)

	raw := []byte("current encrypted evidence")
	review := retentionReview(tenant.ID, "<encrypted-after-backfill@example.com>", "Payer", "payerkey", string(raw))
	if err := repo.RecordReview(ctx, review); err != nil {
		t.Fatalf("encrypted INSERT after backfill was rejected: %v", err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("encrypted messages = %+v, %v", messages, err)
	}
	id := messages[0].ID
	_, err = repo.pool.Exec(ctx, `
		UPDATE inbound_messages
		SET raw_message=convert_to('legacy plaintext', 'UTF8'), raw_key_version=NULL, raw_nonce=NULL
		WHERE id=$1`, id)
	assertRawMailBarrierViolation(t, err)

	// The startup backfill updates plaintext, version and nonce atomically. The
	// barrier must allow that complete NEW row while rejecting partial metadata.
	if _, err := repo.pool.Exec(ctx, `
		UPDATE inbound_messages
		SET raw_message=raw_message, raw_key_version=raw_key_version, raw_nonce=raw_nonce
		WHERE id=$1`, id); err != nil {
		t.Fatalf("complete backfill-style UPDATE was rejected: %v", err)
	}
	detail, found, err := repo.GetInboundMessage(ctx, tenant.ID, id)
	if err != nil || !found || string(detail.RawMessage) != string(raw) {
		t.Fatalf("encrypted detail after barrier checks = %q, found=%v, error=%v", detail.RawMessage, found, err)
	}
}

func assertRawMailBarrierViolation(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("raw-mail barrier error = %v, want PostgreSQL check violation 23514", err)
	}
	if pgErr.ConstraintName != "inbound_messages_versioned_raw_write" {
		t.Fatalf("raw-mail barrier constraint = %q, want inbound_messages_versioned_raw_write", pgErr.ConstraintName)
	}
}

func TestRetentionWriteBarrierRejectsPartialMetadata(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "write-barrier-partial@example.com")
	if err := repo.RecordReview(ctx, retentionReview(tenant.ID, "<partial-metadata@example.com>", "Payer", "payerkey", "evidence")); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	for name, query := range map[string]string{
		"missing version": `UPDATE inbound_messages SET raw_key_version=NULL WHERE id=$1`,
		"missing nonce":   `UPDATE inbound_messages SET raw_nonce=NULL WHERE id=$1`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := repo.pool.Exec(ctx, query, id); err == nil {
				t.Fatal("partial raw metadata update was accepted")
			} else {
				assertRawMailBarrierViolation(t, err)
			}
		})
	}
}
