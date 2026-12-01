package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
	"pagos/internal/retention"
)

func retentionTestCipher(t *testing.T, active string, keys map[string][]byte) domain.RawMailCipher {
	t.Helper()
	cipher, err := retention.NewAESGCM(active, keys)
	if err != nil {
		t.Fatalf("NewAESGCM() error = %v", err)
	}
	return cipher
}

func testStoreCipher(t *testing.T) domain.RawMailCipher {
	t.Helper()
	return retentionTestCipher(t, "v1", map[string][]byte{"v1": retentionTestKey(0x42)})
}

func testPublicTokenKey(t *testing.T) []byte {
	t.Helper()
	return bytes.Repeat([]byte{0x50}, 32)
}

func retentionTestKey(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed
	}
	return key
}

func withLegacyRawWriteFixture(t *testing.T, repo *Store, write func() error) {
	t.Helper()
	ctx := context.Background()
	if _, err := repo.pool.Exec(ctx, `ALTER TABLE inbound_messages DISABLE TRIGGER inbound_messages_versioned_raw_write`); err != nil {
		t.Fatalf("disable write barrier for pre-013 fixture: %v", err)
	}
	defer func() {
		if _, err := repo.pool.Exec(ctx, `ALTER TABLE inbound_messages ENABLE TRIGGER inbound_messages_versioned_raw_write`); err != nil {
			t.Errorf("restore raw-mail write barrier: %v", err)
		}
	}()
	if err := write(); err != nil {
		t.Fatalf("write pre-013 raw-mail fixture: %v", err)
	}
}

func retentionReview(tenantID, messageID, payer, accountKey, raw string) ReviewMessage {
	return ReviewMessage{
		TenantID: tenantID, Source: "bancolombia", MessageID: messageID,
		BodyHash: sha256.Sum256([]byte(raw)), Status: "REVIEW", Reason: "retention test",
		PayerName: payer, AccountKey: accountKey, Raw: []byte(raw),
	}
}

func TestInboundRawMailIsEncryptedAtRestAndDecryptedForDetail(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "encrypted-mail@example.com")
	verifyTestAccount(t, repo, tenant.ID)
	reviewRaw := "From: payer@example.com\r\n\r\nreview evidence"
	review := retentionReview(tenant.ID, "<encrypted-review@example.com>", "Alice Payer", "payerkey", reviewRaw)
	if err := repo.RecordReview(ctx, review); err != nil {
		t.Fatal(err)
	}
	bankRaw := "From: bank\r\n\r\nbank evidence"
	bank := testBankMessage(tenant.ID, "<encrypted-bank@example.com>", 123456, time.Now().UTC())
	bank.Raw = []byte(bankRaw)
	bank.BodyHash = sha256.Sum256([]byte(bankRaw))
	bank.Payment.PayerName = "Alice Payer"
	if _, err := repo.IngestBankMessage(ctx, bank); err != nil {
		t.Fatal(err)
	}

	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
	if err != nil || len(messages) != 2 {
		t.Fatalf("ListInboundMessages() = %+v, %v", messages, err)
	}
	wantRaw := map[string]string{review.MessageID: reviewRaw, bank.MessageID: bankRaw}
	for _, message := range messages {
		if message.RawMessage != nil {
			t.Fatalf("summary returned raw mail for %s", message.ID)
		}
		if len(message.PayerID) != 64 {
			t.Fatalf("payer ID = %q, want a 64-character pseudonym", message.PayerID)
		}
		var stored []byte
		var version string
		var nonce []byte
		if err := repo.pool.QueryRow(ctx, `SELECT raw_message, raw_key_version, raw_nonce FROM inbound_messages WHERE id=$1`, message.ID).Scan(&stored, &version, &nonce); err != nil {
			t.Fatal(err)
		}
		plaintext := []byte(wantRaw[message.MessageID])
		if bytes.Contains(stored, plaintext) || version != "v1" || len(nonce) != 12 {
			t.Fatalf("stored raw metadata for %s = ciphertext %q, version %q, nonce length %d", message.ID, stored, version, len(nonce))
		}
		detail, found, err := repo.GetInboundMessage(ctx, tenant.ID, message.ID)
		if err != nil || !found || !bytes.Equal(detail.RawMessage, plaintext) {
			t.Fatalf("GetInboundMessage() raw = %q, found=%v, error=%v", detail.RawMessage, found, err)
		}
	}
}

func TestGetInboundMessageRejectsTruncatedCiphertext(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "truncated-ciphertext@example.com")
	if err := repo.RecordReview(ctx, retentionReview(tenant.ID, "<truncated@example.com>", "Payer", "payerkey", "raw evidence")); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET raw_message=''::bytea WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, found, err := repo.GetInboundMessage(ctx, tenant.ID, id); found || !errors.Is(err, domain.ErrInvalidRawMailCiphertext) {
		t.Fatalf("GetInboundMessage() = found %v, error %v, want invalid ciphertext", found, err)
	}
}

func TestStoreEncryptsLegacyRawMailWhenOpened(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "legacy-raw@example.com")
	legacy := []byte("legacy plaintext evidence")
	if err := repo.RecordReview(ctx, retentionReview(tenant.ID, "<legacy@example.com>", "Legacy Payer", "legacykey", string(legacy))); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	withLegacyRawWriteFixture(t, repo, func() error {
		_, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET raw_message=$2, raw_key_version=NULL, raw_nonce=NULL WHERE id=$1`, id, legacy)
		return err
	})

	cipher := retentionTestCipher(t, "v1", map[string][]byte{"v1": retentionTestKey(0x42)})
	reopened, err := New(ctx, os.Getenv("TEST_DATABASE_URL"), cipher, testPublicTokenKey(t))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer reopened.Close()
	var stored []byte
	var version string
	if err := repo.pool.QueryRow(ctx, `SELECT raw_message, raw_key_version FROM inbound_messages WHERE id=$1`, id).Scan(&stored, &version); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, legacy) || version != "v1" {
		t.Fatalf("legacy raw mail was not encrypted: version=%q ciphertext=%q", version, stored)
	}
	detail, found, err := reopened.GetInboundMessage(ctx, tenant.ID, id)
	if err != nil || !found || !bytes.Equal(detail.RawMessage, legacy) {
		t.Fatalf("reopened detail = %q, found=%v, error=%v", detail.RawMessage, found, err)
	}
}

func TestStoreEncryptsEmptyLegacyRawMail(t *testing.T) {
	repo := newTestStore(t)
	tenant := createOnboardingTenant(t, repo, "legacy-empty@example.com")
	legacy := []byte("legacy evidence")
	if err := repo.RecordReview(context.Background(), retentionReview(tenant.ID, "<legacy-empty@example.com>", "Payer", "payerkey", string(legacy))); err != nil {
		t.Fatal(err)
	}
	withLegacyRawWriteFixture(t, repo, func() error {
		_, err := repo.pool.Exec(context.Background(), `UPDATE inbound_messages SET raw_message=''::bytea, raw_key_version=NULL, raw_nonce=NULL WHERE tenant_id=$1`, tenant.ID)
		return err
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reopened, err := New(ctx, os.Getenv("TEST_DATABASE_URL"), testStoreCipher(t), testPublicTokenKey(t))
	if err != nil {
		t.Fatalf("New() could not finish empty legacy backfill: %v", err)
	}
	defer reopened.Close()
	var version string
	if err := repo.pool.QueryRow(ctx, `SELECT raw_key_version FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&version); err != nil || version != "v1" {
		t.Fatalf("empty legacy raw key version = %q, error=%v", version, err)
	}
}

func TestStoreOpenWaitsForLegacyRawEncryptionLock(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "legacy-lock@example.com")
	legacy := []byte("locked legacy evidence")
	if err := repo.RecordReview(ctx, retentionReview(tenant.ID, "<legacy-lock@example.com>", "Payer", "payerkey", string(legacy))); err != nil {
		t.Fatal(err)
	}
	var id string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	withLegacyRawWriteFixture(t, repo, func() error {
		_, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET raw_message=$2, raw_key_version=NULL, raw_nonce=NULL WHERE id=$1`, id, legacy)
		return err
	})
	tx, err := repo.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT id FROM inbound_messages WHERE id=$1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	type openResult struct {
		repo *Store
		err  error
	}
	opened := make(chan openResult, 1)
	cipher := testStoreCipher(t)
	go func() {
		store, err := New(ctx, os.Getenv("TEST_DATABASE_URL"), cipher, testPublicTokenKey(t))
		opened <- openResult{repo: store, err: err}
	}()
	var early *openResult
	select {
	case result := <-opened:
		early = &result
	case <-time.After(2 * time.Second):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if early != nil {
		if early.repo != nil {
			early.repo.Close()
		}
		t.Fatalf("Store opened before locked legacy raw mail was encrypted: %v", early.err)
	}
	select {
	case result := <-opened:
		if result.repo != nil {
			defer result.repo.Close()
		}
		if result.err != nil {
			t.Fatalf("Store open after lock release error = %v", result.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Store did not open after the legacy raw-mail lock was released")
	}
}

func TestRawMailKeyRotationUsesOldKeyAndWritesActiveVersion(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "rotate-raw@example.com")
	for i := 0; i < 2; i++ {
		raw := fmt.Sprintf("rotation evidence %d", i)
		if err := repo.RecordReview(ctx, retentionReview(tenant.ID, fmt.Sprintf("<rotate-%d@example.com>", i), "Payer", "payerkey", raw)); err != nil {
			t.Fatal(err)
		}
	}
	before := make(map[string][]byte)
	if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, raw_message FROM inbound_messages WHERE tenant_id=$1`, tenant.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var value []byte
			if err := rows.Scan(&id, &value); err != nil {
				return err
			}
			before[id] = append([]byte(nil), value...)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}

	v2 := retentionTestCipher(t, "v2", map[string][]byte{"v1": retentionTestKey(0x42), "v2": retentionTestKey(2)})
	rotated := &Store{pool: repo.pool, rawMailCipher: v2, publicTokenKey: testPublicTokenKey(t)}
	count, err := rotated.RotateRawMailKeys(ctx, tenant.ID, 100)
	if err != nil || count != 2 {
		t.Fatalf("RotateRawMailKeys() = %d, %v, want 2", count, err)
	}
	count, err = rotated.RotateRawMailKeys(ctx, tenant.ID, 100)
	if err != nil || count != 0 {
		t.Fatalf("second RotateRawMailKeys() = %d, %v, want 0", count, err)
	}
	for id, old := range before {
		var current []byte
		var version string
		if err := repo.pool.QueryRow(ctx, `SELECT raw_message, raw_key_version FROM inbound_messages WHERE id=$1`, id).Scan(&current, &version); err != nil {
			t.Fatal(err)
		}
		if version != "v2" || bytes.Equal(current, old) {
			t.Fatalf("rotated row %s = version %q, unchanged=%v", id, version, bytes.Equal(current, old))
		}
	}
	messages, err := rotated.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		detail, found, err := rotated.GetInboundMessage(ctx, tenant.ID, message.ID)
		if err != nil || !found || !bytes.Contains(detail.RawMessage, []byte("rotation evidence")) {
			t.Fatalf("rotated detail = %q, found=%v, error=%v", detail.RawMessage, found, err)
		}
	}
	entries, err := repo.ListAudit(ctx, tenant.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var rotations int
	for _, entry := range entries {
		if entry.Action == "raw_mail.key.rotate" {
			rotations++
		}
	}
	if rotations != 1 {
		t.Fatalf("rotation audit count = %d, want 1", rotations)
	}
}

func TestRawMailRotationFailureLeavesEveryCiphertextUnchanged(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "rotate-failure@example.com")
	for i := 0; i < 2; i++ {
		raw := fmt.Sprintf("atomic rotation %d", i)
		if err := repo.RecordReview(ctx, retentionReview(tenant.ID, fmt.Sprintf("<atomic-%d@example.com>", i), "Payer", "payerkey", raw)); err != nil {
			t.Fatal(err)
		}
	}
	var firstID string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1 ORDER BY received_at, id LIMIT 1`, tenant.ID).Scan(&firstID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=now()-interval '2 minutes' WHERE id=$1`, firstID); err != nil {
		t.Fatal(err)
	}
	var secondID string
	if err := repo.pool.QueryRow(ctx, `SELECT id::text FROM inbound_messages WHERE tenant_id=$1 AND id<>$1`, tenant.ID).Scan(&secondID); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET raw_nonce=decode(repeat('00',12),'hex') WHERE id=$1`, secondID); err != nil {
		t.Fatal(err)
	}
	before := make(map[string][]byte)
	for _, id := range []string{firstID, secondID} {
		var value []byte
		if err := repo.pool.QueryRow(ctx, `SELECT raw_message FROM inbound_messages WHERE id=$1`, id).Scan(&value); err != nil {
			t.Fatal(err)
		}
		before[id] = append([]byte(nil), value...)
	}

	v2 := retentionTestCipher(t, "v2", map[string][]byte{"v1": retentionTestKey(0x42), "v2": retentionTestKey(2)})
	rotated := &Store{pool: repo.pool, rawMailCipher: v2, publicTokenKey: testPublicTokenKey(t)}
	if _, err := rotated.RotateRawMailKeys(ctx, tenant.ID, 100); !errors.Is(err, domain.ErrInvalidRawMailCiphertext) {
		t.Fatalf("RotateRawMailKeys() error = %v, want invalid ciphertext", err)
	}
	for id, old := range before {
		var current []byte
		if err := repo.pool.QueryRow(ctx, `SELECT raw_message FROM inbound_messages WHERE id=$1`, id).Scan(&current); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(current, old) {
			t.Fatalf("failed rotation partially changed row %s", id)
		}
	}
}

func TestPurgeExpiredRawMailIsTenantScopedIdempotentAndPreservesParsedMetadata(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenantA := createOnboardingTenant(t, repo, "purge-a@example.com")
	tenantB := createOnboardingTenant(t, repo, "purge-b@example.com")
	oldRaw := "expired raw evidence"
	freshRaw := "fresh raw evidence"
	if err := repo.RecordReview(ctx, retentionReview(tenantA.ID, "<purge-old@example.com>", "Alice Payer", "payerkey", oldRaw)); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordReview(ctx, retentionReview(tenantA.ID, "<purge-fresh@example.com>", "Alice Payer", "payerkey", freshRaw)); err != nil {
		t.Fatal(err)
	}
	if err := repo.RecordReview(ctx, retentionReview(tenantB.ID, "<purge-b@example.com>", "Other Payer", "otherkey", oldRaw)); err != nil {
		t.Fatal(err)
	}
	ttlA, ttlB := int64(60), int64(120)
	if _, err := repo.UpdateTenantLifecycle(ctx, tenantA.ID, TenantLifecycleUpdate{RawRetentionSeconds: &ttlA}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.UpdateTenantLifecycle(ctx, tenantB.ID, TenantLifecycleUpdate{RawRetentionSeconds: &ttlB}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=$2 WHERE tenant_id=$1 AND message_id='<purge-old@example.com>'`, tenantA.ID, now.Add(-90*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=$2 WHERE tenant_id=$1`, tenantB.ID, now.Add(-90*time.Second)); err != nil {
		t.Fatal(err)
	}

	count, err := repo.PurgeRawMail(ctx, tenantA.ID, now, 100)
	if err != nil || count != 1 {
		t.Fatalf("PurgeRawMail(A) = %d, %v, want 1", count, err)
	}
	count, err = repo.PurgeRawMail(ctx, tenantA.ID, now, 100)
	if err != nil || count != 0 {
		t.Fatalf("second PurgeRawMail(A) = %d, %v, want 0", count, err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenantA.ID, "", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, message := range messages {
		detail, found, err := repo.GetInboundMessage(ctx, tenantA.ID, message.ID)
		if err != nil || !found {
			t.Fatalf("purged detail lookup = found %v, error %v", found, err)
		}
		if message.MessageID == "<purge-old@example.com>" {
			if len(detail.RawMessage) != 0 || detail.PayerName != "Alice Payer" || detail.AccountKey != "payerkey" || detail.Status != "REVIEW" {
				t.Fatalf("expired raw purge changed parsed metadata: %+v", detail)
			}
		} else if !bytes.Equal(detail.RawMessage, []byte(freshRaw)) {
			t.Fatalf("fresh raw mail was purged: %q", detail.RawMessage)
		}
	}
	var rawPresent bool
	if err := repo.pool.QueryRow(ctx, `SELECT raw_message IS NOT NULL FROM inbound_messages WHERE tenant_id=$1`, tenantB.ID).Scan(&rawPresent); err != nil {
		t.Fatal(err)
	}
	if !rawPresent {
		t.Fatal("tenant A purge deleted tenant B raw mail")
	}
	var quota int64
	if err := repo.pool.QueryRow(ctx, `SELECT review_storage_bytes FROM tenants WHERE id=$1`, tenantA.ID).Scan(&quota); err != nil {
		t.Fatal(err)
	}
	if quota != int64(len(freshRaw)) {
		t.Fatalf("review quota after purge = %d, want %d", quota, len(freshRaw))
	}
	entries, err := repo.ListAudit(ctx, tenantA.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var purges int
	for _, entry := range entries {
		if entry.Action == "raw_mail.purge" {
			purges++
		}
	}
	if purges != 1 {
		t.Fatalf("purge audit count = %d, want 1", purges)
	}
}

func TestParsedRetentionFollowsPlanAndPreservesRequiredMetadata(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "parsed-retention@example.com")
	created, ok, err := repo.TenantByID(ctx, tenant.ID)
	if err != nil || !ok || created.RawRetention != 30*24*time.Hour || created.ParsedRetention != 30*24*time.Hour {
		t.Fatalf("default retention = %+v, found=%v, error=%v", created, ok, err)
	}
	plan := "PRO"
	updated, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{Plan: &plan})
	if err != nil || updated.ParsedRetention != 90*24*time.Hour || updated.RawRetention != 30*24*time.Hour {
		t.Fatalf("PRO retention = %+v, error=%v", updated, err)
	}
	verifyTestAccount(t, repo, tenant.ID)
	bank := onboardingBankMessage(tenant.ID, "<parsed-bank@example.com>", 123456, time.Now().UTC())
	bank.Payment.PayerName = "Alice Payer"
	if _, err := repo.IngestBankMessage(ctx, bank); err != nil {
		t.Fatal(err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
	if err != nil || len(messages) != 1 {
		t.Fatalf("messages = %+v, %v", messages, err)
	}
	id, payerID := messages[0].ID, messages[0].PayerID
	now := time.Now().UTC()
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=$2 WHERE id=$1`, id, now.Add(-31*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if count, err := repo.PurgeRawMail(ctx, tenant.ID, now, 100); err != nil || count != 1 {
		t.Fatalf("raw purge = %d, %v", count, err)
	}
	detail, found, err := repo.GetInboundMessage(ctx, tenant.ID, id)
	if err != nil || !found || len(detail.RawMessage) != 0 || detail.PayerName != "Alice Payer" || detail.AccountSuffix != "4321" {
		t.Fatalf("raw purge removed parsed data too early: %+v, found=%v, error=%v", detail, found, err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=$2 WHERE id=$1`, id, now.Add(-91*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if count, err := repo.PurgeParsedData(ctx, tenant.ID, now, 100); err != nil || count != 1 {
		t.Fatalf("parsed purge = %d, %v", count, err)
	}
	if count, err := repo.PurgeParsedData(ctx, tenant.ID, now, 100); err != nil || count != 0 {
		t.Fatalf("second parsed purge = %d, %v", count, err)
	}
	detail, found, err = repo.GetInboundMessage(ctx, tenant.ID, id)
	if err != nil || !found {
		t.Fatalf("purged detail lookup = found %v, error %v", found, err)
	}
	if detail.PayerName != "" || detail.AccountKey != "" || detail.AccountSuffix != "" || detail.FromAddress != "" || len(detail.ToAddresses) != 0 || detail.MessageID != "" {
		t.Fatalf("parsed purge left payer-identifying fields: %+v", detail)
	}
	if detail.PayerID != payerID || detail.AmountCents == nil || *detail.AmountCents != 123456 || detail.Status != "UNMATCHED" || detail.Classification != string(domain.ReceivedTransfer) {
		t.Fatalf("parsed purge removed required metadata: %+v", detail)
	}
}

func TestDeletePayerDataIsScopedAuditedAndIdempotent(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenantA := createOnboardingTenant(t, repo, "delete-payer-a@example.com")
	tenantB := createOnboardingTenant(t, repo, "delete-payer-b@example.com")
	for i := 0; i < 2; i++ {
		raw := fmt.Sprintf("sensitive payer evidence %d", i)
		if err := repo.RecordReview(ctx, retentionReview(tenantA.ID, fmt.Sprintf("<payer-a-%d@example.com>", i), "Alice Payer", "sharedpayer", raw)); err != nil {
			t.Fatal(err)
		}
	}
	otherRaw := "other tenant payer evidence"
	if err := repo.RecordReview(ctx, retentionReview(tenantB.ID, "<payer-b@example.com>", "Alice Payer", "sharedpayer", otherRaw)); err != nil {
		t.Fatal(err)
	}
	messagesA, err := repo.ListInboundMessages(ctx, tenantA.ID, "", 10, 0)
	if err != nil || len(messagesA) != 2 {
		t.Fatalf("tenant A messages = %+v, %v", messagesA, err)
	}
	messagesB, err := repo.ListInboundMessages(ctx, tenantB.ID, "", 10, 0)
	if err != nil || len(messagesB) != 1 {
		t.Fatalf("tenant B messages = %+v, %v", messagesB, err)
	}
	payerA, payerB := messagesA[0].PayerID, messagesB[0].PayerID
	if payerA == payerB {
		t.Fatal("payer pseudonym is not tenant-scoped")
	}
	if result, err := repo.DeletePayerData(ctx, tenantB.ID, payerA); err != nil || result.DeletedMessages != 0 {
		t.Fatalf("cross-tenant deletion = %+v, %v", result, err)
	}
	result, err := repo.DeletePayerData(ctx, tenantA.ID, payerA)
	if err != nil || result.DeletedMessages != 2 {
		t.Fatalf("DeletePayerData() = %+v, %v, want 2 deleted", result, err)
	}
	result, err = repo.DeletePayerData(ctx, tenantA.ID, payerA)
	if err != nil || result.DeletedMessages != 0 {
		t.Fatalf("second DeletePayerData() = %+v, %v, want 0 deleted", result, err)
	}
	for _, message := range messagesA {
		detail, found, err := repo.GetInboundMessage(ctx, tenantA.ID, message.ID)
		if err != nil || !found {
			t.Fatalf("deleted detail lookup = found %v, error %v", found, err)
		}
		if len(detail.RawMessage) != 0 || detail.PayerName != "" || detail.AccountKey != "" || detail.MessageID != "" || detail.PayerID != payerA || detail.Status != "REVIEW" {
			t.Fatalf("payer deletion result = %+v", detail)
		}
	}
	other, found, err := repo.GetInboundMessage(ctx, tenantB.ID, messagesB[0].ID)
	if err != nil || !found || !bytes.Equal(other.RawMessage, []byte(otherRaw)) || other.PayerName != "Alice Payer" {
		t.Fatalf("other tenant was changed: %+v, found=%v, error=%v", other, found, err)
	}
	var quota int64
	if err := repo.pool.QueryRow(ctx, `SELECT review_storage_bytes FROM tenants WHERE id=$1`, tenantA.ID).Scan(&quota); err != nil || quota != 0 {
		t.Fatalf("tenant A quota after deletion = %d, error=%v", quota, err)
	}
	entries, err := repo.ListAudit(ctx, tenantA.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var deletions int
	for _, entry := range entries {
		if entry.Action == "payer.delete" {
			deletions++
			diff := fmt.Sprint(entry.Diff)
			if strings.Contains(diff, "Alice Payer") || strings.Contains(diff, "sharedpayer") || strings.Contains(diff, "sensitive payer evidence") {
				t.Fatalf("payer deletion audit leaked personal data: %+v", entry.Diff)
			}
		}
	}
	if deletions != 1 {
		t.Fatalf("payer deletion audit count = %d, want 1", deletions)
	}
	for _, invalid := range []string{"", "not-a-payer-id"} {
		if _, err := repo.DeletePayerData(ctx, tenantA.ID, invalid); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("DeletePayerData(%q) error = %v, want ErrInvalidInput", invalid, err)
		}
	}
}

func TestDeletePayerDataReportsRawBytesWithoutReviewQuota(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "payer-raw-bytes@example.com")
	verifyTestAccount(t, repo, tenant.ID)
	bank := onboardingBankMessage(tenant.ID, "<payer-raw-bytes@example.com>", 123456, time.Now().UTC())
	if _, err := repo.IngestBankMessage(ctx, bank); err != nil {
		t.Fatal(err)
	}
	messages, err := repo.ListInboundMessages(ctx, tenant.ID, "", 10, 0)
	if err != nil || len(messages) != 1 || messages[0].AccountSuffix != "4321" {
		t.Fatalf("messages = %+v, %v", messages, err)
	}
	result, err := repo.DeletePayerData(ctx, tenant.ID, messages[0].PayerID)
	if err != nil || result.DeletedMessages != 1 || result.RawBytes <= 0 {
		t.Fatalf("DeletePayerData() = %+v, %v, want deleted raw-byte evidence", result, err)
	}
	detail, found, err := repo.GetInboundMessage(ctx, tenant.ID, messages[0].ID)
	if err != nil || !found || detail.AccountSuffix != "" {
		t.Fatalf("payer deletion left account suffix: %+v, found=%v, error=%v", detail, found, err)
	}
}

func TestRetentionOperationsEnforceTenantRLS(t *testing.T) {
	adminRepo := newTestStore(t)
	ctx := context.Background()
	tenantA := createOnboardingTenant(t, adminRepo, "rls-retention-a@example.com")
	tenantB := createOnboardingTenant(t, adminRepo, "rls-retention-b@example.com")
	if err := adminRepo.RecordReview(ctx, retentionReview(tenantA.ID, "<rls-retention-a@example.com>", "Payer A", "payera", "tenant A raw")); err != nil {
		t.Fatal(err)
	}
	if err := adminRepo.RecordReview(ctx, retentionReview(tenantB.ID, "<rls-retention-b@example.com>", "Payer B", "payerb", "tenant B raw")); err != nil {
		t.Fatal(err)
	}
	messagesA, err := adminRepo.ListInboundMessages(ctx, tenantA.ID, "", 10, 0)
	if err != nil || len(messagesA) != 1 {
		t.Fatalf("tenant A messages = %+v, %v", messagesA, err)
	}
	messagesB, err := adminRepo.ListInboundMessages(ctx, tenantB.ID, "", 10, 0)
	if err != nil || len(messagesB) != 1 {
		t.Fatalf("tenant B messages = %+v, %v", messagesB, err)
	}
	ttl := int64(60)
	for _, tenantID := range []string{tenantA.ID, tenantB.ID} {
		if _, err := adminRepo.UpdateTenantLifecycle(ctx, tenantID, TenantLifecycleUpdate{RawRetentionSeconds: &ttl}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	if _, err := adminRepo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=$1::timestamptz WHERE tenant_id IN ($2, $3)`, now.Add(-2*time.Minute), tenantA.ID, tenantB.ID); err != nil {
		t.Fatal(err)
	}
	app := &Store{pool: openRLSRolePool(t, adminRepo.pool), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	if result, err := app.DeletePayerData(ctx, tenantA.ID, messagesB[0].PayerID); err != nil || result.DeletedMessages != 0 {
		t.Fatalf("cross-tenant payer deletion = %+v, %v", result, err)
	}
	if count, err := app.PurgeRawMail(ctx, tenantA.ID, now, 100); err != nil || count != 1 {
		t.Fatalf("tenant A raw purge = %d, %v", count, err)
	}
	detailB, found, err := app.GetInboundMessage(ctx, tenantB.ID, messagesB[0].ID)
	if err != nil || !found || !bytes.Equal(detailB.RawMessage, []byte("tenant B raw")) {
		t.Fatalf("tenant A operations changed tenant B: %+v, found=%v, error=%v", detailB, found, err)
	}
	if result, err := app.DeletePayerData(ctx, tenantB.ID, messagesB[0].PayerID); err != nil || result.DeletedMessages != 1 {
		t.Fatalf("tenant B payer deletion = %+v, %v", result, err)
	}
}

func TestRetentionJobPurgesExpiredRawEvenWhenRotationKeyIsMissing(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "retention-missing-key@example.com")
	if err := repo.RecordReview(ctx, retentionReview(tenant.ID, "<missing-key@example.com>", "Payer", "payerkey", "expired evidence")); err != nil {
		t.Fatal(err)
	}
	ttl := int64(60)
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{RawRetentionSeconds: &ttl}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=now()-interval '2 minutes' WHERE tenant_id=$1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	withoutOldKey := retentionTestCipher(t, "v2", map[string][]byte{"v2": retentionTestKey(2)})
	rotated := &Store{pool: repo.pool, rawMailCipher: withoutOldKey, publicTokenKey: testPublicTokenKey(t)}
	job, err := retention.NewJob(rotated, retention.Config{PollInterval: time.Hour, BatchSize: 100, TenantLimit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := job.RunOnce(ctx); !errors.Is(err, domain.ErrUnknownRawMailKeyVersion) {
		t.Fatalf("RunOnce() error = %v, want missing key version", err)
	}
	var rawPresent bool
	if err := repo.pool.QueryRow(ctx, `SELECT raw_message IS NOT NULL FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&rawPresent); err != nil || rawPresent {
		t.Fatalf("rotation failure blocked expired raw-mail purge: present=%v, error=%v", rawPresent, err)
	}
}

func TestRetentionJobRunOnceRotatesAndPurgesRealMail(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createOnboardingTenant(t, repo, "retention-job@example.com")
	if err := repo.RecordReview(ctx, retentionReview(tenant.ID, "<retention-job@example.com>", "Payer", "payerkey", "job evidence")); err != nil {
		t.Fatal(err)
	}
	ttl := int64(60)
	if _, err := repo.UpdateTenantLifecycle(ctx, tenant.ID, TenantLifecycleUpdate{RawRetentionSeconds: &ttl}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.pool.Exec(ctx, `UPDATE inbound_messages SET received_at=now()-interval '2 minutes' WHERE tenant_id=$1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	v2 := retentionTestCipher(t, "v2", map[string][]byte{"v1": retentionTestKey(0x42), "v2": retentionTestKey(2)})
	rotated := &Store{pool: repo.pool, rawMailCipher: v2, publicTokenKey: testPublicTokenKey(t)}
	job, err := retention.NewJob(rotated, retention.Config{PollInterval: time.Hour, BatchSize: 100, TenantLimit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if err := job.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	var rawPresent bool
	if err := repo.pool.QueryRow(ctx, `SELECT raw_message IS NOT NULL FROM inbound_messages WHERE tenant_id=$1`, tenant.ID).Scan(&rawPresent); err != nil || rawPresent {
		t.Fatalf("retention job left expired raw mail: present=%v, error=%v", rawPresent, err)
	}
	entries, err := repo.ListAudit(ctx, tenant.ID, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	actions := make(map[string]bool)
	for _, entry := range entries {
		actions[entry.Action] = true
	}
	if !actions["raw_mail.key.rotate"] || !actions["raw_mail.purge"] {
		t.Fatalf("retention job audit actions = %+v", actions)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := job.RunOnce(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce(canceled) error = %v, want context.Canceled", err)
	}
}
