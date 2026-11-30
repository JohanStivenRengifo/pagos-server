package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

var _ domain.RetentionRepository = (*Store)(nil)

func (s *Store) RetentionTenantIDs(ctx context.Context, after string, limit int) ([]string, error) {
	if limit < 1 || limit > 1000 {
		return nil, fmt.Errorf("%w: invalid retention tenant limit", ErrInvalidInput)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text FROM tenants
		WHERE ($1='' OR id>$1::uuid)
		ORDER BY id LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) encryptLegacyRawMail(ctx context.Context) error {
	after := ""
	for {
		tenantIDs, err := s.RetentionTenantIDs(ctx, after, 100)
		if err != nil {
			return err
		}
		for _, tenantID := range tenantIDs {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
				encrypted := 0
				for {
					rows, err := tx.Query(ctx, `
						SELECT id::text, raw_message, raw_message IS NOT NULL, COALESCE(account_key, '')
						FROM inbound_messages
						WHERE tenant_id=$1 AND (
							(raw_message IS NOT NULL AND raw_key_version IS NULL)
							OR (payer_id IS NULL AND account_key IS NOT NULL AND account_key <> '')
						)
						ORDER BY received_at, id
						LIMIT 100
						FOR UPDATE`, tenantID)
					if err != nil {
						return err
					}
					type legacyRow struct {
						id         string
						raw        []byte
						hasRaw     bool
						accountKey string
					}
					batch := make([]legacyRow, 0, 100)
					for rows.Next() {
						var row legacyRow
						if err := rows.Scan(&row.id, &row.raw, &row.hasRaw, &row.accountKey); err != nil {
							rows.Close()
							return err
						}
						batch = append(batch, row)
					}
					if err := rows.Err(); err != nil {
						rows.Close()
						return err
					}
					rows.Close()
					for _, row := range batch {
						if row.hasRaw {
							value, err := s.rawMailCipher.Encrypt(row.raw)
							if err != nil {
								return fmt.Errorf("encrypt raw message %s: %w", row.id, err)
							}
							if _, err := tx.Exec(ctx, `
								UPDATE inbound_messages
								SET raw_message=$2, raw_key_version=$3, raw_nonce=$4
								WHERE tenant_id=$1 AND id=$5 AND raw_key_version IS NULL`,
								tenantID, value.Ciphertext, value.KeyVersion, value.Nonce, row.id); err != nil {
								return err
							}
							encrypted++
						}
						if row.accountKey != "" {
							payerID := payerPseudonym(tenantID, row.accountKey)
							if _, err := tx.Exec(ctx, `
								UPDATE inbound_messages SET payer_id=$2
								WHERE tenant_id=$1 AND id=$3 AND payer_id IS NULL`, tenantID, payerID, row.id); err != nil {
								return err
							}
						}
					}
					if len(batch) < 100 {
						break
					}
				}
				if encrypted > 0 {
					return writeAuditTx(ctx, tx, tenantID, "raw_mail.encrypt", "tenant", tenantID, map[string]any{
						"messages": encrypted, "key_version": s.rawMailCipher.ActiveKeyVersion(),
					})
				}
				return nil
			}); err != nil {
				return err
			}
		}
		if len(tenantIDs) < 100 {
			return nil
		}
		after = tenantIDs[len(tenantIDs)-1]
	}
}

func (s *Store) RotateRawMailKeys(ctx context.Context, tenantID string, limit int) (int, error) {
	if limit < 1 || limit > 1000 || s.rawMailCipher == nil {
		return 0, fmt.Errorf("%w: invalid raw-mail rotation configuration", ErrInvalidInput)
	}
	activeVersion := s.rawMailCipher.ActiveKeyVersion()
	rotated := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text, raw_message, raw_key_version, raw_nonce
			FROM inbound_messages
			WHERE tenant_id=$1 AND raw_message IS NOT NULL AND raw_key_version IS DISTINCT FROM $2
			ORDER BY received_at, id
			LIMIT $3
			FOR UPDATE SKIP LOCKED`, tenantID, activeVersion, limit)
		if err != nil {
			return err
		}
		type row struct {
			id         string
			ciphertext []byte
			version    string
			nonce      []byte
		}
		batch := make([]row, 0, limit)
		for rows.Next() {
			var value row
			if err := rows.Scan(&value.id, &value.ciphertext, &value.version, &value.nonce); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, value)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		versions := make(map[string]int)
		for _, value := range batch {
			plaintext, err := s.rawMailCipher.Decrypt(domain.RawMailCiphertext{
				KeyVersion: value.version, Nonce: value.nonce, Ciphertext: value.ciphertext,
			})
			if err != nil {
				return fmt.Errorf("decrypt raw message %s: %w", value.id, err)
			}
			encrypted, err := s.rawMailCipher.Encrypt(plaintext)
			if err != nil {
				return fmt.Errorf("re-encrypt raw message %s: %w", value.id, err)
			}
			tag, err := tx.Exec(ctx, `
				UPDATE inbound_messages
				SET raw_message=$2, raw_key_version=$3, raw_nonce=$4
				WHERE tenant_id=$1 AND id=$5 AND raw_key_version IS DISTINCT FROM $6`,
				tenantID, encrypted.Ciphertext, encrypted.KeyVersion, encrypted.Nonce, value.id, activeVersion)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("raw-mail rotation row changed concurrently")
			}
			versions[value.version]++
			rotated++
		}
		if rotated > 0 {
			return writeAuditTx(ctx, tx, tenantID, "raw_mail.key.rotate", "tenant", tenantID, map[string]any{
				"messages": rotated, "from_versions": versions, "key_version": activeVersion,
			})
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return rotated, nil
}

func (s *Store) PurgeRawMail(ctx context.Context, tenantID string, now time.Time, limit int) (int, error) {
	if now.IsZero() || limit < 1 || limit > 1000 {
		return 0, fmt.Errorf("%w: invalid raw-mail purge configuration", ErrInvalidInput)
	}
	now = now.UTC()
	purged := 0
	var quotaBytes, rawBytes int64
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text, raw_quota_bytes, octet_length(raw_message)
			FROM inbound_messages
			WHERE tenant_id=$1 AND raw_message IS NOT NULL
			  AND received_at <= $2::timestamptz - make_interval(secs => (SELECT raw_retention_seconds FROM tenants WHERE id=$1))
			ORDER BY received_at, id
			LIMIT $3
			FOR UPDATE SKIP LOCKED`, tenantID, now, limit)
		if err != nil {
			return err
		}
		ids := make([]string, 0, limit)
		for rows.Next() {
			var id string
			var quota, evidence int64
			if err := rows.Scan(&id, &quota, &evidence); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			quotaBytes += quota
			rawBytes += evidence
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range ids {
			tag, err := tx.Exec(ctx, `
				UPDATE inbound_messages
				SET raw_message=NULL, raw_key_version=NULL, raw_nonce=NULL,
					raw_quota_bytes=0, raw_purged_at=$2
				WHERE tenant_id=$1 AND id=$3 AND raw_message IS NOT NULL`, tenantID, now, id)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("raw-mail purge row changed concurrently")
			}
		}
		purged = len(ids)
		if purged == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, `
			UPDATE tenants SET review_storage_bytes=review_storage_bytes-$2 WHERE id=$1`, tenantID, quotaBytes); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "raw_mail.purge", "tenant", tenantID, map[string]any{
			"messages": purged, "raw_bytes": rawBytes, "quota_bytes": quotaBytes, "purged_at": now,
		})
	})
	if err != nil {
		return 0, err
	}
	return purged, nil
}

func (s *Store) PurgeParsedData(ctx context.Context, tenantID string, now time.Time, limit int) (int, error) {
	if now.IsZero() || limit < 1 || limit > 1000 {
		return 0, fmt.Errorf("%w: invalid parsed-data purge configuration", ErrInvalidInput)
	}
	now = now.UTC()
	purged := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := lockTenant(ctx, tx, tenantID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text FROM inbound_messages
			WHERE tenant_id=$1 AND parsed_purged_at IS NULL
			  AND received_at <= $2::timestamptz - make_interval(secs => (SELECT parsed_retention_seconds FROM tenants WHERE id=$1))
			ORDER BY received_at, id
			LIMIT $3
			FOR UPDATE SKIP LOCKED`, tenantID, now, limit)
		if err != nil {
			return err
		}
		ids := make([]string, 0, limit)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, id := range ids {
			tag, err := tx.Exec(ctx, `
				UPDATE inbound_messages
				SET payer_name=NULL, account_key=NULL, account_suffix=NULL, from_address=NULL,
					to_addresses='{}', message_id=NULL, parsed_purged_at=$2
				WHERE tenant_id=$1 AND id=$3 AND parsed_purged_at IS NULL`, tenantID, now, id)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("parsed-data purge row changed concurrently")
			}
		}
		purged = len(ids)
		if purged == 0 {
			return nil
		}
		return writeAuditTx(ctx, tx, tenantID, "parsed_data.purge", "tenant", tenantID, map[string]any{
			"messages": purged, "purged_at": now,
		})
	})
	if err != nil {
		return 0, err
	}
	return purged, nil
}

func (s *Store) DeletePayerData(ctx context.Context, tenantID, payerID string) (domain.PayerDeletionResult, error) {
	if !validPayerID(payerID) {
		return domain.PayerDeletionResult{}, fmt.Errorf("%w: invalid payer ID", ErrInvalidInput)
	}
	result := domain.PayerDeletionResult{}
	now := time.Now().UTC()
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return domain.ErrTenantSuspended
		}
		var quotaRelease int64
		rows, err := tx.Query(ctx, `
			SELECT id::text, raw_message IS NOT NULL, COALESCE(octet_length(raw_message), 0), raw_quota_bytes, parsed_purged_at IS NULL
			FROM inbound_messages
			WHERE tenant_id=$1 AND payer_id=$2
			ORDER BY id
			FOR UPDATE`, tenantID, payerID)
		if err != nil {
			return err
		}
		ids := make([]string, 0)
		for rows.Next() {
			var id string
			var hasRaw, needsParsedDeletion bool
			var evidence, quota int64
			if err := rows.Scan(&id, &hasRaw, &evidence, &quota, &needsParsedDeletion); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
			if hasRaw || needsParsedDeletion {
				result.DeletedMessages++
			}
			if hasRaw {
				result.RawBytes += evidence
				quotaRelease += quota
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		for _, id := range ids {
			if _, err := tx.Exec(ctx, `
				UPDATE inbound_messages
				SET payer_name=NULL, account_key=NULL, account_suffix=NULL, from_address=NULL,
					to_addresses='{}', message_id=NULL,
					raw_message=NULL, raw_key_version=NULL, raw_nonce=NULL,
					raw_quota_bytes=0, raw_purged_at=COALESCE(raw_purged_at, $2),
					parsed_purged_at=COALESCE(parsed_purged_at, $2)
				WHERE tenant_id=$1 AND id=$3`, tenantID, now, id); err != nil {
				return err
			}
		}
		if quotaRelease > 0 {
			if _, err := tx.Exec(ctx, `
				UPDATE tenants SET review_storage_bytes=review_storage_bytes-$2 WHERE id=$1`, tenantID, quotaRelease); err != nil {
				return err
			}
		}
		if result.DeletedMessages == 0 {
			return nil
		}
		return writeAuditTx(ctx, tx, tenantID, "payer.delete", "payer", payerID, map[string]any{
			"matched_messages": len(ids), "deleted_messages": result.DeletedMessages,
			"raw_bytes": result.RawBytes, "quota_bytes": quotaRelease,
		})
	})
	if err != nil {
		return domain.PayerDeletionResult{}, err
	}
	return result, nil
}

func lockTenant(ctx context.Context, tx pgx.Tx, tenantID string) (domain.TenantStatus, error) {
	var status domain.TenantStatus
	err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrTenantNotFound
	}
	return status, err
}

func payerPseudonym(tenantID, accountKey string) string {
	identity := strings.ToLower(strings.TrimSpace(tenantID + "\x00" + accountKey))
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

func validPayerID(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
