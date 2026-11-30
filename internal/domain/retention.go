package domain

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidRawMailCiphertext = errors.New("invalid raw-mail ciphertext")
	ErrUnknownRawMailKeyVersion = errors.New("unknown raw-mail key version")
	ErrRawMailNotEncrypted      = errors.New("raw mail is not encrypted")
)

const (
	DefaultRawMailRetention    = 30 * 24 * time.Hour
	DefaultParsedDataRetention = 30 * 24 * time.Hour
)

type RawMailCiphertext struct {
	KeyVersion string
	Nonce      []byte
	Ciphertext []byte
}

type RawMailCipher interface {
	ActiveKeyVersion() string
	Encrypt(plaintext []byte) (RawMailCiphertext, error)
	Decrypt(ciphertext RawMailCiphertext) ([]byte, error)
}

type PayerDeletionResult struct {
	DeletedMessages int
	RawBytes        int64
}

type RetentionRepository interface {
	RetentionTenantIDs(ctx context.Context, after string, limit int) ([]string, error)
	RotateRawMailKeys(ctx context.Context, tenantID string, limit int) (int, error)
	PurgeRawMail(ctx context.Context, tenantID string, now time.Time, limit int) (int, error)
	PurgeParsedData(ctx context.Context, tenantID string, now time.Time, limit int) (int, error)
	DeletePayerData(ctx context.Context, tenantID, payerID string) (PayerDeletionResult, error)
}
