package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

type Store struct {
	pool           *pgxpool.Pool
	rawMailCipher  domain.RawMailCipher
	publicTokenKey []byte
}

func New(ctx context.Context, databaseURL string, rawMailCipher domain.RawMailCipher, publicTokenKey []byte) (*Store, error) {
	if err := validateRawMailCipher(rawMailCipher); err != nil {
		return nil, err
	}
	if err := validatePublicTokenKey(publicTokenKey); err != nil {
		return nil, err
	}
	pool, err := openPool(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	if err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	store := &Store{pool: pool, rawMailCipher: rawMailCipher, publicTokenKey: append([]byte(nil), publicTokenKey...)}
	if err := store.encryptLegacyRawMail(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("encrypt legacy raw mail: %w", err)
	}
	return store, nil
}

// MigrateAndBackfill prepares the schema with the migration owner and closes that
// privileged pool before the runtime pool is opened.
func MigrateAndBackfill(ctx context.Context, migrationDatabaseURL string, rawMailCipher domain.RawMailCipher, publicTokenKey []byte) error {
	if err := validateRawMailCipher(rawMailCipher); err != nil {
		return err
	}
	if err := validatePublicTokenKey(publicTokenKey); err != nil {
		return err
	}
	pool, err := openPool(ctx, migrationDatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := Migrate(ctx, pool); err != nil {
		return err
	}
	store := &Store{pool: pool, rawMailCipher: rawMailCipher, publicTokenKey: append([]byte(nil), publicTokenKey...)}
	if err := store.encryptLegacyRawMail(ctx); err != nil {
		return fmt.Errorf("encrypt legacy raw mail: %w", err)
	}
	return nil
}

// NewRuntime opens only the DML pool. Production must call MigrateAndBackfill
// with the owner role first; tests can still use New for the combined flow.
func NewRuntime(ctx context.Context, databaseURL string, rawMailCipher domain.RawMailCipher, publicTokenKey []byte) (*Store, error) {
	if err := validateRawMailCipher(rawMailCipher); err != nil {
		return nil, err
	}
	if err := validatePublicTokenKey(publicTokenKey); err != nil {
		return nil, err
	}
	pool, err := openPool(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	store := &Store{pool: pool, rawMailCipher: rawMailCipher, publicTokenKey: append([]byte(nil), publicTokenKey...)}
	if err := store.ValidateRuntimeRole(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return store, nil
}

func validateRawMailCipher(rawMailCipher domain.RawMailCipher) error {
	if rawMailCipher == nil || rawMailCipher.ActiveKeyVersion() == "" {
		return fmt.Errorf("raw-mail cipher is required")
	}
	return nil
}

func validatePublicTokenKey(key []byte) error {
	if len(key) != 32 {
		return fmt.Errorf("public token key must contain exactly 32 bytes")
	}
	return nil
}

func openPool(ctx context.Context, databaseURL string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database URL: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) Close() {
	s.pool.Close()
}
