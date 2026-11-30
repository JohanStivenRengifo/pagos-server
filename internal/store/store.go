package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

type Store struct {
	pool          *pgxpool.Pool
	rawMailCipher domain.RawMailCipher
}

func New(ctx context.Context, databaseURL string, rawMailCipher domain.RawMailCipher) (*Store, error) {
	if rawMailCipher == nil || rawMailCipher.ActiveKeyVersion() == "" {
		return nil, fmt.Errorf("raw-mail cipher is required")
	}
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
	if err := Migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	store := &Store{pool: pool, rawMailCipher: rawMailCipher}
	if err := store.encryptLegacyRawMail(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("encrypt legacy raw mail: %w", err)
	}
	return store, nil
}

func (s *Store) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

func (s *Store) Close() {
	s.pool.Close()
}
