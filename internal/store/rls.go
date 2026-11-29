package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ValidateRuntimeRole(ctx context.Context) error {
	var role string
	var superuser, bypassRLS bool
	if err := s.pool.QueryRow(ctx, `
		SELECT current_user, rolsuper, rolbypassrls
		FROM pg_roles
		WHERE rolname=current_user`).Scan(&role, &superuser, &bypassRLS); err != nil {
		return fmt.Errorf("inspect runtime database role: %w", err)
	}
	if superuser || bypassRLS {
		return fmt.Errorf("runtime database role %q must be NOSUPERUSER and NOBYPASSRLS (superuser=%t, bypassrls=%t)", role, superuser, bypassRLS)
	}
	return nil
}

func (s *Store) withTenantTx(ctx context.Context, tenantID string, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Parameterized equivalent of SET LOCAL app.tenant_id = $1.
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
