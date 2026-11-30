package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

func (s *Store) ValidateRuntimeRole(ctx context.Context) error {
	var role string
	var superuser, bypassRLS, createRole, createDatabase bool
	if err := s.pool.QueryRow(ctx, `
		SELECT current_user, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb
		FROM pg_roles
		WHERE rolname=current_user`).Scan(&role, &superuser, &bypassRLS, &createRole, &createDatabase); err != nil {
		return fmt.Errorf("inspect runtime database role: %w", err)
	}
	if superuser || bypassRLS {
		return fmt.Errorf("runtime database role %q must be NOSUPERUSER and NOBYPASSRLS (superuser=%t, bypassrls=%t)", role, superuser, bypassRLS)
	}
	if createRole || createDatabase {
		return fmt.Errorf("runtime database role %q must be NOCREATEROLE and NOCREATEDB (createrole=%t, createdb=%t)", role, createRole, createDatabase)
	}

	const userTables = `
		pg_tables
		WHERE schemaname <> 'pg_catalog'
		  AND schemaname <> 'information_schema'
		  AND schemaname NOT LIKE 'pg_toast%'
		  AND schemaname NOT LIKE 'pg_temp_%'`
	var ownedTables []string
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(array_agg(schemaname || '.' || tablename ORDER BY schemaname, tablename), ARRAY[]::text[])
		FROM `+userTables+` AND tableowner=current_user`).Scan(&ownedTables); err != nil {
		return fmt.Errorf("inspect runtime table ownership: %w", err)
	}
	if len(ownedTables) != 0 {
		return fmt.Errorf("runtime database role %q owns application tables: %s", role, strings.Join(ownedTables, ", "))
	}

	var inheritedSuperusers, inheritedBypassRLS, inheritedRoleCreators, inheritedDatabaseCreators []string
	if err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE reachable(oid) AS (
			SELECT oid FROM pg_roles WHERE rolname=current_user
			UNION
			SELECT membership.roleid
			FROM pg_auth_members membership
			JOIN reachable ON reachable.oid=membership.member
		)
		SELECT
			COALESCE(array_agg(DISTINCT granted.rolname) FILTER (WHERE granted.rolsuper), ARRAY[]::text[]),
			COALESCE(array_agg(DISTINCT granted.rolname) FILTER (WHERE granted.rolbypassrls), ARRAY[]::text[]),
			COALESCE(array_agg(DISTINCT granted.rolname) FILTER (WHERE granted.rolcreaterole), ARRAY[]::text[]),
			COALESCE(array_agg(DISTINCT granted.rolname) FILTER (WHERE granted.rolcreatedb), ARRAY[]::text[])
		FROM reachable
		JOIN pg_roles granted ON granted.oid=reachable.oid
		WHERE reachable.oid <> (SELECT oid FROM pg_roles WHERE rolname=current_user)`).Scan(
		&inheritedSuperusers, &inheritedBypassRLS, &inheritedRoleCreators, &inheritedDatabaseCreators,
	); err != nil {
		return fmt.Errorf("inspect runtime role memberships: %w", err)
	}
	for _, check := range []struct {
		attribute string
		roles     []string
	}{
		{"SUPERUSER", inheritedSuperusers},
		{"BYPASSRLS", inheritedBypassRLS},
		{"CREATEROLE", inheritedRoleCreators},
		{"CREATEDB", inheritedDatabaseCreators},
	} {
		if len(check.roles) != 0 {
			return fmt.Errorf("runtime database role %q cannot inherit %s privileges from roles: %s", role, check.attribute, strings.Join(check.roles, ", "))
		}
	}

	var inheritedOwners []string
	if err := s.pool.QueryRow(ctx, `
		WITH RECURSIVE reachable(oid) AS (
			SELECT oid FROM pg_roles WHERE rolname=current_user
			UNION
			SELECT membership.roleid
			FROM pg_auth_members membership
			JOIN reachable ON reachable.oid=membership.member
		), application_owners AS (
			SELECT DISTINCT (tableowner::regrole)::oid AS owner_oid FROM `+userTables+`
		)
		SELECT COALESCE(array_agg(DISTINCT granted.rolname), ARRAY[]::text[])
		FROM reachable
		JOIN pg_roles granted ON granted.oid=reachable.oid
		JOIN application_owners ON application_owners.owner_oid=granted.oid
		WHERE reachable.oid <> (SELECT oid FROM pg_roles WHERE rolname=current_user)`).Scan(&inheritedOwners); err != nil {
		return fmt.Errorf("inspect inherited runtime table ownership: %w", err)
	}
	if len(inheritedOwners) != 0 {
		return fmt.Errorf("runtime database role %q cannot inherit application table owner privileges from roles: %s", role, strings.Join(inheritedOwners, ", "))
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
