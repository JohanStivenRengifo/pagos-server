package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pagos/internal/domain"
)

type apiKeySecret struct {
	token  string
	prefix string
	hash   [sha256.Size]byte
}

func generateAPIKeySecret() (apiKeySecret, error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return apiKeySecret{}, fmt.Errorf("generate API key: %w", err)
	}
	var visible [4]byte
	if _, err := rand.Read(visible[:]); err != nil {
		return apiKeySecret{}, fmt.Errorf("generate API key prefix: %w", err)
	}
	prefix := "pag_" + hex.EncodeToString(visible[:])
	token := prefix + "_" + hex.EncodeToString(secret[:])
	hash := sha256.Sum256([]byte(token))
	return apiKeySecret{token: token, prefix: prefix, hash: hash}, nil
}

func (s *Store) ResolveAPIKey(ctx context.Context, key string) (APIKeyResolution, bool, error) {
	if key == "" {
		return APIKeyResolution{}, false, nil
	}
	hash := sha256.Sum256([]byte(key))
	hashHex := hex.EncodeToString(hash[:])

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return APIKeyResolution{}, false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.api_key_hash', $1, true)`, hashHex); err != nil {
		return APIKeyResolution{}, false, err
	}
	var resolution APIKeyResolution
	err = tx.QueryRow(ctx, `
		SELECT k.tenant_id::text, k.id::text, k.scopes, COALESCE(k.created_by_user_id::text, '')
		FROM api_keys k
		JOIN tenants t ON t.id=k.tenant_id
		WHERE k.key_hash=$1 AND k.revoked_at IS NULL`, hash[:]).Scan(
		&resolution.Tenant.ID, &resolution.KeyID, &resolution.Scopes, &resolution.UserID,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIKeyResolution{}, false, nil
	}
	if err != nil {
		return APIKeyResolution{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return APIKeyResolution{}, false, err
	}

	err = s.withTenantTx(ctx, resolution.Tenant.ID, func(tenantTx pgx.Tx) error {
		tag, err := tenantTx.Exec(ctx, `
			UPDATE api_keys SET last_used_at=now()
			WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, resolution.Tenant.ID, resolution.KeyID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errAPIKeyNotResolved
		}
		tenant, err := tenantByIDInTx(ctx, tenantTx, resolution.Tenant.ID)
		if err != nil {
			return err
		}
		resolution.Tenant = tenant
		if resolution.UserID != "" {
			err := tenantTx.QueryRow(ctx, `
				SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`,
				resolution.Tenant.ID, resolution.UserID).Scan(&resolution.Role)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, errAPIKeyNotResolved) {
		return APIKeyResolution{}, false, nil
	}
	return resolution, err == nil, err
}

var errAPIKeyNotResolved = errors.New("API key is no longer resolvable")

func tenantByIDInTx(ctx context.Context, tx pgx.Tx, tenantID string) (Tenant, error) {
	var tenant Tenant
	var ttlSeconds, graceSeconds int64
	err := tx.QueryRow(ctx, `
		SELECT id, registered_email, account_suffix, intent_ttl_seconds,
			grace_window_seconds, email_provider, mail_policies
		FROM tenants WHERE id=$1`, tenantID).Scan(
		&tenant.ID, &tenant.RegisteredEmail, &tenant.AccountSuffix, &ttlSeconds,
		&graceSeconds, &tenant.EmailProvider, &tenant.MailPolicies,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, ErrTenantNotFound
	}
	if err != nil {
		return Tenant{}, err
	}
	tenant.IntentTTL = time.Duration(ttlSeconds) * time.Second
	tenant.GraceWindow = time.Duration(graceSeconds) * time.Second
	rows, err := tx.Query(ctx, `
		SELECT id, tenant_id, bank, acct_last4, account_key
		FROM tenant_accounts WHERE tenant_id=$1 ORDER BY created_at`, tenantID)
	if err != nil {
		return Tenant{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var account TenantAccount
		if err := rows.Scan(&account.ID, &account.TenantID, &account.Bank, &account.Last4, &account.Key); err != nil {
			return Tenant{}, err
		}
		tenant.Accounts = append(tenant.Accounts, account)
	}
	return tenant, rows.Err()
}

func (s *Store) CreateUser(ctx context.Context, input NewUser) (User, error) {
	email, err := canonicalEmail(input.Email)
	if err != nil {
		return User{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	displayName := strings.TrimSpace(input.DisplayName)
	if len(displayName) > 120 {
		return User{}, fmt.Errorf("%w: display name is too long", ErrInvalidInput)
	}
	var user User
	err = s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			INSERT INTO users (tenant_id, email, display_name)
			VALUES ($1, $2, $3)
			RETURNING id, tenant_id, email, display_name, created_at`,
			input.TenantID, email, displayName).Scan(
			&user.ID, &user.TenantID, &user.Email, &user.DisplayName, &user.CreatedAt,
		)
		if err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, input.TenantID, "user.create", "user", user.ID, map[string]any{
			"email": email, "display_name": displayName,
		})
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "uq_users_tenant_email" {
			return User{}, ErrUserExists
		}
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return User{}, ErrTenantNotFound
		}
		return User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

func (s *Store) ListUsers(ctx context.Context, tenantID string) ([]User, error) {
	users := make([]User, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, email, display_name, created_at
			FROM users WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var user User
			if err := rows.Scan(&user.ID, &user.TenantID, &user.Email, &user.DisplayName, &user.CreatedAt); err != nil {
				return err
			}
			users = append(users, user)
		}
		return rows.Err()
	})
	return users, err
}

func (s *Store) CreateMembership(ctx context.Context, input NewMembership) (Membership, error) {
	if !input.Role.Valid() {
		return Membership{}, fmt.Errorf("%w: invalid role", ErrInvalidInput)
	}
	var membership Membership
	err := s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE tenant_id=$1 AND id=$2)`, input.TenantID, input.UserID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrUserNotFound
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO memberships (tenant_id, user_id, role)
			VALUES ($1, $2, $3)
			RETURNING id, tenant_id, user_id, role, created_at`,
			input.TenantID, input.UserID, input.Role).Scan(
			&membership.ID, &membership.TenantID, &membership.UserID, &membership.Role, &membership.CreatedAt,
		)
		if err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, input.TenantID, "membership.create", "membership", membership.ID, map[string]any{
			"user_id": input.UserID, "role": input.Role,
		})
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "uq_memberships_tenant_user" {
			return Membership{}, ErrMembershipExists
		}
		return Membership{}, fmt.Errorf("create membership: %w", err)
	}
	return membership, nil
}

func (s *Store) ListMemberships(ctx context.Context, tenantID string) ([]Membership, error) {
	memberships := make([]Membership, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, user_id, role, created_at
			FROM memberships WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var membership Membership
			if err := rows.Scan(&membership.ID, &membership.TenantID, &membership.UserID, &membership.Role, &membership.CreatedAt); err != nil {
				return err
			}
			memberships = append(memberships, membership)
		}
		return rows.Err()
	})
	return memberships, err
}

func (s *Store) CreateAPIKey(ctx context.Context, input NewAPIKey) (CreatedAPIKey, error) {
	scopes, err := canonicalScopes(input.Scopes)
	if err != nil {
		return CreatedAPIKey{}, err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = "api-key"
	}
	if len(name) > 80 {
		return CreatedAPIKey{}, fmt.Errorf("%w: API key name is too long", ErrInvalidInput)
	}
	secret, err := generateAPIKeySecret()
	if err != nil {
		return CreatedAPIKey{}, err
	}
	var created CreatedAPIKey
	err = s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		if input.CreatedByUserID != "" {
			var member bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS(SELECT 1 FROM memberships WHERE tenant_id=$1 AND user_id=$2)`,
				input.TenantID, input.CreatedByUserID).Scan(&member); err != nil {
				return err
			}
			if !member {
				return ErrUserNotFound
			}
		}
		scopeStrings := make([]string, len(scopes))
		for i, scope := range scopes {
			scopeStrings[i] = string(scope)
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO api_keys (tenant_id, name, prefix, key_hash, scopes, created_by_user_id)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::uuid)
			RETURNING id, tenant_id, name, prefix, scopes, COALESCE(created_by_user_id::text, ''), created_at`,
			input.TenantID, name, secret.prefix, secret.hash[:], scopeStrings, input.CreatedByUserID).Scan(
			&created.ID, &created.TenantID, &created.Name, &created.Prefix, &created.Scopes,
			&created.CreatedByUserID, &created.CreatedAt,
		)
		if err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, input.TenantID, "api_key.create", "api_key", created.ID, map[string]any{
			"name": created.Name, "prefix": created.Prefix, "scopes": scopeStrings,
		})
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return CreatedAPIKey{}, ErrTenantNotFound
		}
		return CreatedAPIKey{}, fmt.Errorf("create API key: %w", err)
	}
	created.Secret = secret.token
	return created, nil
}

func (s *Store) ListAPIKeys(ctx context.Context, tenantID string) ([]APIKey, error) {
	keys := make([]APIKey, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, name, prefix, scopes, COALESCE(created_by_user_id::text, ''),
				created_at, last_used_at, revoked_at
			FROM api_keys WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var key APIKey
			if err := rows.Scan(&key.ID, &key.TenantID, &key.Name, &key.Prefix, &key.Scopes,
				&key.CreatedByUserID, &key.CreatedAt, &key.LastUsedAt, &key.RevokedAt); err != nil {
				return err
			}
			keys = append(keys, key)
		}
		return rows.Err()
	})
	return keys, err
}

func (s *Store) RotateAPIKey(ctx context.Context, tenantID, keyID string) (CreatedAPIKey, error) {
	secret, err := generateAPIKeySecret()
	if err != nil {
		return CreatedAPIKey{}, err
	}
	var created CreatedAPIKey
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var name, createdBy string
		var scopes []string
		err := tx.QueryRow(ctx, `
			SELECT name, scopes, COALESCE(created_by_user_id::text, '')
			FROM api_keys WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL`, tenantID, keyID).Scan(&name, &scopes, &createdBy)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAPIKeyNotFound
		}
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO api_keys (tenant_id, name, prefix, key_hash, scopes, created_by_user_id)
			VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::uuid)
			RETURNING id, tenant_id, name, prefix, scopes, COALESCE(created_by_user_id::text, ''), created_at`,
			tenantID, name, secret.prefix, secret.hash[:], scopes, createdBy).Scan(
			&created.ID, &created.TenantID, &created.Name, &created.Prefix, &created.Scopes,
			&created.CreatedByUserID, &created.CreatedAt,
		)
		if err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "api_key.rotate", "api_key", keyID, map[string]any{
			"old_key_id": keyID, "new_key_id": created.ID, "new_prefix": created.Prefix,
		})
	})
	if err != nil {
		return CreatedAPIKey{}, fmt.Errorf("rotate API key: %w", err)
	}
	created.Secret = secret.token
	return created, nil
}

func (s *Store) RevokeAPIKey(ctx context.Context, tenantID, keyID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT revoked_at FROM api_keys WHERE tenant_id=$1 AND id=$2`, tenantID, keyID).Scan(&revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrAPIKeyNotFound
		}
		if err != nil {
			return err
		}
		if revokedAt != nil {
			return nil
		}
		var prefix string
		err = tx.QueryRow(ctx, `
			UPDATE api_keys SET revoked_at=now()
			WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL
			RETURNING prefix`, tenantID, keyID).Scan(&prefix)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "api_key.revoke", "api_key", keyID, map[string]any{
			"key_id": keyID, "prefix": prefix,
		})
	})
}

func canonicalScopes(scopes []Scope) ([]Scope, error) {
	if len(scopes) == 0 {
		return nil, fmt.Errorf("%w: at least one scope is required", ErrInvalidInput)
	}
	seen := make(map[Scope]bool, len(scopes))
	result := make([]Scope, 0, len(scopes))
	for _, scope := range scopes {
		if !scope.Valid() || seen[scope] {
			return nil, fmt.Errorf("%w: invalid or duplicate scope", ErrInvalidInput)
		}
		seen[scope] = true
		result = append(result, scope)
	}
	return result, nil
}

func (s *Store) AppendAudit(ctx context.Context, entry AuditEntry) error {
	if entry.TenantID == "" || entry.Action == "" || entry.TargetType == "" || entry.TargetID == "" {
		return fmt.Errorf("%w: incomplete audit entry", ErrInvalidInput)
	}
	actor := domain.AuditActor{Type: entry.ActorType, UserID: entry.ActorUserID, KeyID: entry.ActorKeyID, IP: entry.IP}
	return s.withTenantTx(ctx, entry.TenantID, func(tx pgx.Tx) error {
		return writeAuditTxWithActor(ctx, tx, entry.TenantID, actor, entry.Action, entry.TargetType, entry.TargetID, entry.Diff)
	})
}

func (s *Store) ListAudit(ctx context.Context, tenantID string, limit, offset int) ([]AuditEntry, error) {
	if limit < 1 || limit > 100 || offset < 0 {
		return nil, fmt.Errorf("%w: invalid audit pagination", ErrInvalidInput)
	}
	entries := make([]AuditEntry, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, COALESCE(actor_user_id::text, ''), COALESCE(actor_key_id::text, ''),
				actor_type, action, target_type, target_id, COALESCE(ip, ''), diff, created_at
			FROM audit_log WHERE tenant_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2 OFFSET $3`,
			tenantID, limit, offset)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var entry AuditEntry
			var rawDiff []byte
			if err := rows.Scan(&entry.ID, &entry.TenantID, &entry.ActorUserID, &entry.ActorKeyID,
				&entry.ActorType, &entry.Action, &entry.TargetType, &entry.TargetID, &entry.IP, &rawDiff, &entry.CreatedAt); err != nil {
				return err
			}
			if err := json.Unmarshal(rawDiff, &entry.Diff); err != nil {
				return err
			}
			entries = append(entries, entry)
		}
		return rows.Err()
	})
	return entries, err
}

func writeAuditTx(ctx context.Context, tx pgx.Tx, tenantID, action, targetType, targetID string, diff map[string]any) error {
	actor := domain.AuditActorFromContext(ctx)
	return writeAuditTxWithActor(ctx, tx, tenantID, actor, action, targetType, targetID, diff)
}

func writeAuditTxWithActor(ctx context.Context, tx pgx.Tx, tenantID string, actor domain.AuditActor, action, targetType, targetID string, diff map[string]any) error {
	if actor.Type == "" {
		actor.Type = "system"
		if actor.KeyID != "" || actor.UserID != "" {
			actor.Type = "api_key"
		}
	}
	if diff == nil {
		diff = map[string]any{}
	}
	rawDiff, err := json.Marshal(diff)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO audit_log (tenant_id, actor_user_id, actor_key_id, actor_type, action, target_type, target_id, ip, diff)
		VALUES ($1, NULLIF($2, '')::uuid, NULLIF($3, '')::uuid, $4, $5, $6, $7, NULLIF($8, ''), $9)`,
		tenantID, actor.UserID, actor.KeyID, actor.Type, action, targetType, targetID, actor.IP, rawDiff)
	return err
}
