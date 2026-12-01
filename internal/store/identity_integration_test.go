package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
)

func TestIdentityMigrationCreatesLegacyAPIKeyWithAdminScope(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	schema := fmt.Sprintf("identity_legacy_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	defer admin.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)

	separator := "?"
	if strings.Contains(os.Getenv("TEST_DATABASE_URL"), "?") {
		separator = "&"
	}
	cfg, err := pgxpool.ParseConfig(os.Getenv("TEST_DATABASE_URL") + separator + "search_path=" + schema)
	if err != nil {
		t.Fatalf("parse schema URL: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("connect schema pool: %v", err)
	}
	defer pool.Close()

	if _, err := pool.Exec(ctx, `
		CREATE TABLE schema_migrations (
			version text PRIMARY KEY,
			checksum text NOT NULL,
			applied_at timestamptz NOT NULL DEFAULT now()
		)`); err != nil {
		t.Fatalf("create migration ledger: %v", err)
	}
	for _, name := range []string{
		"001_init.sql", "002_review_storage_quota.sql", "003_phase0_policy.sql",
		"004_rls_identity.sql", "005_tenant_inbound_dedupe.sql",
	} {
		raw, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if _, err := pool.Exec(ctx, string(raw)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
		sum := sha256.Sum256(raw)
		version := strings.TrimSuffix(name, ".sql")
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`, version, hex.EncodeToString(sum[:])); err != nil {
			t.Fatalf("record %s: %v", name, err)
		}
	}

	const secret = "legacy-secret-with-at-least-256-bits-of-original-entropy"
	var tenantID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO tenants (registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain)
		VALUES ('legacy@example.com', '4321', sha256(convert_to('legacy-in', 'UTF8')),
			sha256(convert_to($1, 'UTF8')), 'in.example.com')
		RETURNING id`, secret).Scan(&tenantID); err != nil {
		t.Fatalf("insert legacy tenant: %v", err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key)
		VALUES ($1, 'BANCOLOMBIA', '4321', '')`, tenantID); err != nil {
		t.Fatalf("insert legacy account: %v", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}

	var verified bool
	var verifiedAt *time.Time
	if err := pool.QueryRow(ctx, `
		SELECT verified, verified_at FROM tenant_accounts WHERE tenant_id=$1`, tenantID).Scan(&verified, &verifiedAt); err != nil || !verified || verifiedAt == nil {
		t.Fatalf("migrated account trust = verified:%v at:%v, %v", verified, verifiedAt, err)
	}
	if _, err := pool.Exec(ctx, `
		INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key)
		VALUES ($1, 'BANCOLOMBIA', '9876', '@new')`, tenantID); err != nil {
		t.Fatalf("insert post-migration account: %v", err)
	}
	if err := pool.QueryRow(ctx, `
		SELECT verified FROM tenant_accounts WHERE tenant_id=$1 AND acct_last4='9876'`, tenantID).Scan(&verified); err != nil || verified {
		t.Fatalf("post-migration account verified = %v, %v, want false", verified, err)
	}

	var keyID, prefix string
	var hash []byte
	var scopes []string
	if err := pool.QueryRow(ctx, `
		SELECT id::text, prefix, key_hash, scopes
		FROM api_keys WHERE tenant_id=$1`, tenantID).Scan(&keyID, &prefix, &hash, &scopes); err != nil {
		t.Fatalf("read migrated key: %v", err)
	}
	wantHash := sha256.Sum256([]byte(secret))
	if !reflect.DeepEqual(hash, wantHash[:]) {
		t.Fatal("migrated key hash does not match the legacy hash")
	}
	if !strings.HasPrefix(prefix, "legacy_") || prefix == "" {
		t.Fatalf("legacy visible prefix = %q, want legacy_ prefix", prefix)
	}
	if !reflect.DeepEqual(scopes, []string{"admin"}) {
		t.Fatalf("legacy scopes = %v, want [admin]", scopes)
	}

	repo := &Store{pool: pool, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	resolved, ok, err := repo.ResolveAPIKey(ctx, secret)
	if err != nil || !ok || resolved.Tenant.ID != tenantID || resolved.KeyID != keyID || !domain.HasScope(resolved.Scopes, domain.ScopeAdmin) {
		t.Fatalf("ResolveAPIKey() = %+v, %v, %v", resolved, ok, err)
	}
	var lastUsed *time.Time
	if err := pool.QueryRow(ctx, `SELECT last_used_at FROM api_keys WHERE tenant_id=$1 AND id=$2`, tenantID, keyID).Scan(&lastUsed); err != nil || lastUsed == nil {
		t.Fatalf("legacy last_used_at = %v, %v", lastUsed, err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("second Migrate() error = %v", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_keys WHERE tenant_id=$1`, tenantID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("legacy key count after repeat migration = %d, %v", count, err)
	}
}

func TestCreateTenantProvisions256BitHashedAPIKey(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	created, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "key-bits@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	parts := strings.Split(created.APIKey, "_")
	if len(parts) != 3 || parts[0] != "pag" || len(parts[1]) != 8 || len(parts[2]) != 64 {
		t.Fatalf("API key format = %q, want pag_<8 hex>_<64 hex>", created.APIKey)
	}
	secretBytes, err := hex.DecodeString(parts[2])
	if err != nil || len(secretBytes) != 32 {
		t.Fatalf("API key secret length = %d, %v, want 32 bytes", len(secretBytes), err)
	}

	var keyID, prefix string
	var hash []byte
	var legacyHash []byte
	if err := admin.QueryRow(ctx, `SELECT id::text, prefix, key_hash FROM api_keys WHERE tenant_id=$1`, created.ID).Scan(&keyID, &prefix, &hash); err != nil {
		t.Fatalf("read created key: %v", err)
	}
	wantHash := sha256.Sum256([]byte(created.APIKey))
	if !reflect.DeepEqual(hash, wantHash[:]) {
		t.Fatal("stored API key hash does not match SHA-256 of the returned secret")
	}
	if prefix != "pag_"+parts[1] {
		t.Fatalf("stored prefix = %q, want %q", prefix, "pag_"+parts[1])
	}
	if err := admin.QueryRow(ctx, `SELECT api_key_hash FROM tenants WHERE id=$1`, created.ID).Scan(&legacyHash); err != nil {
		t.Fatalf("read legacy column: %v", err)
	}
	if !reflect.DeepEqual(legacyHash, wantHash[:]) {
		t.Fatal("legacy bootstrap hash mirror does not match the returned secret")
	}

	resolved, ok, err := repo.ResolveAPIKey(ctx, created.APIKey)
	if err != nil || !ok || resolved.KeyID != keyID || resolved.Tenant.ID != created.ID || !domain.HasScope(resolved.Scopes, domain.ScopeAdmin) {
		t.Fatalf("ResolveAPIKey() = %+v, %v, %v", resolved, ok, err)
	}
	var lastUsed *time.Time
	if err := admin.QueryRow(ctx, `SELECT last_used_at FROM api_keys WHERE tenant_id=$1 AND id=$2`, created.ID, keyID).Scan(&lastUsed); err != nil || lastUsed == nil {
		t.Fatalf("last_used_at = %v, %v", lastUsed, err)
	}
}

func TestAPIKeyRotationOverlapAndImmediateRevocation(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "rotation@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	created, err := repo.CreateAPIKey(ctx, NewAPIKey{
		TenantID: tenant.ID, Name: "automation", Scopes: []domain.Scope{domain.ScopeIntentsRead, domain.ScopeIntentsWrite},
	})
	if err != nil {
		t.Fatalf("CreateAPIKey() error = %v", err)
	}
	if _, ok, err := repo.ResolveAPIKey(ctx, created.Secret); err != nil || !ok {
		t.Fatalf("old key before rotation = %v, %v", ok, err)
	}
	rotated, err := repo.RotateAPIKey(ctx, tenant.ID, created.APIKey.ID)
	if err != nil {
		t.Fatalf("RotateAPIKey() error = %v", err)
	}
	if rotated.Secret == created.Secret || rotated.APIKey.ID == created.APIKey.ID || !reflect.DeepEqual(rotated.APIKey.Scopes, created.APIKey.Scopes) {
		t.Fatalf("rotated key = %+v, original = %+v", rotated, created)
	}
	oldResolution, oldOK, oldErr := repo.ResolveAPIKey(ctx, created.Secret)
	newResolution, newOK, newErr := repo.ResolveAPIKey(ctx, rotated.Secret)
	if oldErr != nil || newErr != nil || !oldOK || !newOK {
		t.Fatalf("overlap resolution old=%v/%v new=%v/%v", oldOK, oldErr, newOK, newErr)
	}
	if _, err := admin.Exec(ctx, `UPDATE api_keys SET last_used_at='2000-01-01T00:00:00Z' WHERE tenant_id=$1 AND id=ANY($2::uuid[])`, tenant.ID, []string{created.APIKey.ID, rotated.APIKey.ID}); err != nil {
		t.Fatalf("reset last_used_at: %v", err)
	}
	if _, ok, err := repo.ResolveAPIKey(ctx, created.Secret); err != nil || !ok {
		t.Fatalf("old key second resolution = %v, %v", ok, err)
	}
	if _, ok, err := repo.ResolveAPIKey(ctx, rotated.Secret); err != nil || !ok {
		t.Fatalf("new key second resolution = %v, %v", ok, err)
	}
	var oldLastUsed, newLastUsed *time.Time
	if err := admin.QueryRow(ctx, `SELECT last_used_at FROM api_keys WHERE tenant_id=$1 AND id=$2`, tenant.ID, created.APIKey.ID).Scan(&oldLastUsed); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT last_used_at FROM api_keys WHERE tenant_id=$1 AND id=$2`, tenant.ID, rotated.APIKey.ID).Scan(&newLastUsed); err != nil {
		t.Fatal(err)
	}
	if oldLastUsed == nil || newLastUsed == nil || oldLastUsed.Year() < 2020 || newLastUsed.Year() < 2020 {
		t.Fatalf("last_used_at old=%v new=%v, want current request timestamps", oldLastUsed, newLastUsed)
	}

	other, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "rotation-other@example.com", AccountSuffix: "9876", AccountKey: "@ejemplo9876", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() other error = %v", err)
	}
	if err := repo.RevokeAPIKey(ctx, other.ID, created.APIKey.ID); !errors.Is(err, ErrAPIKeyNotFound) {
		t.Fatalf("cross-tenant revoke error = %v, want ErrAPIKeyNotFound", err)
	}
	if _, ok, err := repo.ResolveAPIKey(ctx, created.Secret); err != nil || !ok {
		t.Fatalf("old key after cross-tenant revoke = %v, %v", ok, err)
	}
	if err := repo.RevokeAPIKey(ctx, tenant.ID, rotated.APIKey.ID); err != nil {
		t.Fatalf("RevokeAPIKey() error = %v", err)
	}
	if _, ok, err := repo.ResolveAPIKey(ctx, rotated.Secret); err != nil || ok {
		t.Fatalf("revoked key resolution = %v, %v, want false", ok, err)
	}
	if _, ok, err := repo.ResolveAPIKey(ctx, created.Secret); err != nil || !ok {
		t.Fatalf("old key after new key revocation = %v, %v", ok, err)
	}
	keys, err := repo.ListAPIKeys(ctx, tenant.ID)
	if err != nil || len(keys) != 3 {
		t.Fatalf("ListAPIKeys() = %+v, %v, want three keys", keys, err)
	}
	var revoked *APIKey
	for i := range keys {
		if keys[i].ID == rotated.APIKey.ID {
			revoked = &keys[i]
		}
	}
	if revoked == nil || revoked.RevokedAt == nil {
		t.Fatalf("revoked key metadata = %+v", revoked)
	}
	if oldResolution.KeyID == newResolution.KeyID {
		t.Fatal("rotation reused the old key ID")
	}
}

func TestUsersMembershipsAndScopesValidateAndStayTenantScoped(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenantA := createIdentityTenant(t, repo, "identity-a")
	tenantB := createIdentityTenant(t, repo, "identity-b")

	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantA.ID, UserID: "11111111-1111-4111-8111-111111111111", Role: domain.RoleOwner}); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("missing user membership error = %v, want ErrUserNotFound", err)
	}
	if _, err := repo.CreateAPIKey(ctx, NewAPIKey{TenantID: tenantA.ID, Name: "bad", Scopes: []domain.Scope{"intents:delete"}}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid scope error = %v, want ErrInvalidInput", err)
	}
	if _, err := repo.CreateAPIKey(ctx, NewAPIKey{TenantID: tenantA.ID, Name: "empty"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("empty scopes error = %v, want ErrInvalidInput", err)
	}

	user, err := repo.CreateUser(ctx, NewUser{TenantID: tenantA.ID, Email: "Owner@Example.com", DisplayName: "Owner"})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if user.Email != "owner@example.com" {
		t.Fatalf("canonical email = %q", user.Email)
	}
	if _, err := repo.CreateUser(ctx, NewUser{TenantID: tenantA.ID, Email: "owner@example.com"}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate user error = %v, want ErrUserExists", err)
	}
	if _, err := repo.CreateUser(ctx, NewUser{TenantID: tenantB.ID, Email: "owner@example.com"}); err != nil {
		t.Fatalf("same email in another tenant error = %v", err)
	}
	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantA.ID, UserID: user.ID, Role: "SUPERUSER"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("invalid role error = %v, want ErrInvalidInput", err)
	}
	membership, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantA.ID, UserID: user.ID, Role: domain.RoleCashier})
	if err != nil {
		t.Fatalf("CreateMembership() error = %v", err)
	}
	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantA.ID, UserID: user.ID, Role: domain.RoleViewer}); !errors.Is(err, ErrMembershipExists) {
		t.Fatalf("duplicate membership error = %v, want ErrMembershipExists", err)
	}
	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantB.ID, UserID: user.ID, Role: domain.RoleOwner}); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("cross-tenant membership error = %v, want ErrUserNotFound", err)
	}

	usersA, err := repo.ListUsers(ctx, tenantA.ID)
	if err != nil || len(usersA) != 1 || usersA[0].ID != user.ID {
		t.Fatalf("ListUsers(A) = %+v, %v", usersA, err)
	}
	usersB, err := repo.ListUsers(ctx, tenantB.ID)
	if err != nil || len(usersB) != 1 || usersB[0].ID == user.ID {
		t.Fatalf("ListUsers(B) = %+v, %v", usersB, err)
	}
	membershipsA, err := repo.ListMemberships(ctx, tenantA.ID)
	if err != nil || len(membershipsA) != 1 || membershipsA[0].ID != membership.ID {
		t.Fatalf("ListMemberships(A) = %+v, %v", membershipsA, err)
	}
	membershipsB, err := repo.ListMemberships(ctx, tenantB.ID)
	if err != nil || len(membershipsB) != 0 {
		t.Fatalf("ListMemberships(B) = %+v, %v", membershipsB, err)
	}
}

func TestAuditRecordsIdentityAndTenantChangesWithoutSecrets(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	repo := &Store{pool: openRLSRolePool(t, admin), rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: "audit@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant() error = %v", err)
	}
	resolved, ok, err := repo.ResolveAPIKey(ctx, tenant.APIKey)
	if err != nil || !ok {
		t.Fatalf("ResolveAPIKey() = %v, %v", ok, err)
	}
	actorCtx := domain.WithAuditActor(ctx, domain.AuditActor{Type: "api_key", KeyID: resolved.KeyID, IP: "203.0.113.9"})
	user, err := repo.CreateUser(actorCtx, NewUser{TenantID: tenant.ID, Email: "audit-user@example.com", DisplayName: "Audit User"})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if _, err := repo.CreateMembership(actorCtx, NewMembership{TenantID: tenant.ID, UserID: user.ID, Role: domain.RoleAdmin}); err != nil {
		t.Fatalf("CreateMembership() error = %v", err)
	}
	created, err := repo.CreateAPIKey(actorCtx, NewAPIKey{TenantID: tenant.ID, Name: "audited", Scopes: []domain.Scope{domain.ScopeIntentsRead}})
	if err != nil {
		t.Fatalf("CreateAPIKey() error = %v", err)
	}
	rotated, err := repo.RotateAPIKey(actorCtx, tenant.ID, created.APIKey.ID)
	if err != nil {
		t.Fatalf("RotateAPIKey() error = %v", err)
	}
	if err := repo.RevokeAPIKey(actorCtx, tenant.ID, rotated.APIKey.ID); err != nil {
		t.Fatalf("RevokeAPIKey() error = %v", err)
	}
	if err := repo.UpsertTenantAccount(actorCtx, tenant.ID, "BANCOLOMBIA", "4321", "3000000000"); err != nil {
		t.Fatalf("UpsertTenantAccount() error = %v", err)
	}
	if err := repo.UpdateMailPolicy(actorCtx, tenant.ID, defaultMailPolicies()); err != nil {
		t.Fatalf("UpdateMailPolicy() error = %v", err)
	}

	entries, err := repo.ListAudit(ctx, tenant.ID, 100, 0)
	if err != nil {
		t.Fatalf("ListAudit() error = %v", err)
	}
	actions := make(map[string]bool)
	for _, entry := range entries {
		actions[entry.Action] = true
		if entry.TenantID != tenant.ID {
			t.Fatalf("audit entry tenant = %q, want %q", entry.TenantID, tenant.ID)
		}
		if entry.ActorKeyID == resolved.KeyID && entry.IP != "203.0.113.9" {
			t.Fatalf("audit actor IP = %q", entry.IP)
		}
	}
	for _, action := range []string{
		"tenant.create", "user.create", "membership.create", "api_key.create",
		"api_key.rotate", "api_key.revoke", "tenant_account.upsert", "tenant.mail_policy.update",
	} {
		if !actions[action] {
			t.Errorf("missing audit action %q; got %v", action, actions)
		}
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), tenant.APIKey) || strings.Contains(string(raw), created.Secret) || strings.Contains(string(raw), rotated.Secret) {
		t.Fatal("audit entries contain an API key secret")
	}
	other := createIdentityTenant(t, repo, "audit-other")
	otherEntries, err := repo.ListAudit(ctx, other.ID, 100, 0)
	if err != nil || len(otherEntries) != 1 || otherEntries[0].Action != "tenant.create" {
		t.Fatalf("other tenant audit = %+v, %v", otherEntries, err)
	}
}

func TestAuditLogIsAppendOnlyForApplicationRole(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	app := openRLSRolePool(t, admin)
	repo := &Store{pool: app, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	tenant := createIdentityTenant(t, repo, "append-only")
	entries, err := repo.ListAudit(ctx, tenant.ID, 10, 0)
	if err != nil || len(entries) != 1 {
		t.Fatalf("initial audit entries = %+v, %v", entries, err)
	}

	var role string
	if err := app.QueryRow(ctx, `SELECT current_user`).Scan(&role); err != nil {
		t.Fatal(err)
	}
	for _, privilege := range []string{"UPDATE", "DELETE"} {
		var allowed bool
		if err := app.QueryRow(ctx, `SELECT has_table_privilege(current_user, 'audit_log', $1)`, privilege).Scan(&allowed); err != nil {
			t.Fatal(err)
		}
		if allowed {
			t.Fatalf("application role unexpectedly has %s on audit_log", privilege)
		}
	}
	quotedRole := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, `GRANT UPDATE, DELETE, TRUNCATE ON audit_log TO `+quotedRole); err != nil {
		t.Fatalf("grant audit privileges for trigger test: %v", err)
	}
	for _, statement := range []string{
		`UPDATE audit_log SET action='tampered' WHERE id=$1`,
		`DELETE FROM audit_log WHERE id=$1`,
		`TRUNCATE audit_log`,
	} {
		tx, err := app.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenant.ID); err != nil {
			t.Fatal(err)
		}
		var args []any
		if strings.HasPrefix(statement, "TRUNCATE") {
			_, err = tx.Exec(ctx, statement)
		} else {
			args = []any{entries[0].ID}
			_, err = tx.Exec(ctx, statement, args...)
		}
		_ = tx.Rollback(ctx)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "append-only") {
			t.Fatalf("audit mutation %q error = %v, want append-only rejection", statement, err)
		}
	}
	var count int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE tenant_id=$1`, tenant.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("audit count after mutation attempts = %d, %v", count, err)
	}
}

func TestIdentityTablesEnforceTenantRLS(t *testing.T) {
	ctx := context.Background()
	admin := openTestPool(t)
	if err := Migrate(ctx, admin); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	if _, err := admin.Exec(ctx, `TRUNCATE outbox_events, gmail_confirmations, inbound_messages, payment_intents, tenant_accounts, tenants RESTART IDENTITY CASCADE`); err != nil {
		t.Fatalf("clean test database: %v", err)
	}
	app := openRLSRolePool(t, admin)
	repo := &Store{pool: app, rawMailCipher: testStoreCipher(t), publicTokenKey: testPublicTokenKey(t)}
	attacker := createIdentityTenant(t, repo, "rls-identity-attacker")
	victim := createIdentityTenant(t, repo, "rls-identity-victim")
	attackerUser, err := repo.CreateUser(ctx, NewUser{TenantID: attacker.ID, Email: "attacker@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	victimUser, err := repo.CreateUser(ctx, NewUser{TenantID: victim.ID, Email: "victim@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: attacker.ID, UserID: attackerUser.ID, Role: domain.RoleCashier}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: victim.ID, UserID: victimUser.ID, Role: domain.RoleOwner}); err != nil {
		t.Fatal(err)
	}

	for _, table := range []string{"users", "memberships", "api_keys", "audit_log"} {
		var visibleWithoutContext int
		if err := app.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&visibleWithoutContext); err != nil || visibleWithoutContext != 0 {
			t.Fatalf("%s visible without credential/tenant context = %d, %v", table, visibleWithoutContext, err)
		}
	}
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, attacker.ID); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"users", "memberships", "api_keys", "audit_log"} {
		rows, err := tx.Query(ctx, `SELECT tenant_id::text FROM `+table)
		if err != nil {
			t.Fatalf("read %s: %v", table, err)
		}
		var tenants []string
		for rows.Next() {
			var tenantID string
			if err := rows.Scan(&tenantID); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			tenants = append(tenants, tenantID)
		}
		rows.Close()
		if len(tenants) == 0 {
			t.Fatalf("no %s rows visible for attacker", table)
		}
		for _, tenantID := range tenants {
			if tenantID != attacker.ID {
				t.Fatalf("%s leaked tenant %q", table, tenantID)
			}
		}
	}
	for _, statement := range []string{
		`UPDATE users SET display_name='tampered'`,
		`UPDATE memberships SET role='VIEWER'`,
		`UPDATE api_keys SET name='tampered'`,
	} {
		tag, err := tx.Exec(ctx, statement)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("attacker update %q = %v, %v", statement, tag, err)
		}
	}
	savepoint, err := tx.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users (tenant_id, email) VALUES ($1, 'cross@example.com')`, victim.ID); err == nil {
		t.Fatal("cross-tenant user insert unexpectedly succeeded")
	}
	if err := savepoint.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var victimName, victimRole, victimKeyName string
	if err := admin.QueryRow(ctx, `SELECT display_name FROM users WHERE id=$1`, victimUser.ID).Scan(&victimName); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT role FROM memberships WHERE tenant_id=$1 AND user_id=$2`, victim.ID, victimUser.ID).Scan(&victimRole); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT name FROM api_keys WHERE tenant_id=$1`, victim.ID).Scan(&victimKeyName); err != nil {
		t.Fatal(err)
	}
	if victimName != "" || victimRole != "OWNER" || victimKeyName != "bootstrap" {
		t.Fatalf("victim mutated: name=%q role=%q key=%q", victimName, victimRole, victimKeyName)
	}
}

func createIdentityTenant(t *testing.T, repo *Store, name string) CreatedTenant {
	t.Helper()
	created, err := repo.CreateTenant(context.Background(), NewTenant{
		RegisteredEmail: name + "@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant(%s) error = %v", name, err)
	}
	return created
}
