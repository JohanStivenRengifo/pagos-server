package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"pagos/internal/domain"
)

const (
	defaultIntentTTLSeconds = int64(1800)
	defaultGraceSeconds     = int64(3600)
	defaultAPIRateLimit     = 60
	defaultAPIRateWindow    = int64(60)
)

const tenantColumns = `
	id, status, registered_email, account_suffix, business_name, document_type, document_number,
	onboarding_completed_at, inbound_risk, inbound_address,
	plan, api_rate_limit, api_rate_window_seconds,
	intent_ttl_seconds, grace_window_seconds, raw_retention_seconds, parsed_retention_seconds,
	email_provider, mail_policies`

const tenantAccountColumns = `
	id, tenant_id, bank, acct_last4, account_key, breb_key_type, verified, verified_at`

func defaultMailPolicies() []MailSenderPolicy {
	return []MailSenderPolicy{
		{FromDomain: "notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"},
		{FromDomain: "an.notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"},
		{FromDomain: "ayn.notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"},
	}
}

func (s *Store) CreateTenant(ctx context.Context, input NewTenant) (CreatedTenant, error) {
	email, err := canonicalEmail(input.RegisteredEmail)
	if err != nil {
		return CreatedTenant{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if len(input.AccountSuffix) != 4 || !onlyDigits(input.AccountSuffix) {
		return CreatedTenant{}, fmt.Errorf("%w: account suffix must contain exactly four digits", ErrInvalidInput)
	}
	accountKey, err := domain.NormalizeAccountKey(input.AccountKey)
	if err != nil {
		return CreatedTenant{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	domainName, err := canonicalDomain(input.InboundDomain)
	if err != nil {
		return CreatedTenant{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	provider := strings.ToUpper(strings.TrimSpace(input.EmailProvider))
	if provider == "" {
		provider = "GMAIL"
	}
	if provider != "GMAIL" && provider != "OUTLOOK" && provider != "OTHER" {
		return CreatedTenant{}, fmt.Errorf("%w: unsupported email provider", ErrInvalidInput)
	}
	ttlSeconds := input.IntentTTLSeconds
	if ttlSeconds == 0 {
		ttlSeconds = defaultIntentTTLSeconds
	}
	if ttlSeconds < 1 || ttlSeconds > 7*24*60*60 {
		return CreatedTenant{}, fmt.Errorf("%w: intent TTL is out of range", ErrInvalidInput)
	}
	graceSeconds := defaultGraceSeconds
	if input.GraceWindowSeconds != nil {
		graceSeconds = *input.GraceWindowSeconds
	}
	if graceSeconds < 0 || graceSeconds > 30*24*60*60 {
		return CreatedTenant{}, fmt.Errorf("%w: grace window is out of range", ErrInvalidInput)
	}
	policies, err := canonicalMailPolicies(input.MailPolicies)
	if err != nil {
		return CreatedTenant{}, err
	}
	policyJSON, err := json.Marshal(policies)
	if err != nil {
		return CreatedTenant{}, err
	}
	inboundToken, err := randomToken()
	if err != nil {
		return CreatedTenant{}, err
	}
	apiKey, err := generateAPIKeySecret()
	if err != nil {
		return CreatedTenant{}, err
	}
	inboundHash := sha256.Sum256([]byte(inboundToken))

	var tenantID string
	if err := s.pool.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&tenantID); err != nil {
		return CreatedTenant{}, err
	}
	var tenant Tenant
	var rawRetentionSeconds, parsedRetentionSeconds int64
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		inboundAddress := "t_" + inboundToken + "@" + domainName
		var docType string
		if err := tx.QueryRow(ctx, `
			INSERT INTO tenants
				(id, registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain,
				 intent_ttl_seconds, grace_window_seconds, email_provider, mail_policies, inbound_address)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			RETURNING `+tenantColumns,
			tenantID, email, input.AccountSuffix, inboundHash[:], apiKey.hash[:], domainName,
			ttlSeconds, graceSeconds, provider, policyJSON, inboundAddress,
		).Scan(&tenant.ID, &tenant.Status, &tenant.RegisteredEmail, &tenant.AccountSuffix,
			&tenant.BusinessName, &docType, &tenant.DocumentNumber,
			&tenant.OnboardingCompletedAt, &tenant.InboundRisk, &tenant.InboundAddress,
			&tenant.Plan, &tenant.APIRateLimit, &tenant.APIRateWindowSeconds, &ttlSeconds,
			&graceSeconds, &rawRetentionSeconds, &parsedRetentionSeconds, &tenant.EmailProvider, &tenant.MailPolicies); err != nil {
			return err
		}
		tenant.DocumentType = domain.DocumentType(docType)
		var account TenantAccount
		var brebType string
		if err := tx.QueryRow(ctx, `
			INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key)
			VALUES ($1, 'BANCOLOMBIA', $2, $3)
			RETURNING `+tenantAccountColumns,
			tenant.ID, input.AccountSuffix, accountKey,
		).Scan(&account.ID, &account.TenantID, &account.Bank, &account.Last4, &account.Key, &brebType, &account.Verified, &account.VerifiedAt); err != nil {
			return err
		}
		account.BrebKeyType = domain.BrebKeyType(brebType)
		tenant.Accounts = []TenantAccount{account}
		if _, err := tx.Exec(ctx, `
			INSERT INTO inbound_addresses (tenant_id, token_hash) VALUES ($1, $2)`, tenant.ID, inboundHash[:]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO api_keys (tenant_id, name, prefix, key_hash, scopes)
			VALUES ($1, 'bootstrap', $2, $3, ARRAY['admin']::text[])`,
			tenant.ID, apiKey.prefix, apiKey.hash[:]); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenant.ID, "tenant.create", "tenant", tenant.ID, map[string]any{
			"registered_email": email, "account_suffix": input.AccountSuffix,
		})
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "uq_tenants_registered_email" {
			return CreatedTenant{}, ErrEmailExists
		}
		return CreatedTenant{}, fmt.Errorf("create tenant: %w", err)
	}
	tenant.IntentTTL = time.Duration(ttlSeconds) * time.Second
	tenant.GraceWindow = time.Duration(graceSeconds) * time.Second
	tenant.RawRetention = time.Duration(rawRetentionSeconds) * time.Second
	tenant.ParsedRetention = time.Duration(parsedRetentionSeconds) * time.Second
	return CreatedTenant{
		Tenant:         tenant,
		InboundAddress: "t_" + inboundToken + "@" + domainName,
		APIKey:         apiKey.token,
	}, nil
}

func (s *Store) TenantByInboundAddress(ctx context.Context, address string) (Tenant, bool, error) {
	address = strings.ToLower(strings.TrimSpace(address))
	at := strings.LastIndex(address, "@")
	if at <= 2 || !strings.HasPrefix(address[:at], "t_") {
		return Tenant{}, false, nil
	}
	token := strings.TrimPrefix(address[:at], "t_")
	hash := sha256.Sum256([]byte(token))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Tenant{}, false, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.inbound_token_hash', $1, true)`, hex.EncodeToString(hash[:])); err != nil {
		return Tenant{}, false, err
	}
	tenant, err := scanTenant(tx.QueryRow(ctx, `
		SELECT t.id, t.status, t.registered_email, t.account_suffix, t.business_name, t.document_type, t.document_number,
			t.onboarding_completed_at, t.inbound_risk, t.inbound_address,
			t.plan, t.api_rate_limit, t.api_rate_window_seconds,
			t.intent_ttl_seconds, t.grace_window_seconds, t.raw_retention_seconds, t.parsed_retention_seconds,
			t.email_provider, t.mail_policies
		FROM tenants t
		JOIN inbound_addresses a ON a.tenant_id=t.id
		WHERE a.token_hash=$1 AND t.inbound_domain=$2 AND t.status <> 'DELETED'
		  AND (a.revoked_at IS NULL OR a.revoked_at > now())`, hash[:], address[at+1:]))
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, false, nil
	}
	if err != nil {
		return Tenant{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Tenant{}, false, err
	}
	if err := s.loadTenantAccounts(ctx, &tenant); err != nil {
		return Tenant{}, false, err
	}
	return tenant, true, nil
}

func (s *Store) TenantByID(ctx context.Context, id string) (Tenant, bool, error) {
	tenant, err := s.tenantBy(ctx, `SELECT `+tenantColumns+` FROM tenants WHERE id=$1`, id)
	if errors.Is(err, errNoTenant) {
		return Tenant{}, false, nil
	}
	return tenant, err == nil, err
}

func (s *Store) TenantBranding(ctx context.Context, tenantID string) (domain.TenantBranding, bool, error) {
	var branding domain.TenantBranding
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT tenant_id, logo_content_type, logo_data, updated_at
			FROM tenant_branding WHERE tenant_id=$1`, tenantID).
			Scan(&branding.TenantID, &branding.LogoContentType, &branding.LogoData, &branding.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return domain.TenantBranding{}, false, err
	}
	return branding, found, nil
}

func (s *Store) TenantByAPIKey(ctx context.Context, key string) (Tenant, bool, error) {
	resolved, ok, err := s.ResolveAPIKey(ctx, key)
	if err != nil || !ok {
		return Tenant{}, false, err
	}
	return resolved.Tenant, true, nil
}

func (s *Store) UpdateMailPolicy(ctx context.Context, tenantID string, policies []MailSenderPolicy) error {
	canonical, err := canonicalMailPolicies(policies)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(canonical)
	if err != nil {
		return err
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tenants SET mail_policies=$2 WHERE id=$1`, tenantID, raw)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errNoTenant
		}
		return writeAuditTx(ctx, tx, tenantID, "tenant.mail_policy.update", "tenant", tenantID, map[string]any{
			"policy_count": len(canonical),
		})
	})
}

func (s *Store) UpsertTenantAccount(ctx context.Context, tenantID, bank, last4, key string) error {
	bank = strings.ToUpper(strings.TrimSpace(bank))
	if bank != "BANCOLOMBIA" || len(last4) != 4 || !onlyDigits(last4) {
		return fmt.Errorf("%w: invalid bank account", ErrInvalidInput)
	}
	normalizedKey, err := domain.NormalizeAccountKey(key)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1)`, tenantID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrTenantNotFound
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id, bank, acct_last4) DO UPDATE
			SET account_key=EXCLUDED.account_key,
				verified=tenant_accounts.verified AND tenant_accounts.account_key=EXCLUDED.account_key,
				verified_at=CASE WHEN tenant_accounts.account_key=EXCLUDED.account_key THEN tenant_accounts.verified_at END`,
			tenantID, bank, last4, normalizedKey)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return fmt.Errorf("%w: account key already registered", ErrInvalidInput)
			}
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "tenant_account.upsert", "tenant_account", bank+":"+last4, map[string]any{
			"bank": bank, "acct_last4": last4,
		})
	})
}

var errNoTenant = ErrTenantNotFound

func (s *Store) tenantBy(ctx context.Context, query string, args ...any) (Tenant, error) {
	tenant, err := scanTenant(s.pool.QueryRow(ctx, query, args...))
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, errNoTenant
	}
	if err != nil {
		return Tenant{}, err
	}
	return tenant, s.loadTenantAccounts(ctx, &tenant)
}

func scanTenant(row pgx.Row) (Tenant, error) {
	var tenant Tenant
	var ttlSeconds, graceSeconds, rawRetentionSeconds, parsedRetentionSeconds int64
	var docType string
	if err := row.Scan(
		&tenant.ID, &tenant.Status, &tenant.RegisteredEmail, &tenant.AccountSuffix,
		&tenant.BusinessName, &docType, &tenant.DocumentNumber,
		&tenant.OnboardingCompletedAt, &tenant.InboundRisk, &tenant.InboundAddress,
		&tenant.Plan, &tenant.APIRateLimit, &tenant.APIRateWindowSeconds, &ttlSeconds,
		&graceSeconds, &rawRetentionSeconds, &parsedRetentionSeconds, &tenant.EmailProvider, &tenant.MailPolicies,
	); err != nil {
		return Tenant{}, err
	}
	tenant.DocumentType = domain.DocumentType(docType)
	tenant.IntentTTL = time.Duration(ttlSeconds) * time.Second
	tenant.GraceWindow = time.Duration(graceSeconds) * time.Second
	tenant.RawRetention = time.Duration(rawRetentionSeconds) * time.Second
	tenant.ParsedRetention = time.Duration(parsedRetentionSeconds) * time.Second
	return tenant, nil
}

func (s *Store) loadTenantAccounts(ctx context.Context, tenant *Tenant) error {
	return s.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+tenantAccountColumns+` FROM tenant_accounts WHERE tenant_id=$1 ORDER BY created_at`, tenant.ID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var account TenantAccount
			var brebType string
			if err := rows.Scan(&account.ID, &account.TenantID, &account.Bank, &account.Last4, &account.Key, &brebType, &account.Verified, &account.VerifiedAt); err != nil {
				return err
			}
			account.BrebKeyType = domain.BrebKeyType(brebType)
			tenant.Accounts = append(tenant.Accounts, account)
		}
		return rows.Err()
	})
}

func canonicalMailPolicies(policies []MailSenderPolicy) ([]MailSenderPolicy, error) {
	if len(policies) == 0 {
		return defaultMailPolicies(), nil
	}
	seen := make(map[string]bool)
	result := make([]MailSenderPolicy, 0, len(policies))
	for _, policy := range policies {
		fromDomain, err := canonicalDomain(policy.FromDomain)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid From domain", ErrInvalidInput)
		}
		dkimDomain, err := canonicalDomain(policy.DKIMDomain)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid DKIM domain", ErrInvalidInput)
		}
		key := fromDomain + "\x00" + dkimDomain
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, MailSenderPolicy{FromDomain: fromDomain, DKIMDomain: dkimDomain})
	}
	return result, nil
}

func canonicalEmail(value string) (string, error) {
	canonical := strings.ToLower(strings.TrimSpace(value))
	parsed, err := mail.ParseAddress(canonical)
	if err != nil || parsed.Address != canonical {
		return "", errors.New("registered email must be a plain valid address")
	}
	return canonical, nil
}

func canonicalDomain(value string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(value))
	if domain == "" || len(domain) > 253 || strings.ContainsAny(domain, "@/ \t\r\n") {
		return "", errors.New("invalid domain")
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid domain")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", errors.New("invalid domain")
			}
		}
	}
	return domain, nil
}

func randomToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func onlyDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
