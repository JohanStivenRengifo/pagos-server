package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Store) CreateTenant(ctx context.Context, input NewTenant) (CreatedTenant, error) {
	email, err := canonicalEmail(input.RegisteredEmail)
	if err != nil {
		return CreatedTenant{}, err
	}
	if len(input.AccountSuffix) != 4 || !onlyDigits(input.AccountSuffix) {
		return CreatedTenant{}, errors.New("account suffix must contain exactly four digits")
	}
	domain, err := canonicalDomain(input.InboundDomain)
	if err != nil {
		return CreatedTenant{}, err
	}
	inboundToken, err := randomToken()
	if err != nil {
		return CreatedTenant{}, err
	}
	apiKey, err := randomToken()
	if err != nil {
		return CreatedTenant{}, err
	}
	inboundHash := sha256.Sum256([]byte(inboundToken))
	apiHash := sha256.Sum256([]byte(apiKey))

	var tenant Tenant
	err = s.pool.QueryRow(ctx, `
		INSERT INTO tenants (registered_email, account_suffix, inbound_token_hash, api_key_hash, inbound_domain)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, registered_email, account_suffix`,
		email, input.AccountSuffix, inboundHash[:], apiHash[:], domain,
	).Scan(&tenant.ID, &tenant.RegisteredEmail, &tenant.AccountSuffix)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "uq_tenants_registered_email" {
			return CreatedTenant{}, ErrEmailExists
		}
		return CreatedTenant{}, fmt.Errorf("create tenant: %w", err)
	}
	return CreatedTenant{
		Tenant:         tenant,
		InboundAddress: "t_" + inboundToken + "@" + domain,
		APIKey:         apiKey,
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
	tenant, err := s.tenantBy(ctx, `
		SELECT id, registered_email, account_suffix
		FROM tenants
		WHERE inbound_token_hash=$1 AND inbound_domain=$2`, hash[:], address[at+1:])
	if errors.Is(err, errNoTenant) {
		return Tenant{}, false, nil
	}
	return tenant, err == nil, err
}

func (s *Store) TenantByID(ctx context.Context, id string) (Tenant, bool, error) {
	tenant, err := s.tenantBy(ctx, `
		SELECT id, registered_email, account_suffix
		FROM tenants
		WHERE id=$1`, id)
	if errors.Is(err, errNoTenant) {
		return Tenant{}, false, nil
	}
	return tenant, err == nil, err
}

func (s *Store) TenantByAPIKey(ctx context.Context, key string) (Tenant, bool, error) {
	if key == "" {
		return Tenant{}, false, nil
	}
	hash := sha256.Sum256([]byte(key))
	tenant, err := s.tenantBy(ctx, `
		SELECT id, registered_email, account_suffix
		FROM tenants
		WHERE api_key_hash=$1`, hash[:])
	if errors.Is(err, errNoTenant) {
		return Tenant{}, false, nil
	}
	return tenant, err == nil, err
}

var errNoTenant = errors.New("tenant not found")

func (s *Store) tenantBy(ctx context.Context, query string, args ...any) (Tenant, error) {
	var tenant Tenant
	err := s.pool.QueryRow(ctx, query, args...).Scan(&tenant.ID, &tenant.RegisteredEmail, &tenant.AccountSuffix)
	if errors.Is(err, pgx.ErrNoRows) {
		return Tenant{}, errNoTenant
	}
	return tenant, err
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
		return "", errors.New("invalid inbound domain")
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid inbound domain")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", errors.New("invalid inbound domain")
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
