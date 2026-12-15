package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pagos/internal/domain"
)

const verificationChallengeTTL = 15 * time.Minute

func (s *Store) ListTenantAccounts(ctx context.Context, tenantID string) ([]TenantAccount, error) {
	accounts := make([]TenantAccount, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+tenantAccountColumns+` FROM tenant_accounts WHERE tenant_id=$1 ORDER BY created_at`, tenantID)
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
			accounts = append(accounts, account)
		}
		return rows.Err()
	})
	return accounts, err
}

func (s *Store) UpdateTenantLifecycle(ctx context.Context, tenantID string, input TenantLifecycleUpdate) (Tenant, error) {
	if input.Status == nil && input.Plan == nil && input.APIRateLimit == nil && input.APIRateWindowSeconds == nil && input.RawRetentionSeconds == nil {
		return Tenant{}, fmt.Errorf("%w: no tenant fields supplied", ErrInvalidInput)
	}
	if input.Status != nil && !input.Status.Valid() {
		return Tenant{}, fmt.Errorf("%w: invalid tenant status", ErrInvalidInput)
	}
	var plan string
	if input.Plan != nil {
		plan = strings.ToUpper(strings.TrimSpace(*input.Plan))
		if len(plan) < 1 || len(plan) > 32 {
			return Tenant{}, fmt.Errorf("%w: invalid plan", ErrInvalidInput)
		}
		for _, r := range plan {
			if (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '-' {
				return Tenant{}, fmt.Errorf("%w: invalid plan", ErrInvalidInput)
			}
		}
	}
	if input.APIRateLimit != nil && (*input.APIRateLimit < 1 || *input.APIRateLimit > 1000000) {
		return Tenant{}, fmt.Errorf("%w: invalid API rate limit", ErrInvalidInput)
	}
	if input.APIRateWindowSeconds != nil && (*input.APIRateWindowSeconds < 1 || *input.APIRateWindowSeconds > 86400) {
		return Tenant{}, fmt.Errorf("%w: invalid API rate window", ErrInvalidInput)
	}
	if input.RawRetentionSeconds != nil && (*input.RawRetentionSeconds < 1 || *input.RawRetentionSeconds > 315360000) {
		return Tenant{}, fmt.Errorf("%w: invalid raw-mail retention", ErrInvalidInput)
	}
	var planValue, parsedRetentionValue any
	if input.Plan != nil {
		planValue = plan
		seconds := int64(domain.DefaultParsedDataRetention / time.Second)
		if err := s.pool.QueryRow(ctx, `SELECT parsed_retention_seconds FROM retention_plans WHERE plan=$1`, plan).Scan(&seconds); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return Tenant{}, err
		}
		parsedRetentionValue = seconds
	}
	var tenant Tenant
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var currentStatus domain.TenantStatus
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&currentStatus); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantNotFound
			}
			return err
		}
		if currentStatus == domain.TenantDeleted {
			return fmt.Errorf("%w: deleted tenants cannot be changed", ErrInvalidInput)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE tenants
			SET status=COALESCE($2, status), plan=COALESCE($3, plan),
				api_rate_limit=COALESCE($4, api_rate_limit),
				api_rate_window_seconds=COALESCE($5, api_rate_window_seconds),
				parsed_retention_seconds=COALESCE($6, parsed_retention_seconds),
				raw_retention_seconds=COALESCE($7, raw_retention_seconds)
			WHERE id=$1`, tenantID, input.Status, planValue, input.APIRateLimit, input.APIRateWindowSeconds,
			parsedRetentionValue, input.RawRetentionSeconds); err != nil {
			return err
		}
		var err error
		tenant, err = tenantByIDInTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		diff := map[string]any{}
		if input.Status != nil {
			diff["status"] = *input.Status
		}
		if input.Plan != nil {
			diff["plan"] = plan
			diff["parsed_retention_seconds"] = int64(tenant.ParsedRetention / time.Second)
		}
		if input.RawRetentionSeconds != nil {
			diff["raw_retention_seconds"] = *input.RawRetentionSeconds
		}
		if input.APIRateLimit != nil {
			diff["api_rate_limit"] = *input.APIRateLimit
		}
		if input.APIRateWindowSeconds != nil {
			diff["api_rate_window_seconds"] = *input.APIRateWindowSeconds
		}
		return writeAuditTx(ctx, tx, tenantID, "tenant.update", "tenant", tenantID, diff)
	})
	return tenant, err
}

func (s *Store) RotateInboundAddress(ctx context.Context, tenantID string, overlapSeconds int64) (string, error) {
	if overlapSeconds < 0 || overlapSeconds > 86400 {
		return "", fmt.Errorf("%w: overlap must be between 0 and 86400 seconds", ErrInvalidInput)
	}
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(token))
	var address string
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var status domain.TenantStatus
		var inboundDomain string
		if err := tx.QueryRow(ctx, `SELECT status, inbound_domain FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status, &inboundDomain); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantNotFound
			}
			return err
		}
		if status == domain.TenantDeleted {
			return fmt.Errorf("%w: deleted tenant cannot rotate its inbound address", ErrInvalidInput)
		}
		tag, err := tx.Exec(ctx, `
			UPDATE inbound_addresses
			SET revoked_at=now() + ($2::bigint * interval '1 second')
			WHERE tenant_id=$1 AND (revoked_at IS NULL OR revoked_at > now())`, tenantID, overlapSeconds)
		if err != nil {
			return err
		}
		var addressID string
		if err := tx.QueryRow(ctx, `
			INSERT INTO inbound_addresses (tenant_id, token_hash) VALUES ($1, $2)
			RETURNING id::text`, tenantID, hash[:]).Scan(&addressID); err != nil {
			return err
		}
		address = "t_" + token + "@" + inboundDomain
		if _, err := tx.Exec(ctx, `UPDATE tenants SET inbound_token_hash=$2, inbound_address=$3 WHERE id=$1`, tenantID, hash[:], address); err != nil {
			return err
		}
		if err := writeAuditTx(ctx, tx, tenantID, "tenant.inbound_address.rotate", "tenant", tenantID, map[string]any{
			"new_address_id": addressID, "overlap_seconds": overlapSeconds, "revoked_address_count": tag.RowsAffected(),
		}); err != nil {
			return err
		}
		return nil
	})
	return address, err
}

func (s *Store) CreateAccountVerificationChallenge(ctx context.Context, tenantID, accountID string, minAmountCents, maxAmountCents int64) (VerificationChallenge, error) {
	if minAmountCents < 1 || maxAmountCents < minAmountCents {
		return VerificationChallenge{}, fmt.Errorf("%w: invalid verification amount range", ErrInvalidInput)
	}
	now := time.Now().UTC()
	challenge := VerificationChallenge{
		TenantID: tenantID, AccountID: accountID, CreatedAt: now, ExpiresAt: now.Add(verificationChallengeTTL),
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var status domain.TenantStatus
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantAccountNotFound
			}
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		var verified bool
		if err := tx.QueryRow(ctx, `SELECT verified FROM tenant_accounts WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenantID, accountID).Scan(&verified); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantAccountNotFound
			}
			return err
		}
		if verified {
			return ErrAccountAlreadyVerified
		}
		superseded, err := tx.Exec(ctx, `
			UPDATE account_verification_challenges
			SET superseded_at=clock_timestamp()
			WHERE tenant_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL
			  AND expires_at <= clock_timestamp()`, tenantID)
		if err != nil {
			return err
		}
		amount, err := uniqueVerificationAmount(ctx, tx, tenantID, minAmountCents, maxAmountCents)
		if err != nil {
			return err
		}
		challenge.AmountCents = amount
		if err := tx.QueryRow(ctx, `
			INSERT INTO account_verification_challenges (tenant_id, account_id, amount_cents, expires_at)
			VALUES ($1, $2, $3, $4)
			RETURNING id::text`, tenantID, accountID, amount, challenge.ExpiresAt).Scan(&challenge.ID); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) {
				switch pgErr.ConstraintName {
				case "uq_active_account_verification_challenge", "uq_active_verification_amount":
					return ErrVerificationChallengeExists
				}
			}
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "tenant_account.verification_challenge.create", "tenant_account", accountID, map[string]any{
			"amount_cents": amount, "expires_at": challenge.ExpiresAt, "superseded_expired_count": superseded.RowsAffected(),
		})
	})
	return challenge, err
}

func uniqueVerificationAmount(ctx context.Context, tx pgx.Tx, tenantID string, minAmountCents, maxAmountCents int64) (int64, error) {
	span := maxAmountCents - minAmountCents + 1
	if span < 1 {
		return 0, fmt.Errorf("%w: invalid verification amount range", ErrInvalidInput)
	}
	for i := int64(0); i < span && i < 200; i++ {
		amount, err := randomVerificationAmount(minAmountCents, maxAmountCents)
		if err != nil {
			return 0, err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM account_verification_challenges
				WHERE tenant_id=$1 AND consumed_at IS NULL AND superseded_at IS NULL AND expires_at > now() AND amount_cents=$2
			)`, tenantID, amount).Scan(&exists); err != nil {
			return 0, err
		}
		if !exists {
			return amount, nil
		}
	}
	return 0, fmt.Errorf("%w: no unique verification amount available", ErrInvalidInput)
}

func randomVerificationAmount(minAmountCents, maxAmountCents int64) (int64, error) {
	if minAmountCents < 1 || maxAmountCents < minAmountCents {
		return 0, fmt.Errorf("%w: invalid verification amount range", ErrInvalidInput)
	}
	span := new(big.Int).Sub(big.NewInt(maxAmountCents), big.NewInt(minAmountCents))
	span.Add(span, big.NewInt(1))
	offset, err := rand.Int(rand.Reader, span)
	if err != nil {
		return 0, fmt.Errorf("generate verification amount: %w", err)
	}
	return new(big.Int).Add(big.NewInt(minAmountCents), offset).Int64(), nil
}

func (s *Store) CurrentInboundAddress(ctx context.Context, tenantID string) (string, bool, error) {
	var address string
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT inbound_address FROM tenants WHERE id=$1`, tenantID).Scan(&address)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = address != ""
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return address, found, nil
}

func (s *Store) LatestActiveVerificationChallenge(ctx context.Context, tenantID, accountID string) (VerificationChallenge, bool, error) {
	var ch VerificationChallenge
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id::text, tenant_id, account_id, amount_cents, created_at, expires_at
			FROM account_verification_challenges
			WHERE tenant_id=$1 AND account_id=$2 AND consumed_at IS NULL AND superseded_at IS NULL AND expires_at > now()
			ORDER BY created_at DESC
			LIMIT 1`, tenantID, accountID).Scan(&ch.ID, &ch.TenantID, &ch.AccountID, &ch.AmountCents, &ch.CreatedAt, &ch.ExpiresAt)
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
		return VerificationChallenge{}, false, err
	}
	return ch, found, nil
}
