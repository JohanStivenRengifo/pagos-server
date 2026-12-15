package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func (s *Store) GetOnboardingWizard(ctx context.Context, tenantID string) (domain.OnboardingWizard, bool, error) {
	var wizard domain.OnboardingWizard
	var found bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT tenant_id, current_step, provider_choice, provider_risk_acknowledged, test_verification_started_at, completed_at, updated_at
			FROM onboarding_wizard WHERE tenant_id=$1`, tenantID)
		var providerChoice string
		if err := row.Scan(&wizard.TenantID, &wizard.CurrentStep, &providerChoice, &wizard.ProviderRiskAcknowledged, &wizard.TestVerificationStartedAt, &wizard.CompletedAt, &wizard.UpdatedAt); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		wizard.ProviderChoice = domain.ProviderChoice(providerChoice)
		found = true
		return nil
	})
	if err != nil {
		return domain.OnboardingWizard{}, false, err
	}
	return wizard, found, nil
}

func (s *Store) UpsertOnboardingWizard(ctx context.Context, wizard domain.OnboardingWizard) (domain.OnboardingWizard, error) {
	if wizard.TenantID == "" {
		return domain.OnboardingWizard{}, fmt.Errorf("%w: tenant_id is required", ErrInvalidInput)
	}
	if wizard.CurrentStep < 1 || wizard.CurrentStep > 5 {
		return domain.OnboardingWizard{}, fmt.Errorf("%w: invalid wizard step", ErrInvalidInput)
	}
	if !wizard.ProviderChoice.Valid() {
		return domain.OnboardingWizard{}, fmt.Errorf("%w: invalid provider choice", ErrInvalidInput)
	}
	wizard.UpdatedAt = time.Now().UTC()
	err := s.withTenantTx(ctx, wizard.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO onboarding_wizard (tenant_id, current_step, provider_choice, provider_risk_acknowledged, test_verification_started_at, completed_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7)
			ON CONFLICT (tenant_id) DO UPDATE SET
				current_step=EXCLUDED.current_step,
				provider_choice=EXCLUDED.provider_choice,
				provider_risk_acknowledged=EXCLUDED.provider_risk_acknowledged,
				test_verification_started_at=EXCLUDED.test_verification_started_at,
				completed_at=EXCLUDED.completed_at,
				updated_at=EXCLUDED.updated_at
		`, wizard.TenantID, wizard.CurrentStep, string(wizard.ProviderChoice), wizard.ProviderRiskAcknowledged, wizard.TestVerificationStartedAt, wizard.CompletedAt, wizard.UpdatedAt)
		return err
	})
	return wizard, err
}

func (s *Store) ensureOnboardingWizardTx(ctx context.Context, tx pgx.Tx, tenantID string) (domain.OnboardingWizard, error) {
	row := tx.QueryRow(ctx, `
		SELECT tenant_id, current_step, provider_choice, provider_risk_acknowledged, test_verification_started_at, completed_at, updated_at
		FROM onboarding_wizard WHERE tenant_id=$1 FOR UPDATE`, tenantID)
	var w domain.OnboardingWizard
	var providerChoice string
	err := row.Scan(&w.TenantID, &w.CurrentStep, &providerChoice, &w.ProviderRiskAcknowledged, &w.TestVerificationStartedAt, &w.CompletedAt, &w.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		w = domain.OnboardingWizard{TenantID: tenantID, CurrentStep: 1, UpdatedAt: time.Now().UTC()}
		_, err = tx.Exec(ctx, `
			INSERT INTO onboarding_wizard (tenant_id, current_step, provider_choice, provider_risk_acknowledged, updated_at)
			VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (tenant_id) DO NOTHING
		`, w.TenantID, w.CurrentStep, string(w.ProviderChoice), w.ProviderRiskAcknowledged, w.UpdatedAt)
		if err != nil {
			return domain.OnboardingWizard{}, err
		}
		return s.ensureOnboardingWizardTx(ctx, tx, tenantID)
	}
	if err != nil {
		return domain.OnboardingWizard{}, err
	}
	w.ProviderChoice = domain.ProviderChoice(providerChoice)
	return w, nil
}

func (s *Store) SaveOnboardingBusiness(ctx context.Context, tenantID string, name string, documentType domain.DocumentType, documentNumber string, logoContentType string, logoData []byte) (domain.Tenant, error) {
	name = strings.TrimSpace(name)
	documentNumber = strings.TrimSpace(documentNumber)
	if name == "" || len(name) > 120 {
		return domain.Tenant{}, fmt.Errorf("%w: business name is required", ErrInvalidInput)
	}
	if !documentType.Valid() || documentType == domain.DocumentTypeNone {
		return domain.Tenant{}, fmt.Errorf("%w: invalid document type", ErrInvalidInput)
	}
	if documentNumber == "" || len(documentNumber) > 32 {
		return domain.Tenant{}, fmt.Errorf("%w: invalid document number", ErrInvalidInput)
	}
	if !validDocumentNumber(documentType, documentNumber) {
		return domain.Tenant{}, fmt.Errorf("%w: invalid document number", ErrInvalidInput)
	}
	if len(logoData) > 0 && logoContentType == "" {
		return domain.Tenant{}, fmt.Errorf("%w: logo content type is required", ErrInvalidInput)
	}
	if len(logoData) == 0 {
		logoContentType = ""
	}
	var tenant domain.Tenant
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := ensureTenantActiveForOnboarding(ctx, tx, tenantID); err != nil {
			return err
		}
		var docType string
		if err := tx.QueryRow(ctx, `
			UPDATE tenants SET business_name=$2, document_type=$3, document_number=$4
			WHERE id=$1
			RETURNING `+tenantColumns, tenantID, name, string(documentType), documentNumber,
		).Scan(&tenant.ID, &tenant.Status, &tenant.RegisteredEmail, &tenant.AccountSuffix,
			&tenant.BusinessName, &docType, &tenant.DocumentNumber,
			&tenant.OnboardingCompletedAt, &tenant.InboundRisk, &tenant.InboundAddress,
			&tenant.Plan, &tenant.APIRateLimit, &tenant.APIRateWindowSeconds, new(int64), new(int64), new(int64), new(int64), &tenant.EmailProvider, &tenant.MailPolicies); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTenantNotFound
			}
			return err
		}
		tenant.DocumentType = domain.DocumentType(docType)
		if len(logoData) > 0 {
			if _, err := tx.Exec(ctx, `
				INSERT INTO tenant_branding (tenant_id, logo_content_type, logo_data, updated_at)
				VALUES ($1, $2, $3, now())
				ON CONFLICT (tenant_id) DO UPDATE
				SET logo_content_type=EXCLUDED.logo_content_type, logo_data=EXCLUDED.logo_data, updated_at=now()`,
				tenantID, logoContentType, logoData); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `DELETE FROM tenant_branding WHERE tenant_id=$1`, tenantID); err != nil {
			return err
		}
		w, err := s.ensureOnboardingWizardTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if w.CurrentStep < 2 {
			w.CurrentStep = 2
		}
		w.UpdatedAt = time.Now().UTC()
		if _, err := tx.Exec(ctx, `UPDATE onboarding_wizard SET current_step=$2, updated_at=$3 WHERE tenant_id=$1`, tenantID, w.CurrentStep, w.UpdatedAt); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "onboarding.business.saved", "tenant", tenantID, map[string]any{
			"document_type": string(documentType), "has_logo": len(logoData) > 0,
		})
	})
	if err != nil {
		return domain.Tenant{}, err
	}
	// reload with proper durations/accounts
	t, found, err := s.TenantByID(ctx, tenantID)
	if err != nil {
		return domain.Tenant{}, err
	}
	if !found {
		return domain.Tenant{}, ErrTenantNotFound
	}
	return t, nil
}

func (s *Store) SaveOnboardingAccount(ctx context.Context, tenantID, bank, last4, key string, keyType domain.BrebKeyType) (domain.TenantAccount, error) {
	bank = strings.ToUpper(strings.TrimSpace(bank))
	if bank != "BANCOLOMBIA" {
		return domain.TenantAccount{}, fmt.Errorf("%w: unsupported bank", ErrInvalidInput)
	}
	if len(last4) != 4 || !onlyDigits(last4) {
		return domain.TenantAccount{}, fmt.Errorf("%w: invalid last4", ErrInvalidInput)
	}
	if !keyType.Valid() || keyType == domain.BrebKeyTypeNone {
		return domain.TenantAccount{}, fmt.Errorf("%w: invalid Bre-B key type", ErrInvalidInput)
	}
	normalizedKey, err := normalizeBrebKey(keyType, key)
	if err != nil {
		return domain.TenantAccount{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var account domain.TenantAccount
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := ensureTenantActiveForOnboarding(ctx, tx, tenantID); err != nil {
			return err
		}
		var brebType string
		err := tx.QueryRow(ctx, `
			INSERT INTO tenant_accounts (tenant_id, bank, acct_last4, account_key, breb_key_type)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, bank, acct_last4) DO UPDATE
			SET account_key=EXCLUDED.account_key,
				breb_key_type=EXCLUDED.breb_key_type,
				verified=tenant_accounts.verified AND tenant_accounts.account_key=EXCLUDED.account_key,
				verified_at=CASE WHEN tenant_accounts.account_key=EXCLUDED.account_key THEN tenant_accounts.verified_at END
			RETURNING `+tenantAccountColumns, tenantID, bank, last4, normalizedKey, string(keyType),
		).Scan(&account.ID, &account.TenantID, &account.Bank, &account.Last4, &account.Key, &brebType, &account.Verified, &account.VerifiedAt)
		if err != nil {
			var pgErr interface{ SQLState() string }
			if errors.As(err, &pgErr) && pgErr.SQLState() == "23505" {
				return fmt.Errorf("%w: account key already registered", ErrInvalidInput)
			}
			return err
		}
		account.BrebKeyType = domain.BrebKeyType(brebType)
		// Keep the tenant's primary suffix aligned while there is a single account.
		if _, err := tx.Exec(ctx, `UPDATE tenants SET account_suffix=$2 WHERE id=$1 AND (SELECT count(*) FROM tenant_accounts WHERE tenant_id=$1)=1`, tenantID, last4); err != nil {
			return err
		}
		w, err := s.ensureOnboardingWizardTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if w.CurrentStep < 3 {
			w.CurrentStep = 3
		}
		w.UpdatedAt = time.Now().UTC()
		if _, err := tx.Exec(ctx, `UPDATE onboarding_wizard SET current_step=$2, updated_at=$3 WHERE tenant_id=$1`, tenantID, w.CurrentStep, w.UpdatedAt); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "onboarding.account.saved", "tenant_account", account.ID, map[string]any{
			"bank": bank, "acct_last4": last4, "breb_key_type": string(keyType),
		})
	})
	return account, err
}

func (s *Store) SaveOnboardingProvider(ctx context.Context, tenantID string, provider domain.ProviderChoice, acknowledgeRisk bool) (domain.Tenant, error) {
	if !provider.Valid() || provider == domain.ProviderChoiceNone {
		return domain.Tenant{}, fmt.Errorf("%w: invalid provider", ErrInvalidInput)
	}
	if provider.Risky() && !acknowledgeRisk {
		return domain.Tenant{}, fmt.Errorf("%w: risky provider requires acknowledgment", ErrInvalidInput)
	}
	inboundRisk := ""
	if provider.Risky() {
		inboundRisk = domain.InboundRiskDKIMBodyModified
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := ensureTenantActiveForOnboarding(ctx, tx, tenantID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET email_provider=$2, inbound_risk=$3 WHERE id=$1`, tenantID, string(provider), inboundRisk); err != nil {
			return err
		}
		w, err := s.ensureOnboardingWizardTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		w.ProviderChoice = provider
		w.ProviderRiskAcknowledged = acknowledgeRisk
		if w.CurrentStep < 4 {
			w.CurrentStep = 4
		}
		w.UpdatedAt = time.Now().UTC()
		if _, err := tx.Exec(ctx, `UPDATE onboarding_wizard SET current_step=$2, provider_choice=$3, provider_risk_acknowledged=$4, updated_at=$5 WHERE tenant_id=$1`,
			tenantID, w.CurrentStep, string(w.ProviderChoice), w.ProviderRiskAcknowledged, w.UpdatedAt); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "onboarding.provider.selected", "tenant", tenantID, map[string]any{
			"provider": string(provider), "risk_acknowledged": acknowledgeRisk, "inbound_risk": inboundRisk,
		})
	})
	if err != nil {
		return domain.Tenant{}, err
	}
	t, found, err := s.TenantByID(ctx, tenantID)
	if err != nil {
		return domain.Tenant{}, err
	}
	if !found {
		return domain.Tenant{}, ErrTenantNotFound
	}
	return t, nil
}

func (s *Store) CompleteOnboarding(ctx context.Context, tenantID string) (domain.OnboardingWizard, error) {
	var wizard domain.OnboardingWizard
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := ensureTenantActiveForOnboarding(ctx, tx, tenantID); err != nil {
			return err
		}
		var verified bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_accounts WHERE tenant_id=$1 AND verified)`, tenantID).Scan(&verified); err != nil {
			return err
		}
		if !verified {
			return fmt.Errorf("%w: account must be verified before completing onboarding", ErrInvalidInput)
		}
		w, err := s.ensureOnboardingWizardTx(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		w.CompletedAt = &now
		w.CurrentStep = 5
		w.UpdatedAt = now
		if _, err := tx.Exec(ctx, `UPDATE onboarding_wizard SET completed_at=$2, current_step=$3, updated_at=$4 WHERE tenant_id=$1`, tenantID, w.CompletedAt, w.CurrentStep, w.UpdatedAt); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tenants SET onboarding_completed_at=COALESCE(onboarding_completed_at,$2) WHERE id=$1`, tenantID, now); err != nil {
			return err
		}
		if err := writeAuditTx(ctx, tx, tenantID, "onboarding.completed", "tenant", tenantID, map[string]any{
			"completed_at": now,
		}); err != nil {
			return err
		}
		wizard = w
		return nil
	})
	return wizard, err
}

func ensureTenantActiveForOnboarding(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var status domain.TenantStatus
	if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrTenantNotFound
		}
		return err
	}
	if status != domain.TenantActive {
		return ErrTenantSuspended
	}
	return nil
}

func validDocumentNumber(docType domain.DocumentType, number string) bool {
	number = strings.TrimSpace(number)
	if number == "" {
		return false
	}
	switch docType {
	case domain.DocumentTypeNIT:
		for _, r := range number {
			if (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
		digits := 0
		for _, r := range number {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		return digits >= 6 && digits <= 12
	case domain.DocumentTypeCedula:
		for _, r := range number {
			if r < '0' || r > '9' {
				return false
			}
		}
		return len(number) >= 5 && len(number) <= 10
	default:
		return false
	}
}

func normalizeBrebKey(keyType domain.BrebKeyType, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch keyType {
	case domain.BrebKeyTypeCelular:
		if !onlyDigits(value) || len(value) != 10 || !strings.HasPrefix(value, "3") {
			return "", fmt.Errorf("celular Bre-B must be 10 digits starting with 3")
		}
		return value, nil
	case domain.BrebKeyTypeCedula:
		if !onlyDigits(value) || len(value) < 5 || len(value) > 10 {
			return "", fmt.Errorf("cédula Bre-B must be 5-10 digits")
		}
		return value, nil
	case domain.BrebKeyTypeCorreo:
		addr, err := canonicalEmail(value)
		if err != nil {
			return "", fmt.Errorf("correo Bre-B must be a valid email")
		}
		return addr, nil
	case domain.BrebKeyTypeAlias:
		value = strings.TrimSpace(value)
		if !strings.HasPrefix(value, "@") {
			value = "@" + value
		}
		key, err := domain.NormalizeAccountKey(value)
		if err != nil || !strings.HasPrefix(key, "@") || len(key) < 2 {
			return "", fmt.Errorf("alias Bre-B must start with @ and contain valid characters")
		}
		return key, nil
	default:
		return "", fmt.Errorf("unsupported Bre-B key type")
	}
}
