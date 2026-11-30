package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

var _ domain.FraudSignalRepository = (*Store)(nil)

type fraudNetworkConfig struct {
	enabled      bool
	salt         []byte
	termsVersion string
}

func (s *Store) GetFraudSignalStatus(ctx context.Context, tenantID string) (domain.FraudSignalNetworkStatus, error) {
	var status domain.FraudSignalNetworkStatus
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1)`, tenantID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrTenantNotFound
		}
		config, err := loadFraudNetworkConfig(ctx, tx)
		if err != nil {
			return err
		}
		consent, err := loadFraudConsent(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		status = domain.FraudSignalNetworkStatus{
			Enabled: config.enabled, TermsVersion: config.termsVersion,
			Consent: fraudConsentStatus(consent, config.termsVersion),
		}
		return nil
	})
	return status, err
}

func (s *Store) AcceptFraudSignalTerms(ctx context.Context, tenantID, termsVersion string) (domain.FraudSignalConsent, error) {
	var consent domain.FraudSignalConsent
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		config, err := loadFraudNetworkConfig(ctx, tx)
		if err != nil {
			return err
		}
		if termsVersion == "" || termsVersion != config.termsVersion {
			return ErrFraudSignalTermsMismatch
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO fraud_signal_consents (tenant_id, terms_version, accepted_at, withdrawn_at)
			VALUES ($1, $2, now(), NULL)
			ON CONFLICT (tenant_id) DO UPDATE SET
				terms_version=excluded.terms_version,
				accepted_at=now(),
				withdrawn_at=NULL`, tenantID, termsVersion); err != nil {
			return err
		}
		stored, err := loadFraudConsent(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		consent = fraudConsentStatus(stored, config.termsVersion)
		return writeAuditTx(ctx, tx, tenantID, "fraud_signal.consent.accept", "fraud_signal_consent", tenantID, map[string]any{
			"terms_version": termsVersion,
		})
	})
	return consent, err
}

func (s *Store) WithdrawFraudSignalConsent(ctx context.Context, tenantID, reason string) error {
	reason = strings.TrimSpace(reason)
	if !validReviewReason(reason) {
		return ErrInvalidInput
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		if _, err := tx.Exec(ctx, `
			UPDATE fraud_signal_consents SET withdrawn_at=now()
			WHERE tenant_id=$1 AND withdrawn_at IS NULL`, tenantID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE fraud_signal_reports
			SET status='WITHDRAWN', reason='CONSENT_WITHDRAWN', updated_at=now()
			WHERE tenant_id=$1 AND status='ACTIVE'`, tenantID)
		if err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "fraud_signal.consent.withdraw", "fraud_signal_consent", tenantID, map[string]any{
			"reason_hash": fraudSignalReasonHash(reason), "withdrawn_reports": tag.RowsAffected(),
		})
	})
}

func (s *Store) ReportFraudSignal(ctx context.Context, tenantID string, input domain.FraudSignalReport) (domain.FraudSignal, error) {
	canonical, err := domain.CanonicalFraudSignalIdentifier(input.Kind, input.Identifier)
	if err != nil || input.VerificationRequestID == "" {
		return domain.FraudSignal{}, ErrInvalidInput
	}
	var report domain.FraudSignal
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		config, err := loadFraudNetworkConfig(ctx, tx)
		if err != nil {
			return err
		}
		if !config.enabled || len(config.salt) != 32 {
			return ErrFraudSignalDisabled
		}
		if err := requireFraudConsent(ctx, tx, tenantID, config.termsVersion); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS(SELECT 1 FROM verification_requests WHERE tenant_id=$1 AND id=$2)`,
			tenantID, input.VerificationRequestID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrFraudSignalVerificationNotFound
		}
		if input.Kind == domain.FraudSignalReceiptHash {
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS(SELECT 1 FROM receipt_hashes
				WHERE tenant_id=$1 AND verification_request_id=$2 AND sha256=decode($3, 'hex'))`,
				tenantID, input.VerificationRequestID, canonical).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrFraudSignalReceiptNotFound
			}
		}

		now := time.Now().UTC()
		if _, err := tx.Exec(ctx, `
			UPDATE fraud_signal_reports SET status='EXPIRED', updated_at=now()
			WHERE tenant_id=$1 AND status='ACTIVE' AND expires_at<=$2`, tenantID, now); err != nil {
			return err
		}
		digest := domain.FraudSignalDigest(config.salt, input.Kind, canonical)
		err = tx.QueryRow(ctx, `
			INSERT INTO fraud_signal_reports
				(tenant_id, verification_request_id, signal_kind, signal_hash, reported_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT DO NOTHING
			RETURNING id::text, verification_request_id::text, signal_kind, status, reported_at, expires_at`,
			tenantID, input.VerificationRequestID, string(input.Kind), digest[:], now, now.Add(domain.DefaultFraudSignalExpiry),
		).Scan(&report.ID, &report.VerificationRequestID, &report.Kind, &report.Status, &report.ReportedAt, &report.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `
				SELECT id::text, verification_request_id::text, signal_kind, status, reported_at, expires_at
				FROM fraud_signal_reports
				WHERE tenant_id=$1 AND signal_kind=$2 AND signal_hash=$3 AND status='ACTIVE'`,
				tenantID, string(input.Kind), digest[:],
			).Scan(&report.ID, &report.VerificationRequestID, &report.Kind, &report.Status, &report.ReportedAt, &report.ExpiresAt)
		}
		if err != nil {
			return err
		}
		report.ReportedAt = report.ReportedAt.UTC()
		report.ExpiresAt = report.ExpiresAt.UTC()
		return writeAuditTx(ctx, tx, tenantID, "fraud_signal.report", "fraud_signal", report.ID, map[string]any{
			"verification_request_id": report.VerificationRequestID,
			"kind":                    report.Kind,
		})
	})
	return report, err
}

func (s *Store) LookupFraudSignal(ctx context.Context, tenantID string, kind domain.FraudSignalKind, identifier string, now time.Time) (*domain.FraudSignalSummary, error) {
	canonical, err := domain.CanonicalFraudSignalIdentifier(kind, identifier)
	if err != nil || now.IsZero() {
		return nil, ErrInvalidInput
	}
	var summary *domain.FraudSignalSummary
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		status, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if status != domain.TenantActive {
			return ErrTenantSuspended
		}
		config, err := loadFraudNetworkConfig(ctx, tx)
		if err != nil {
			return err
		}
		if !config.enabled || len(config.salt) != 32 {
			return nil
		}
		if err := requireFraudConsent(ctx, tx, tenantID, config.termsVersion); err != nil {
			return err
		}
		digest := domain.FraudSignalDigest(config.salt, kind, canonical)
		var count int
		var first, last time.Time
		err = tx.QueryRow(ctx, `
			SELECT reporting_tenants, first_reported_at, last_reported_at
			FROM fraud_signal_threshold($1, $2)`, string(kind), digest[:],
		).Scan(&count, &first, &last)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		summary = &domain.FraudSignalSummary{
			Kind: kind, ReportingTenants: count, FirstReportedAt: first.UTC(), LastReportedAt: last.UTC(),
			AgeSeconds: int64(now.UTC().Sub(first).Seconds()),
		}
		if summary.AgeSeconds < 0 {
			summary.AgeSeconds = 0
		}
		return nil
	})
	return summary, err
}

func (s *Store) DisputeFraudSignal(ctx context.Context, tenantID, signalID, reason string) (domain.FraudSignal, error) {
	return s.changeFraudSignal(ctx, tenantID, signalID, reason, domain.FraudSignalDisputed, "fraud_signal.dispute")
}

func (s *Store) WithdrawFraudSignal(ctx context.Context, tenantID, signalID, reason string) (domain.FraudSignal, error) {
	return s.changeFraudSignal(ctx, tenantID, signalID, reason, domain.FraudSignalWithdrawn, "fraud_signal.withdraw")
}

func (s *Store) changeFraudSignal(ctx context.Context, tenantID, signalID, reason string, status domain.FraudSignalStatus, action string) (domain.FraudSignal, error) {
	reason = strings.TrimSpace(reason)
	if signalID == "" || !validReviewReason(reason) {
		return domain.FraudSignal{}, ErrInvalidInput
	}
	var report domain.FraudSignal
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tenantStatus, err := lockTenant(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if tenantStatus != domain.TenantActive {
			return ErrTenantSuspended
		}
		now := time.Now().UTC()
		err = tx.QueryRow(ctx, `
			UPDATE fraud_signal_reports
			SET status=$3, reason=$4, updated_at=$5
			WHERE tenant_id=$1 AND id=$2 AND status='ACTIVE' AND expires_at>$5
			RETURNING id::text, verification_request_id::text, signal_kind, status, reported_at, expires_at`,
			tenantID, signalID, string(status), "USER_PROVIDED", now,
		).Scan(&report.ID, &report.VerificationRequestID, &report.Kind, &report.Status, &report.ReportedAt, &report.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM fraud_signal_reports WHERE tenant_id=$1 AND id=$2)`, tenantID, signalID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return ErrFraudSignalNotFound
			}
			return ErrFraudSignalNotActive
		}
		if err != nil {
			return err
		}
		report.ReportedAt = report.ReportedAt.UTC()
		report.ExpiresAt = report.ExpiresAt.UTC()
		return writeAuditTx(ctx, tx, tenantID, action, "fraud_signal", report.ID, map[string]any{
			"status": report.Status, "reason_hash": fraudSignalReasonHash(reason),
		})
	})
	return report, err
}

func loadFraudNetworkConfig(ctx context.Context, tx pgx.Tx) (fraudNetworkConfig, error) {
	var config fraudNetworkConfig
	err := tx.QueryRow(ctx, `
		SELECT enabled, coalesce(hmac_salt, ''::bytea), terms_version
		FROM fraud_signal_network_config WHERE singleton`).Scan(&config.enabled, &config.salt, &config.termsVersion)
	if errors.Is(err, pgx.ErrNoRows) {
		return fraudNetworkConfig{}, nil
	}
	return config, err
}

func loadFraudConsent(ctx context.Context, tx pgx.Tx, tenantID string) (domain.FraudSignalConsent, error) {
	var consent domain.FraudSignalConsent
	err := tx.QueryRow(ctx, `
		SELECT terms_version, accepted_at, withdrawn_at
		FROM fraud_signal_consents WHERE tenant_id=$1`, tenantID,
	).Scan(&consent.TermsVersion, &consent.AcceptedAt, &consent.WithdrawnAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.FraudSignalConsent{}, nil
	}
	return consent, err
}

func fraudConsentStatus(consent domain.FraudSignalConsent, currentTerms string) domain.FraudSignalConsent {
	consent.Accepted = consent.TermsVersion != "" && consent.TermsVersion == currentTerms && consent.WithdrawnAt == nil
	consent.AcceptedAt = consent.AcceptedAt.UTC()
	if consent.WithdrawnAt != nil {
		utc := consent.WithdrawnAt.UTC()
		consent.WithdrawnAt = &utc
	}
	return consent
}

func fraudSignalReasonHash(reason string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(reason)))
	return hex.EncodeToString(sum[:])
}

func requireFraudConsent(ctx context.Context, tx pgx.Tx, tenantID, termsVersion string) error {
	consent, err := loadFraudConsent(ctx, tx, tenantID)
	if err != nil {
		return err
	}
	if !fraudConsentStatus(consent, termsVersion).Accepted {
		return ErrFraudSignalConsentRequired
	}
	return nil
}
