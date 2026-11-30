package domain

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
)

type FraudSignalKind string

const (
	FraudSignalPhone       FraudSignalKind = "PHONE"
	FraudSignalWhatsApp    FraudSignalKind = "WHATSAPP"
	FraudSignalReceiptHash FraudSignalKind = "RECEIPT_HASH"

	DefaultFraudSignalExpiry = 180 * 24 * time.Hour
)

func (k FraudSignalKind) Valid() bool {
	return k == FraudSignalPhone || k == FraudSignalWhatsApp || k == FraudSignalReceiptHash
}

type FraudSignalStatus string

const (
	FraudSignalActive    FraudSignalStatus = "ACTIVE"
	FraudSignalExpired   FraudSignalStatus = "EXPIRED"
	FraudSignalDisputed  FraudSignalStatus = "DISPUTED"
	FraudSignalWithdrawn FraudSignalStatus = "WITHDRAWN"
)

type FraudSignalReport struct {
	VerificationRequestID string
	Kind                  FraudSignalKind
	Identifier            string
}

type FraudSignal struct {
	ID                    string            `json:"id"`
	VerificationRequestID string            `json:"verification_request_id"`
	Kind                  FraudSignalKind   `json:"kind"`
	Status                FraudSignalStatus `json:"status"`
	ReportedAt            time.Time         `json:"reported_at"`
	ExpiresAt             time.Time         `json:"expires_at"`
}

type FraudSignalConsent struct {
	Accepted     bool       `json:"accepted"`
	TermsVersion string     `json:"terms_version,omitempty"`
	AcceptedAt   time.Time  `json:"accepted_at,omitempty"`
	WithdrawnAt  *time.Time `json:"withdrawn_at,omitempty"`
}

type FraudSignalNetworkStatus struct {
	Enabled      bool               `json:"enabled"`
	TermsVersion string             `json:"terms_version"`
	Consent      FraudSignalConsent `json:"consent"`
}

type FraudSignalSummary struct {
	Kind             FraudSignalKind `json:"kind"`
	ReportingTenants int             `json:"reporting_tenants"`
	FirstReportedAt  time.Time       `json:"first_reported_at"`
	LastReportedAt   time.Time       `json:"last_reported_at"`
	AgeSeconds       int64           `json:"age_seconds"`
}

type FraudSignalRepository interface {
	GetFraudSignalStatus(ctx context.Context, tenantID string) (FraudSignalNetworkStatus, error)
	AcceptFraudSignalTerms(ctx context.Context, tenantID, termsVersion string) (FraudSignalConsent, error)
	WithdrawFraudSignalConsent(ctx context.Context, tenantID, reason string) error
	ReportFraudSignal(ctx context.Context, tenantID string, input FraudSignalReport) (FraudSignal, error)
	LookupFraudSignal(ctx context.Context, tenantID string, kind FraudSignalKind, identifier string, now time.Time) (*FraudSignalSummary, error)
	DisputeFraudSignal(ctx context.Context, tenantID, signalID, reason string) (FraudSignal, error)
	WithdrawFraudSignal(ctx context.Context, tenantID, signalID, reason string) (FraudSignal, error)
}

func CanonicalFraudSignalIdentifier(kind FraudSignalKind, value string) (string, error) {
	if !kind.Valid() {
		return "", ErrInvalidFraudSignalIdentifier
	}
	value = strings.TrimSpace(value)
	if kind == FraudSignalReceiptHash {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != sha256.Size {
			return "", ErrInvalidFraudSignalIdentifier
		}
		return hex.EncodeToString(decoded), nil
	}

	var digits strings.Builder
	seenDigit := false
	hasCountryPrefix := false
	for i, r := range value {
		switch {
		case r == '+' && i == 0:
			hasCountryPrefix = true
			continue
		case unicode.IsDigit(r):
			if r < '0' || r > '9' {
				return "", ErrInvalidFraudSignalIdentifier
			}
			seenDigit = true
			digits.WriteRune(r)
		case unicode.IsSpace(r) || r == '-' || r == '(' || r == ')':
			continue
		default:
			return "", ErrInvalidFraudSignalIdentifier
		}
	}
	if !hasCountryPrefix || !seenDigit || digits.Len() < 8 || digits.Len() > 15 || digits.String()[0] == '0' {
		return "", ErrInvalidFraudSignalIdentifier
	}
	return "+" + digits.String(), nil
}

func FraudSignalDigest(salt []byte, kind FraudSignalKind, canonicalIdentifier string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, salt)
	_, _ = mac.Write([]byte(kind))
	_, _ = mac.Write([]byte{0})
	identifier := []byte(canonicalIdentifier)
	if kind == FraudSignalReceiptHash {
		if decoded, err := hex.DecodeString(canonicalIdentifier); err == nil {
			identifier = decoded
		}
	}
	_, _ = mac.Write(identifier)
	var digest [sha256.Size]byte
	copy(digest[:], mac.Sum(nil))
	return digest
}

var ErrInvalidFraudSignalIdentifier = errors.New("invalid fraud signal identifier")
