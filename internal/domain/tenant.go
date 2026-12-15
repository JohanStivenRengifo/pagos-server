package domain

import (
	"errors"
	"time"
)

var ErrTenantSuspended = errors.New("tenant is suspended")

type MailSenderPolicy struct {
	FromDomain string `json:"from_domain"`
	DKIMDomain string `json:"dkim_domain"`
}

type TenantStatus string

const (
	TenantActive    TenantStatus = "ACTIVE"
	TenantSuspended TenantStatus = "SUSPENDED"
	TenantDeleted   TenantStatus = "DELETED"
)

func (s TenantStatus) Valid() bool {
	return s == TenantActive || s == TenantSuspended || s == TenantDeleted
}

type TenantAccount struct {
	ID          string
	TenantID    string
	Bank        string
	Last4       string
	Key         string
	BrebKeyType BrebKeyType
	Verified    bool
	VerifiedAt  *time.Time
}

type TenantBranding struct {
	TenantID        string
	LogoContentType string
	LogoData        []byte
	UpdatedAt       time.Time
}

type Tenant struct {
	ID                    string
	Status                TenantStatus
	RegisteredEmail       string
	AccountSuffix         string
	BusinessName          string
	DocumentType          DocumentType
	DocumentNumber        string
	OnboardingCompletedAt *time.Time
	InboundRisk           string
	InboundAddress        string
	Plan                  string
	APIRateLimit          int
	APIRateWindowSeconds  int64
	IntentTTL             time.Duration
	GraceWindow           time.Duration
	RawRetention          time.Duration
	ParsedRetention       time.Duration
	EmailProvider         string
	MailPolicies          []MailSenderPolicy
	Accounts              []TenantAccount
}

type TenantLifecycleUpdate struct {
	Status               *TenantStatus
	Plan                 *string
	APIRateLimit         *int
	APIRateWindowSeconds *int64
	RawRetentionSeconds  *int64
}

type VerificationChallenge struct {
	ID          string
	TenantID    string
	AccountID   string
	AmountCents int64
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

type NewTenant struct {
	RegisteredEmail    string
	AccountSuffix      string
	AccountKey         string
	InboundDomain      string
	IntentTTLSeconds   int64
	GraceWindowSeconds *int64
	EmailProvider      string
	MailPolicies       []MailSenderPolicy
}

type CreatedTenant struct {
	Tenant
	InboundAddress string
	APIKey         string
}
