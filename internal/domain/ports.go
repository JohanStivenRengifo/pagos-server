package domain

import (
	"context"
	"time"
)

type TenantRepository interface {
	TenantByID(ctx context.Context, id string) (Tenant, bool, error)
	TenantByAPIKey(ctx context.Context, key string) (Tenant, bool, error)
	TenantByInboundAddress(ctx context.Context, address string) (Tenant, bool, error)
	CreateTenant(ctx context.Context, input NewTenant) (CreatedTenant, error)
	UpdateMailPolicy(ctx context.Context, tenantID string, policies []MailSenderPolicy) error
	UpsertTenantAccount(ctx context.Context, tenantID, bank, last4, key string) error
}

type OnboardingWizardRepository interface {
	TenantBranding(ctx context.Context, tenantID string) (TenantBranding, bool, error)
	GetOnboardingWizard(ctx context.Context, tenantID string) (OnboardingWizard, bool, error)
	UpsertOnboardingWizard(ctx context.Context, wizard OnboardingWizard) (OnboardingWizard, error)
	SaveOnboardingBusiness(ctx context.Context, tenantID string, name string, documentType DocumentType, documentNumber string, logoContentType string, logoData []byte) (Tenant, error)
	SaveOnboardingAccount(ctx context.Context, tenantID, bank, last4, key string, keyType BrebKeyType) (TenantAccount, error)
	SaveOnboardingProvider(ctx context.Context, tenantID string, provider ProviderChoice, acknowledgeRisk bool) (Tenant, error)
	CompleteOnboarding(ctx context.Context, tenantID string) (OnboardingWizard, error)
}

type OnboardingRepository interface {
	ListTenantAccounts(ctx context.Context, tenantID string) ([]TenantAccount, error)
	UpdateTenantLifecycle(ctx context.Context, tenantID string, input TenantLifecycleUpdate) (Tenant, error)
	RotateInboundAddress(ctx context.Context, tenantID string, overlapSeconds int64) (string, error)
	CreateAccountVerificationChallenge(ctx context.Context, tenantID, accountID string, minAmountCents, maxAmountCents int64) (VerificationChallenge, error)
	OnboardingWizardRepository
}

type PaymentRepository interface {
	CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (PaymentIntent, error)
	GetPaymentIntent(ctx context.Context, tenantID, id string) (PaymentIntent, bool, error)
	ListPaymentIntents(ctx context.Context, tenantID string, limit, offset int) ([]PaymentIntent, error)
}

type InboundRepository interface {
	IngestBankMessage(ctx context.Context, input BankMessage) (IngestResult, error)
	RecordReview(ctx context.Context, input ReviewMessage) error
	GetInboundMessage(ctx context.Context, tenantID, id string) (InboundMessage, bool, error)
	ListInboundMessages(ctx context.Context, tenantID, status string, limit, offset int) ([]InboundMessage, error)
}

type GmailConfirmationRepository interface {
	SaveGmailConfirmation(ctx context.Context, tenantID, code string, receivedAt time.Time) error
	LatestGmailConfirmation(ctx context.Context, tenantID string, now time.Time) (string, bool, error)
}

type IdentityRepository interface {
	ResolveAPIKey(ctx context.Context, key string) (APIKeyResolution, bool, error)
	CreateUser(ctx context.Context, input NewUser) (User, error)
	ListUsers(ctx context.Context, tenantID string) ([]User, error)
	CreateMembership(ctx context.Context, input NewMembership) (Membership, error)
	ListMemberships(ctx context.Context, tenantID string) ([]Membership, error)
	CreateAPIKey(ctx context.Context, input NewAPIKey) (CreatedAPIKey, error)
	ListAPIKeys(ctx context.Context, tenantID string) ([]APIKey, error)
	RotateAPIKey(ctx context.Context, tenantID, keyID string) (CreatedAPIKey, error)
	RevokeAPIKey(ctx context.Context, tenantID, keyID string) error
}

type AuditRepository interface {
	AppendAudit(ctx context.Context, entry AuditEntry) error
	ListAudit(ctx context.Context, tenantID string, limit, offset int) ([]AuditEntry, error)
}

type WebhookRepository interface {
	CreateWebhookEndpoint(ctx context.Context, input NewWebhookEndpoint) (CreatedWebhookEndpoint, error)
	ListWebhookEndpoints(ctx context.Context, tenantID string) ([]WebhookEndpoint, error)
	GetWebhookEndpoint(ctx context.Context, tenantID, endpointID string) (WebhookEndpoint, bool, error)
	EmitWebhookEvent(ctx context.Context, input NewWebhookEvent) (WebhookEvent, bool, error)
	ListWebhookEvents(ctx context.Context, tenantID, status string, limit int) ([]WebhookEvent, error)
	GetWebhookEvent(ctx context.Context, tenantID, eventID string) (WebhookEvent, bool, error)
	ReplayWebhookEvent(ctx context.Context, tenantID, eventID string) (int, error)
}

type WebhookWorkerRepository interface {
	ActiveTenantIDs(ctx context.Context, after string, limit int) ([]string, error)
	TenantStatus(ctx context.Context, tenantID string) (TenantStatus, bool, error)
	ClaimWebhookDeliveries(ctx context.Context, tenantID string, now time.Time, lease time.Duration, limit int) ([]ClaimedWebhookDelivery, error)
	ReconcileWebhookAggregates(ctx context.Context, tenantID string, limit int) (int, error)
	CompleteWebhookDelivery(ctx context.Context, result WebhookDeliveryResult) error
	ReleaseWebhookDeliveries(ctx context.Context, tenantID string, deliveryIDs []string, nextAttemptAt time.Time) error
}

type Repository interface {
	TenantRepository
	OnboardingRepository
	PaymentRepository
	InboundRepository
	VerificationRepository
	FraudSignalRepository
	GmailConfirmationRepository
	IdentityRepository
	AuditRepository
	WebhookRepository
	RetentionRepository
	APIQuotaRepository
	Ping(ctx context.Context) error
}
