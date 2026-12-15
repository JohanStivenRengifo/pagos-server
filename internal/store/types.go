package store

import (
	"errors"

	"pagos/internal/domain"
)

var (
	ErrNoUniqueAmount              = errors.New("no unique pending amount is available")
	ErrIdempotencyConflict         = errors.New("idempotency key was already used with different parameters")
	ErrEmailExists                 = errors.New("registered email already exists")
	ErrReviewQuotaExceeded         = errors.New("tenant review storage quota exceeded")
	ErrInvalidInput                = errors.New("invalid input")
	ErrTenantNotFound              = errors.New("tenant not found")
	ErrUserExists                  = errors.New("user already exists")
	ErrUserNotFound                = errors.New("user not found")
	ErrMembershipExists            = errors.New("membership already exists")
	ErrMembershipNotFound          = errors.New("membership not found")
	ErrRoleNotAssignable           = errors.New("role cannot be assigned by this actor")
	ErrLastOwner                   = errors.New("the last OWNER cannot be removed or demoted")
	ErrInvitationExists            = errors.New("an invitation for this email is already pending")
	ErrInvitationNotFound          = errors.New("invitation not found")
	ErrInvitationExpired           = errors.New("invitation expired")
	ErrInvitationUsed              = errors.New("invitation already used")
	ErrInvitationEmailMismatch     = errors.New("invitation belongs to another email")
	ErrAPIKeyNotFound              = errors.New("API key not found")
	ErrTenantSuspended             = domain.ErrTenantSuspended
	ErrTenantAccountNotFound       = errors.New("tenant account not found")
	ErrPaymentIntentNotFound       = errors.New("payment intent not found")
	ErrPaymentIntentNotPending     = errors.New("payment intent is not pending")
	ErrPublicPaymentTokenNotFound  = errors.New("public payment token not found")
	ErrInboundMessageNotFound      = errors.New("inbound message not found")
	ErrTransferNotReconcilable     = errors.New("authentic unmatched or review transfer is required")
	ErrAccountAlreadyVerified      = errors.New("account is already verified")
	ErrVerificationChallengeExists = errors.New("an active verification challenge already exists")
	ErrInvalidWebhook              = domain.ErrInvalidWebhook
	ErrWebhookNotFound             = domain.ErrWebhookNotFound
	ErrWebhookNotDeadLetter        = domain.ErrWebhookNotDeadLetter
	ErrWebhookDeliveryNotFound     = domain.ErrWebhookDeliveryNotFound
	ErrWebhookAggregateDeferred    = domain.ErrWebhookAggregateDeferred
	ErrRawMailCipherUnavailable    = errors.New("raw-mail cipher is not configured")
)

var (
	ErrFraudSignalDisabled             = errors.New("fraud signal network is disabled")
	ErrFraudSignalConsentRequired      = errors.New("fraud signal consent is required")
	ErrFraudSignalTermsMismatch        = errors.New("fraud signal terms version does not match")
	ErrFraudSignalNotFound             = errors.New("fraud signal not found")
	ErrFraudSignalNotActive            = errors.New("fraud signal is not active")
	ErrFraudSignalVerificationNotFound = errors.New("verification request not found")
	ErrFraudSignalReceiptNotFound      = errors.New("receipt hash not found")
)

const MaxReviewStorageBytes int64 = 64 << 20

type MailSenderPolicy = domain.MailSenderPolicy
type TenantAccount = domain.TenantAccount
type Tenant = domain.Tenant
type NewTenant = domain.NewTenant
type CreatedTenant = domain.CreatedTenant
type TenantLifecycleUpdate = domain.TenantLifecycleUpdate
type VerificationChallenge = domain.VerificationChallenge
type PaymentIntent = domain.PaymentIntent
type PublicPayment = domain.PublicPayment
type BankMessage = domain.BankMessage
type ReviewMessage = domain.ReviewMessage
type IngestResult = domain.IngestResult
type InboundMessage = domain.InboundMessage
type VerificationRequest = domain.VerificationRequest
type VerificationPolicy = domain.VerificationPolicy
type VerificationResult = domain.VerificationResult
type VerificationStatus = domain.VerificationStatus
type AuthenticTransfer = domain.AuthenticTransfer
type ReceiptHashes = domain.ReceiptHashes
type RiskPolicy = domain.RiskPolicy
type RiskAssessment = domain.RiskAssessment
type ReconciliationResult = domain.ReconciliationResult
type User = domain.User
type NewUser = domain.NewUser
type Membership = domain.Membership
type NewMembership = domain.NewMembership
type APIKey = domain.APIKey
type NewAPIKey = domain.NewAPIKey
type CreatedAPIKey = domain.CreatedAPIKey
type APIKeyResolution = domain.APIKeyResolution
type Scope = domain.Scope
type Role = domain.Role
type AuditEntry = domain.AuditEntry
type WebhookEvent = domain.WebhookEvent
type WebhookEventType = domain.WebhookEventType
type WebhookEventStatus = domain.WebhookEventStatus
type NewWebhookEvent = domain.NewWebhookEvent
type WebhookEndpoint = domain.WebhookEndpoint
type CreatedWebhookEndpoint = domain.CreatedWebhookEndpoint
type NewWebhookEndpoint = domain.NewWebhookEndpoint
type ClaimedWebhookDelivery = domain.ClaimedWebhookDelivery
type WebhookDeliveryResult = domain.WebhookDeliveryResult
type PayerDeletionResult = domain.PayerDeletionResult
