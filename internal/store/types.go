package store

import (
	"errors"

	"pagos/internal/domain"
)

var (
	ErrNoUniqueAmount      = errors.New("no unique pending amount is available")
	ErrIdempotencyConflict = errors.New("idempotency key was already used with different parameters")
	ErrEmailExists         = errors.New("registered email already exists")
	ErrReviewQuotaExceeded = errors.New("tenant review storage quota exceeded")
	ErrInvalidInput        = errors.New("invalid input")
	ErrTenantNotFound      = errors.New("tenant not found")
)

const MaxReviewStorageBytes int64 = 64 << 20

type MailSenderPolicy = domain.MailSenderPolicy
type TenantAccount = domain.TenantAccount
type Tenant = domain.Tenant
type NewTenant = domain.NewTenant
type CreatedTenant = domain.CreatedTenant
type PaymentIntent = domain.PaymentIntent
type BankMessage = domain.BankMessage
type ReviewMessage = domain.ReviewMessage
type IngestResult = domain.IngestResult
type InboundMessage = domain.InboundMessage
