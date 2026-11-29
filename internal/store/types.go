package store

import (
	"errors"
	"time"

	"pagos/internal/mail"
)

var (
	ErrNoUniqueAmount      = errors.New("no unique pending amount is available")
	ErrIdempotencyConflict = errors.New("idempotency key was already used with different parameters")
	ErrEmailExists         = errors.New("registered email already exists")
	ErrReviewQuotaExceeded = errors.New("tenant review storage quota exceeded")
)

const MaxReviewStorageBytes int64 = 64 << 20

type Tenant struct {
	ID              string
	RegisteredEmail string
	AccountSuffix   string
}

type NewTenant struct {
	RegisteredEmail string
	AccountSuffix   string
	InboundDomain   string
}

type CreatedTenant struct {
	Tenant
	InboundAddress string
	APIKey         string
}

type PaymentIntent struct {
	ID                  string
	TenantID            string
	ExpectedAmountCents int64
	Status              string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	PaidAt              *time.Time
	MatchedMessageID    string
}

type BankMessage struct {
	TenantID      string
	Source        string
	MessageID     string
	DKIMDomain    string
	BodyHash      [32]byte
	SignedHeaders []string
	FromAddress   string
	ToAddresses   []string
	Payment       mail.Payment
	Raw           []byte
}

type ReviewMessage struct {
	TenantID      string
	Source        string
	MessageID     string
	DKIMDomain    string
	BodyHash      [32]byte
	SignedHeaders []string
	FromAddress   string
	ToAddresses   []string
	Reason        string
	Raw           []byte
}

type IngestResult struct {
	Status          string
	PaymentIntentID string
	Duplicate       bool
}

type InboundMessage struct {
	ID                     string
	TenantID               string
	Source                 string
	MessageID              string
	DKIMDomain             string
	BodyHash               [32]byte
	SignedHeaders          []string
	FromAddress            string
	ToAddresses            []string
	MessageDate            *time.Time
	AmountCents            *int64
	AccountSuffix          string
	Status                 string
	Reason                 string
	RawMessage             []byte
	ReceivedAt             time.Time
	MatchedPaymentIntentID string
}
