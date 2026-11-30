package domain

import (
	"net/mail"
	"time"
)

type TransferClassification string

const (
	ReceivedTransfer TransferClassification = "RECEIVED_TRANSFER"
	IgnoredTransfer  TransferClassification = "IGNORED"
)

type ParsedTransfer struct {
	PayerName      string
	AmountCents    int64
	AccountSuffix  string
	AccountKey     string
	Date           time.Time
	MessageID      string
	NormalizedBody []byte
	Classification TransferClassification
}

type Parser interface {
	Version() string
	Parse(msg *mail.Message) (ParsedTransfer, error)
}

type PaymentIntent struct {
	ID                  string
	TenantID            string
	ExpectedAmountCents int64
	Status              string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	GraceUntil          time.Time
	PaidAt              *time.Time
	MatchedMessageID    string
	ReviewRequired      bool
	ReviewReason        string
	PublicToken         string
}

type PublicPayment struct {
	Intent       PaymentIntent
	Bank         string
	AccountLast4 string
	BankKey      string
}

type BankMessage struct {
	TenantID      string
	Source        string
	ParserVersion string
	MessageID     string
	DKIMDomain    string
	BodyHash      [32]byte
	SignedHeaders []string
	FromAddress   string
	ToAddresses   []string
	Payment       ParsedTransfer
	Raw           []byte
}

type ReviewMessage struct {
	TenantID       string
	Source         string
	MessageID      string
	DKIMDomain     string
	BodyHash       [32]byte
	SignedHeaders  []string
	FromAddress    string
	ToAddresses    []string
	PayerName      string
	AccountKey     string
	Classification string
	ParserVersion  string
	Reason         string
	Status         string
	Raw            []byte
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
	AccountKey             string
	PayerName              string
	PayerID                string
	Classification         string
	ParserVersion          string
	Status                 string
	Reason                 string
	RawMessage             []byte
	RawKeyVersion          string
	RawNonce               []byte
	ReceivedAt             time.Time
	MatchedPaymentIntentID string
	ReviewSuggestion       string
}
