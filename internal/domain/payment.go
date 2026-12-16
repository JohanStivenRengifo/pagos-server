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
	Concept             string
	CustomerName        string
	CustomerPhone       string
	// PayerName and TransferAt come from the bank alert that paid this intent.
	PayerName  string
	TransferAt *time.Time
}

// NewPaymentIntent carries everything a business person entered for a new
// cobro. CustomerName and CustomerPhone are optional.
type NewPaymentIntent struct {
	TenantID        string
	IdempotencyKey  string
	BaseAmountCents int64
	TTL             time.Duration
	Concept         string
	CustomerName    string
	CustomerPhone   string
}

// ValidCustomerPhone accepts an optional Colombian-style phone: digits with
// spaces, dashes, parentheses or a leading plus. Empty means "not provided".
func ValidCustomerPhone(value string) bool {
	if value == "" {
		return true
	}
	if len(value) < 7 || len(value) > 20 {
		return false
	}
	digits := 0
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r == '+' || r == '-' || r == ' ' || r == '(' || r == ')':
		default:
			return false
		}
	}
	return digits >= 7
}

// IntentState is the Spanish, non-technical state shown in the panel and used
// as the list filter.
type IntentState string

const (
	IntentStateWaiting   IntentState = "esperando"
	IntentStateVerifying IntentState = "verificando"
	IntentStatePaid      IntentState = "pagado"
	IntentStateLatePaid  IntentState = "pagado_tarde"
	IntentStateReview    IntentState = "revisar"
	IntentStateExpired   IntentState = "vencido"
)

// IntentStates is the display and filter order of every cobro state.
var IntentStates = []IntentState{
	IntentStateWaiting, IntentStateVerifying, IntentStatePaid,
	IntentStateLatePaid, IntentStateReview, IntentStateExpired,
}

func (s IntentState) Valid() bool {
	for _, state := range IntentStates {
		if s == state {
			return true
		}
	}
	return false
}

func (s IntentState) Label() string {
	switch s {
	case IntentStateWaiting:
		return "Esperando"
	case IntentStateVerifying:
		return "Verificando"
	case IntentStatePaid:
		return "Pagado"
	case IntentStateLatePaid:
		return "Pagado tarde"
	case IntentStateReview:
		return "Revisar"
	case IntentStateExpired:
		return "Vencido"
	default:
		return ""
	}
}

// PaymentIntentState maps an intent to what a non-technical user needs to see.
// Expiry is evaluated here too so a PENDING row past its grace window never
// shows as waiting even before the next expiry sweep.
func PaymentIntentState(intent PaymentIntent, now time.Time) IntentState {
	switch intent.Status {
	case "PAID":
		return IntentStatePaid
	case "LATE_MATCHED":
		return IntentStateLatePaid
	case "EXPIRED":
		return IntentStateExpired
	case "PENDING":
		if intent.ReviewRequired {
			return IntentStateReview
		}
		if !intent.ExpiresAt.IsZero() && !now.Before(intent.ExpiresAt) {
			if intent.GraceUntil.IsZero() || now.Before(intent.GraceUntil) {
				return IntentStateVerifying
			}
			return IntentStateExpired
		}
		return IntentStateWaiting
	default:
		return IntentStateWaiting
	}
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
