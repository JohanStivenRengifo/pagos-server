package domain

import (
	"fmt"
	"time"
)

type ReconciliationSuggestionKind string

const (
	ReconciliationSuggestionPartial ReconciliationSuggestionKind = "PARTIAL_PAYMENT"
	ReconciliationSuggestionExcess  ReconciliationSuggestionKind = "EXCESS_PAYMENT"
)

const (
	ReviewReasonPartialPayment = "PARTIAL_PAYMENT"
	ReviewReasonExcessPayment  = "EXCESS_PAYMENT"
)

type ReconciliationSuggestion struct {
	Kind                ReconciliationSuggestionKind `json:"kind"`
	PaymentIntentID     string                       `json:"payment_intent_id"`
	InboundMessageID    string                       `json:"inbound_message_id"`
	ExpectedAmountCents int64                        `json:"expected_amount_cents"`
	ReceivedAmountCents int64                        `json:"received_amount_cents"`
	Message             string                       `json:"message"`
}

type ReconciliationResult struct {
	ID               string    `json:"id"`
	PaymentIntentID  string    `json:"payment_intent_id"`
	InboundMessageID string    `json:"inbound_message_id"`
	AmountCents      int64     `json:"amount_cents"`
	Status           string    `json:"status"`
	Reason           string    `json:"reason"`
	CreatedAt        time.Time `json:"created_at"`
}

func NewAmountReconciliationSuggestion(paymentIntentID, inboundMessageID string, expectedAmountCents, receivedAmountCents int64) ReconciliationSuggestion {
	if expectedAmountCents <= 0 || receivedAmountCents <= 0 || expectedAmountCents == receivedAmountCents {
		return ReconciliationSuggestion{}
	}
	kind := ReconciliationSuggestionPartial
	if receivedAmountCents > expectedAmountCents {
		kind = ReconciliationSuggestionExcess
	}
	return ReconciliationSuggestion{
		Kind: kind, PaymentIntentID: paymentIntentID, InboundMessageID: inboundMessageID,
		ExpectedAmountCents: expectedAmountCents, ReceivedAmountCents: receivedAmountCents,
		Message: fmt.Sprintf("Authentic transfer of %d cents differs from expected %d cents for pending intent %s; review before manual reconciliation.", receivedAmountCents, expectedAmountCents, paymentIntentID),
	}
}
