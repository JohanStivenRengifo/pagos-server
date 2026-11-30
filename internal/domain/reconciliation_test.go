package domain

import (
	"strings"
	"testing"
)

func TestNewAmountReconciliationSuggestionDescribesPartialAndExcessPayments(t *testing.T) {
	partial := NewAmountReconciliationSuggestion("intent-1", "transfer-1", 100000, 90000)
	if partial.Kind != ReconciliationSuggestionPartial || partial.InboundMessageID != "transfer-1" ||
		partial.PaymentIntentID != "intent-1" || partial.ExpectedAmountCents != 100000 ||
		partial.ReceivedAmountCents != 90000 || !strings.Contains(partial.Message, "90000") ||
		!strings.Contains(partial.Message, "100000") {
		t.Fatalf("partial suggestion = %+v", partial)
	}

	excess := NewAmountReconciliationSuggestion("intent-2", "transfer-2", 100000, 110000)
	if excess.Kind != ReconciliationSuggestionExcess || !strings.Contains(excess.Message, "110000") ||
		!strings.Contains(excess.Message, "100000") {
		t.Fatalf("excess suggestion = %+v", excess)
	}
}

func TestNewAmountReconciliationSuggestionRejectsEqualAmounts(t *testing.T) {
	if got := NewAmountReconciliationSuggestion("intent", "transfer", 100000, 100000); got.Kind != "" {
		t.Fatalf("equal amounts produced a suggestion: %+v", got)
	}
}
