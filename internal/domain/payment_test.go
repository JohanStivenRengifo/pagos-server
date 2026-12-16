package domain

import (
	"testing"
	"time"
)

func TestPaymentIntentState(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	hourAgo := now.Add(-time.Hour)
	inAnHour := now.Add(time.Hour)
	inTwoHours := now.Add(2 * time.Hour)
	base := PaymentIntent{ExpectedAmountCents: 50037}

	tests := []struct {
		name   string
		intent PaymentIntent
		want   IntentState
	}{
		{name: "pending before expiry waits", intent: withIntent(base, "PENDING", inAnHour, inTwoHours), want: IntentStateWaiting},
		{name: "pending review needs review", intent: func() PaymentIntent {
			i := withIntent(base, "PENDING", inAnHour, inTwoHours)
			i.ReviewRequired = true
			return i
		}(), want: IntentStateReview},
		{name: "pending between expiry and grace verifies", intent: withIntent(base, "PENDING", hourAgo, inAnHour), want: IntentStateVerifying},
		{name: "pending after grace expired", intent: withIntent(base, "PENDING", hourAgo, hourAgo), want: IntentStateExpired},
		{name: "paid", intent: withIntent(base, "PAID", inAnHour, inTwoHours), want: IntentStatePaid},
		{name: "late matched", intent: withIntent(base, "LATE_MATCHED", inAnHour, inTwoHours), want: IntentStateLatePaid},
		{name: "expired", intent: withIntent(base, "EXPIRED", inAnHour, inTwoHours), want: IntentStateExpired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := PaymentIntentState(tt.intent, now); got != tt.want {
				t.Fatalf("PaymentIntentState()=%q want %q", got, tt.want)
			}
		})
	}
}

func TestIntentStatesAreValidAndLabelled(t *testing.T) {
	want := []IntentState{
		IntentStateWaiting, IntentStateVerifying, IntentStatePaid,
		IntentStateLatePaid, IntentStateReview, IntentStateExpired,
	}
	if len(IntentStates) != len(want) {
		t.Fatalf("IntentStates=%v want %v", IntentStates, want)
	}
	for i, state := range IntentStates {
		if state != want[i] {
			t.Fatalf("IntentStates[%d]=%q want %q", i, state, want[i])
		}
		if !state.Valid() {
			t.Fatalf("%q should be valid", state)
		}
		if state.Label() == "" {
			t.Fatalf("%q has no label", state)
		}
	}
	if IntentState("otro").Valid() {
		t.Fatal("unknown state should be invalid")
	}
	if IntentState("").Valid() {
		t.Fatal("empty state should be invalid")
	}
}

func withIntent(intent PaymentIntent, status string, expiresAt, graceUntil time.Time) PaymentIntent {
	intent.Status = status
	intent.ExpiresAt = expiresAt
	intent.GraceUntil = graceUntil
	return intent
}
