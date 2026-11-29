package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestWebhookSignatureCoversTimestampAndRawBody(t *testing.T) {
	body := []byte(`{"event_id":"event-1","payload":{"amount_cents":101}}`)
	timestamp := int64(1793318400000000000)
	secret := "01234567890123456789012345678901"

	got := SignWebhook(timestamp, body, secret)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("1793318400000000000."))
	_, _ = mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if got != want {
		t.Fatalf("SignWebhook() = %q, want %q", got, want)
	}
	if !VerifyWebhookSignature(timestamp, body, secret, got) {
		t.Fatal("VerifyWebhookSignature() rejected a valid signature")
	}
	if VerifyWebhookSignature(timestamp+1, body, secret, got) {
		t.Fatal("VerifyWebhookSignature() accepted a changed timestamp")
	}
	if VerifyWebhookSignature(timestamp, append(body, ' '), secret, got) {
		t.Fatal("VerifyWebhookSignature() accepted a changed raw body")
	}
}

func TestWebhookRetryDelayIsExponentialJitteredAndBounded(t *testing.T) {
	policy := RetryPolicy{MaxAttempts: 5, InitialBackoff: time.Second, MaxBackoff: 8 * time.Second}
	if got := policy.Delay(1, 0.5); got != 500*time.Millisecond {
		t.Fatalf("first delay = %v, want 500ms", got)
	}
	if got := policy.Delay(2, 1); got != 2*time.Second {
		t.Fatalf("second delay = %v, want 2s", got)
	}
	if got := policy.Delay(3, 1.5); got != 6*time.Second {
		t.Fatalf("third delay = %v, want 6s", got)
	}
	if got := policy.Delay(20, 1.5); got != 8*time.Second {
		t.Fatalf("capped delay = %v, want 8s", got)
	}
}

func TestWebhookEventTypeContractUsesPublicPaymentIntentNames(t *testing.T) {
	required := []WebhookEventType{
		"payment_intent.matched",
		"payment_intent.late_matched",
		"payment_intent.expired",
		"payment_intent.review_required",
		"inbound.rejected",
		"tenant.silent",
	}
	for _, eventType := range required {
		if !eventType.Valid() {
			t.Errorf("required event type %q is invalid", eventType)
		}
	}
	if (WebhookEventType("review_required")).Valid() {
		t.Fatal("legacy review_required event type is still valid")
	}
}

func TestWebhookEnvelopeKeepsPayloadAsRawJSON(t *testing.T) {
	event := WebhookEvent{
		EventID: "event-1", TenantID: "tenant-1", Type: WebhookEventMatched,
		OccurredAt: time.Unix(1793318400, 0).UTC(), Payload: json.RawMessage(`{"amount_cents":101}`),
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got["event_id"] != "event-1" || got["tenant_id"] != "tenant-1" || got["type"] != "payment_intent.matched" || got["occurred_at"] != "2026-10-30T00:00:00Z" {
		t.Fatalf("envelope = %s", body)
	}
	payload, ok := got["payload"].(map[string]any)
	if !ok || payload["amount_cents"] != float64(101) {
		t.Fatalf("payload = %#v", got["payload"])
	}
}
