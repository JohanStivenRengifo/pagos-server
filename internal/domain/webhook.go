package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"time"
)

const (
	HeaderWebhookEventID   = "X-Pagos-Event-Id"
	HeaderWebhookTimestamp = "X-Pagos-Timestamp"
	HeaderWebhookSignature = "X-Pagos-Signature"
)

type WebhookEventType string

const (
	WebhookEventMatched                     WebhookEventType = "payment_intent.matched"
	WebhookEventLateMatched                 WebhookEventType = "payment_intent.late_matched"
	WebhookEventExpired                     WebhookEventType = "payment_intent.expired"
	WebhookEventPaymentIntentReviewRequired WebhookEventType = "payment_intent.review_required"
	WebhookEventInboundRejected             WebhookEventType = "inbound.rejected"
	WebhookEventTenantSilent                WebhookEventType = "tenant.silent"
)

func (t WebhookEventType) Valid() bool {
	switch t {
	case WebhookEventMatched, WebhookEventLateMatched, WebhookEventExpired,
		WebhookEventPaymentIntentReviewRequired, WebhookEventInboundRejected, WebhookEventTenantSilent:
		return true
	default:
		return false
	}
}

type WebhookEventStatus string

const (
	WebhookEventPending    WebhookEventStatus = "PENDING"
	WebhookEventSent       WebhookEventStatus = "SENT"
	WebhookEventFailed     WebhookEventStatus = "FAILED"
	WebhookEventDeadLetter WebhookEventStatus = "DEAD_LETTER"
)

type WebhookEvent struct {
	EventID       string             `json:"event_id"`
	TenantID      string             `json:"tenant_id"`
	Type          WebhookEventType   `json:"type"`
	OccurredAt    time.Time          `json:"occurred_at"`
	Payload       json.RawMessage    `json:"payload"`
	Status        WebhookEventStatus `json:"-"`
	Attempts      int                `json:"-"`
	LastAttemptAt *time.Time         `json:"-"`
	LastError     string             `json:"-"`
}

type NewWebhookEvent struct {
	TenantID         string
	Type             WebhookEventType
	DedupeKey        string
	PaymentIntentID  string
	InboundMessageID string
	Payload          json.RawMessage
}

type WebhookEndpoint struct {
	ID         string
	TenantID   string
	URL        string
	EventTypes []WebhookEventType
	CreatedAt  time.Time
	DisabledAt *time.Time
}

type CreatedWebhookEndpoint struct {
	WebhookEndpoint
	Secret string
}

type NewWebhookEndpoint struct {
	TenantID   string
	URL        string
	Secret     string
	EventTypes []WebhookEventType
}

type ClaimedWebhookDelivery struct {
	DeliveryID string
	EventID    string
	TenantID   string
	EndpointID string
	Generation int
	Attempts   int
	Type       WebhookEventType
	OccurredAt time.Time
	Payload    json.RawMessage
	URL        string
	Secret     string
}

type WebhookDeliveryResult struct {
	DeliveryID    string
	TenantID      string
	Attempt       int
	MaxAttempts   int
	Permanent     bool
	NextAttemptAt time.Time
	Err           error
}

type RetryPolicy struct {
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

func (p RetryPolicy) Validate() error {
	if p.MaxAttempts < 1 || p.MaxAttempts > 100 {
		return errors.New("webhook max attempts must be between 1 and 100")
	}
	if p.InitialBackoff <= 0 || p.MaxBackoff < p.InitialBackoff {
		return errors.New("webhook backoff must be positive and max must be at least initial")
	}
	return nil
}

func (p RetryPolicy) Delay(attempt int, jitter float64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if math.IsNaN(jitter) || math.IsInf(jitter, 0) || jitter < 0 {
		jitter = 1
	}
	delay := float64(p.InitialBackoff)
	for i := 1; i < attempt && delay < float64(p.MaxBackoff); i++ {
		delay *= 2
	}
	delay *= jitter
	if delay > float64(p.MaxBackoff) {
		return p.MaxBackoff
	}
	return time.Duration(delay)
}

func SignWebhook(timestamp int64, body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyWebhookSignature(timestamp int64, body []byte, secret, signature string) bool {
	expected := SignWebhook(timestamp, body, secret)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(signature)) == 1
}

var (
	ErrInvalidWebhook           = errors.New("invalid webhook")
	ErrWebhookNotFound          = errors.New("webhook not found")
	ErrWebhookNotDeadLetter     = errors.New("webhook event is not dead-lettered")
	ErrWebhookDeliveryNotFound  = errors.New("webhook delivery not found")
	ErrWebhookAggregateDeferred = errors.New("webhook event aggregate update deferred until tenant is active")
)
