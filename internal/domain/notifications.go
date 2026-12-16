package domain

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Notification events a person can receive about their business.
type NotificationEvent string

const (
	NotificationEventPaymentConfirmed NotificationEvent = "PAYMENT_CONFIRMED"
	NotificationEventPaymentLate      NotificationEvent = "PAYMENT_LATE"
	NotificationEventReviewRequired   NotificationEvent = "REVIEW_REQUIRED"
	NotificationEventForwardingBroken NotificationEvent = "FORWARDING_BROKEN"
	NotificationEventDailySummary     NotificationEvent = "DAILY_SUMMARY"
)

var NotificationEvents = []NotificationEvent{
	NotificationEventPaymentConfirmed,
	NotificationEventPaymentLate,
	NotificationEventReviewRequired,
	NotificationEventForwardingBroken,
	NotificationEventDailySummary,
}

func (e NotificationEvent) Valid() bool {
	for _, event := range NotificationEvents {
		if e == event {
			return true
		}
	}
	return false
}

func (e NotificationEvent) Label() string {
	switch e {
	case NotificationEventPaymentConfirmed:
		return "Pago confirmado"
	case NotificationEventPaymentLate:
		return "Pago tarde"
	case NotificationEventReviewRequired:
		return "Requiere revisión"
	case NotificationEventForwardingBroken:
		return "Alertas silenciosas / reenvío roto"
	case NotificationEventDailySummary:
		return "Resumen diario"
	default:
		return ""
	}
}

type NotificationChannel string

const (
	NotificationChannelPanel    NotificationChannel = "PANEL"
	NotificationChannelTelegram NotificationChannel = "TELEGRAM"
	NotificationChannelEmail    NotificationChannel = "CORREO"
)

var NotificationChannels = []NotificationChannel{
	NotificationChannelPanel,
	NotificationChannelTelegram,
	NotificationChannelEmail,
}

func (c NotificationChannel) Valid() bool {
	for _, channel := range NotificationChannels {
		if c == channel {
			return true
		}
	}
	return false
}

func (c NotificationChannel) Label() string {
	switch c {
	case NotificationChannelPanel:
		return "Panel"
	case NotificationChannelTelegram:
		return "Telegram"
	case NotificationChannelEmail:
		return "Correo"
	default:
		return ""
	}
}

type NotificationPreference struct {
	TenantID string
	UserID   string
	Event    NotificationEvent
	Channel  NotificationChannel
	Enabled  bool
}

// DefaultNotificationPreferences is the documented role default. OWNER and
// ADMIN get every event on every channel; CASHIER only gets the events they can
// act on outside the panel; VIEWER is panel-only. A person can change any row.
func DefaultNotificationPreferences(role Role) []NotificationPreference {
	enabled := func(event NotificationEvent, channel NotificationChannel) bool {
		switch role {
		case RoleOwner, RoleAdmin:
			return true
		case RoleCashier:
			switch event {
			case NotificationEventPaymentConfirmed, NotificationEventPaymentLate:
				return channel == NotificationChannelPanel || channel == NotificationChannelTelegram
			case NotificationEventDailySummary:
				return channel == NotificationChannelPanel
			default:
				return false
			}
		case RoleViewer:
			return channel == NotificationChannelPanel && event != NotificationEventForwardingBroken
		default:
			return false
		}
	}
	out := make([]NotificationPreference, 0, len(NotificationEvents)*len(NotificationChannels))
	for _, event := range NotificationEvents {
		for _, channel := range NotificationChannels {
			out = append(out, NotificationPreference{Event: event, Channel: channel, Enabled: enabled(event, channel)})
		}
	}
	return out
}

// NotificationPreferenceEnabled reports whether event on channel is enabled.
// When no explicit row exists it falls back to the role default.
func NotificationPreferenceEnabled(prefs []NotificationPreference, role Role, event NotificationEvent, channel NotificationChannel) bool {
	for _, pref := range prefs {
		if pref.Event == event && pref.Channel == channel {
			return pref.Enabled
		}
	}
	for _, pref := range DefaultNotificationPreferences(role) {
		if pref.Event == event && pref.Channel == channel {
			return pref.Enabled
		}
	}
	return false
}

type Notification struct {
	ID        string
	TenantID  string
	UserID    string
	Event     NotificationEvent
	Channel   NotificationChannel
	DedupeKey string
	Title     string
	Body      string
	LinkPath  string
	CreatedAt time.Time
	ReadAt    *time.Time
}

func (n Notification) Read() bool { return n.ReadAt != nil }

// NotificationEventRecord is a queued event waiting for fan-out by the
// notification worker.
type NotificationEventRecord struct {
	ID            string
	TenantID      string
	Event         NotificationEvent
	DedupeKey     string
	Title         string
	Body          string
	LinkPath      string
	TelegramBody  string
	EmailSubject  string
	Attempts      int
	NextAttemptAt time.Time
	CreatedAt     time.Time
}

type NotificationRecipient struct {
	UserID string
	Email  string
	Role   Role
}

type NotificationSettings struct {
	TenantID         string
	DailySummaryHour int
}

const DefaultDailySummaryHour = 18

func (s NotificationSettings) Valid() bool {
	return s.DailySummaryHour >= 0 && s.DailySummaryHour <= 23
}

type TelegramLink struct {
	UserID   string
	TenantID string
	ChatID   int64
	LinkedAt time.Time
}

type TelegramLinkToken struct {
	ID         string
	UserID     string
	TenantID   string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
}

const (
	TelegramLinkTokenTTL = 15 * time.Minute
	TelegramMessageLimit = 4096
)

// TruncateTelegramText cuts text to the Bot API message limit without
// splitting a multi-byte character. Bytes are a conservative stand-in for
// Telegram's character count.
func TruncateTelegramText(text string) string {
	if len(text) <= TelegramMessageLimit {
		return text
	}
	cut := TelegramMessageLimit
	for cut > 0 && !utf8Start(text[cut]) {
		cut--
	}
	return text[:cut]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

var (
	ErrTelegramNotConfigured = errors.New("telegram is not configured")
)

type TelegramMessage struct {
	MessageID int64
	ChatID    int64
	FromID    int64
	Text      string
}

type TelegramUpdate struct {
	UpdateID int64
	Message  *TelegramMessage
}

type TelegramOutboxMessage struct {
	ID             string
	TenantID       string
	NotificationID string
	ChatID         int64
	Body           string
	Status         string
	Attempts       int
	MaxAttempts    int
	NextAttemptAt  time.Time
	LastAttemptAt  *time.Time
	LastError      string
	CreatedAt      time.Time
	SentAt         *time.Time
}

// TelegramDelivery is one queued Telegram message for a notification.
type TelegramDelivery struct {
	ChatID int64
	Body   string
}

// NotificationDelivery is the durable delivery row written in the same
// transaction as its notification. A nil delivery means panel-only.
type NotificationDelivery struct {
	Telegram *TelegramDelivery
	Mail     *MailOutboxMessage
}

// PaymentMatched is the bank alert that paid a cobro. The inbound mail
// service emits it and the notification center renders it.
type PaymentMatched struct {
	TenantID        string
	PaymentIntentID string
	AmountCents     int64
	PayerName       string
	PaidAt          time.Time
	Late            bool
}

// DailySummary is the business day snapshot delivered by mail, Telegram and
// the panel.
type DailySummary struct {
	Date         time.Time
	PaidCount    int
	PaidTotal    int64
	ReviewCount  int
	ExpiredCount int
	PendingCount int
}

// FormatCOP renders cents in the Colombian money format ($50.037). The web UI
// and notification messages share this one implementation.
func FormatCOP(cents int64) string {
	sign := ""
	if cents < 0 {
		sign = "-"
		cents = -cents
	}
	pesos := cents / 100
	rest := cents % 100
	digits := strconv.FormatInt(pesos, 10)
	var grouped strings.Builder
	for i, digit := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			grouped.WriteByte('.')
		}
		grouped.WriteRune(digit)
	}
	out := sign + "$" + grouped.String()
	if rest != 0 {
		out += fmt.Sprintf(",%02d", rest)
	}
	return out
}
