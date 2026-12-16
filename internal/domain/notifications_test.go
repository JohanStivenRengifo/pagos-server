package domain

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDefaultNotificationPreferencesByRole(t *testing.T) {
	enabled := func(role Role, event NotificationEvent, channel NotificationChannel) bool {
		return NotificationPreferenceEnabled(DefaultNotificationPreferences(role), role, event, channel)
	}
	for _, role := range []Role{RoleOwner, RoleAdmin} {
		for _, event := range NotificationEvents {
			for _, channel := range NotificationChannels {
				if !enabled(role, event, channel) {
					t.Fatalf("%s default %s/%s disabled, want enabled", role, event, channel)
				}
			}
		}
	}
	if !enabled(RoleCashier, NotificationEventPaymentConfirmed, NotificationChannelTelegram) {
		t.Fatal("CASHIER should get confirmed payments on Telegram by default")
	}
	if enabled(RoleCashier, NotificationEventReviewRequired, NotificationChannelPanel) {
		t.Fatal("CASHIER cannot act on reviews, default should disable them")
	}
	if enabled(RoleCashier, NotificationEventForwardingBroken, NotificationChannelPanel) {
		t.Fatal("CASHIER cannot fix forwarding, default should disable it")
	}
	if !enabled(RoleViewer, NotificationEventReviewRequired, NotificationChannelPanel) {
		t.Fatal("VIEWER should see review events in the panel")
	}
	if enabled(RoleViewer, NotificationEventDailySummary, NotificationChannelTelegram) {
		t.Fatal("VIEWER is panel-only by default")
	}
}

func TestNotificationPreferenceEnabledUsesExplicitRowsFirst(t *testing.T) {
	prefs := []NotificationPreference{{
		Event: NotificationEventDailySummary, Channel: NotificationChannelTelegram, Enabled: false,
	}}
	if NotificationPreferenceEnabled(prefs, RoleOwner, NotificationEventDailySummary, NotificationChannelTelegram) {
		t.Fatal("explicit disabled row must override the OWNER default")
	}
	if !NotificationPreferenceEnabled(prefs, RoleOwner, NotificationEventDailySummary, NotificationChannelPanel) {
		t.Fatal("missing row must fall back to the role default")
	}
}

func TestNotificationEventAndChannelValidation(t *testing.T) {
	for _, event := range NotificationEvents {
		if !event.Valid() || event.Label() == "" {
			t.Fatalf("event %q invalid or unlabeled", event)
		}
	}
	if NotificationEvent("NOPE").Valid() {
		t.Fatal("unknown event accepted")
	}
	for _, channel := range NotificationChannels {
		if !channel.Valid() || channel.Label() == "" {
			t.Fatalf("channel %q invalid or unlabeled", channel)
		}
	}
	if NotificationChannel("WHATSAPP").Valid() {
		t.Fatal("unknown channel accepted")
	}
}

func TestTruncateTelegramTextKeepsValidUTF8(t *testing.T) {
	if got := TruncateTelegramText("short"); got != "short" {
		t.Fatalf("short text changed to %q", got)
	}
	long := strings.Repeat("a", TelegramMessageLimit-1) + "é" + strings.Repeat("a", 10)
	got := TruncateTelegramText(long)
	if len(got) > TelegramMessageLimit {
		t.Fatalf("len(truncated) = %d, want <= %d", len(got), TelegramMessageLimit)
	}
	if !utf8.ValidString(got) {
		t.Fatal("truncation split a multi-byte character")
	}
	if got != strings.Repeat("a", TelegramMessageLimit-1) {
		t.Fatalf("truncated text = %q", got[len(got)-5:])
	}
}

func TestNotificationSettingsHourRange(t *testing.T) {
	for hour := 0; hour <= 23; hour++ {
		if !(NotificationSettings{DailySummaryHour: hour}).Valid() {
			t.Fatalf("hour %d rejected", hour)
		}
	}
	for _, hour := range []int{-1, 24, 99} {
		if (NotificationSettings{DailySummaryHour: hour}).Valid() {
			t.Fatalf("hour %d accepted", hour)
		}
	}
}
