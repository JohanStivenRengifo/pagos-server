package store

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func notificationTestUser(t *testing.T, repo *Store, tenantID, email string, role domain.Role) domain.User {
	t.Helper()
	user, err := repo.CreateUser(context.Background(), NewUser{TenantID: tenantID, Email: email, DisplayName: email})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if _, err := repo.CreateMembership(context.Background(), NewMembership{TenantID: tenantID, UserID: user.ID, Role: role}); err != nil {
		t.Fatalf("CreateMembership() error = %v", err)
	}
	return user
}

func TestNotificationPreferencesRoundTrip(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "prefs@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "prefs-user@example.com", domain.RoleAdmin)

	defaults := domain.DefaultNotificationPreferences(domain.RoleAdmin)
	if err := repo.EnsureNotificationPreferences(ctx, tenant.ID, user.ID, defaults); err != nil {
		t.Fatalf("EnsureNotificationPreferences() error = %v", err)
	}
	// A second ensure must not duplicate or resurrect a changed row.
	if err := repo.EnsureNotificationPreferences(ctx, tenant.ID, user.ID, defaults); err != nil {
		t.Fatalf("second EnsureNotificationPreferences() error = %v", err)
	}
	prefs, err := repo.ListNotificationPreferences(ctx, tenant.ID, user.ID)
	if err != nil || len(prefs) != len(defaults) {
		t.Fatalf("preferences = %d, %v, want %d", len(prefs), err, len(defaults))
	}
	changed := []domain.NotificationPreference{{
		TenantID: tenant.ID, UserID: user.ID,
		Event: domain.NotificationEventDailySummary, Channel: domain.NotificationChannelEmail, Enabled: false,
	}}
	if err := repo.SaveNotificationPreferences(ctx, tenant.ID, user.ID, changed); err != nil {
		t.Fatalf("SaveNotificationPreferences() error = %v", err)
	}
	if err := repo.EnsureNotificationPreferences(ctx, tenant.ID, user.ID, defaults); err != nil {
		t.Fatalf("ensure after save error = %v", err)
	}
	prefs, _ = repo.ListNotificationPreferences(ctx, tenant.ID, user.ID)
	if domain.NotificationPreferenceEnabled(prefs, domain.RoleAdmin, domain.NotificationEventDailySummary, domain.NotificationChannelEmail) {
		t.Fatal("saved disabled preference was overwritten by defaults")
	}
	// Tenant isolation: another tenant cannot see these rows through tenant RLS.
	other := createWebhookTestTenant(t, repo, "prefs-other@example.com")
	otherPrefs, err := repo.ListNotificationPreferences(ctx, other.ID, user.ID)
	if err != nil || len(otherPrefs) != 0 {
		t.Fatalf("cross-tenant preferences = %d, %v, want none", len(otherPrefs), err)
	}
}

func TestCreateNotificationIsIdempotentPerEventPersonChannel(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "notify@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "notify-user@example.com", domain.RoleOwner)
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	input := domain.Notification{
		TenantID: tenant.ID, UserID: user.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelPanel, DedupeKey: "payment:abc", Title: "Pago confirmado",
		Body: "Pago confirmado $50.037", LinkPath: "/intents", CreatedAt: now,
	}
	first, created, err := repo.CreateNotification(ctx, input)
	if err != nil || !created {
		t.Fatalf("first CreateNotification() created=%t error=%v", created, err)
	}
	second, created, err := repo.CreateNotification(ctx, input)
	if err != nil || created || second.ID != first.ID {
		t.Fatalf("retry CreateNotification() = %+v created=%t error=%v", second, created, err)
	}
	// Same event and person but another dedupe key is a new notification.
	input.DedupeKey = "payment:def"
	if _, created, err := repo.CreateNotification(ctx, input); err != nil || !created {
		t.Fatalf("new dedupe key created=%t error=%v", created, err)
	}
	count, err := repo.UnreadPanelNotificationCount(ctx, tenant.ID, user.ID)
	if err != nil || count != 2 {
		t.Fatalf("unread count = %d, %v, want 2", count, err)
	}
	items, err := repo.ListPanelNotifications(ctx, tenant.ID, user.ID, 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("panel items = %d, %v", len(items), err)
	}
	if err := repo.MarkNotificationRead(ctx, tenant.ID, user.ID, first.ID, now); err != nil {
		t.Fatalf("MarkNotificationRead() error = %v", err)
	}
	if count, _ := repo.UnreadPanelNotificationCount(ctx, tenant.ID, user.ID); count != 1 {
		t.Fatalf("unread after one read = %d, want 1", count)
	}
	if err := repo.MarkAllNotificationsRead(ctx, tenant.ID, user.ID, now); err != nil {
		t.Fatalf("MarkAllNotificationsRead() error = %v", err)
	}
	if count, _ := repo.UnreadPanelNotificationCount(ctx, tenant.ID, user.ID); count != 0 {
		t.Fatalf("unread after mark all = %d, want 0", count)
	}
	// Someone else in the tenant cannot read this person's rows.
	other := notificationTestUser(t, repo, tenant.ID, "notify-other@example.com", domain.RoleViewer)
	if items, _ := repo.ListPanelNotifications(ctx, tenant.ID, other.ID, 10); len(items) != 0 {
		t.Fatalf("other person saw %d notifications", len(items))
	}
}

func TestTelegramLinkTokenSingleUseAndExpiry(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tg@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "tg-user@example.com", domain.RoleOwner)
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	hash := sha256.Sum256([]byte("raw-link-token"))
	if err := repo.CreateTelegramLinkToken(ctx, user.ID, tenant.ID, hash, now, domain.TelegramLinkTokenTTL); err != nil {
		t.Fatalf("CreateTelegramLinkToken() error = %v", err)
	}
	consumed, found, err := repo.ConsumeTelegramLinkToken(ctx, hash, now.Add(time.Minute))
	if err != nil || !found || consumed.UserID != user.ID || consumed.TenantID != tenant.ID {
		t.Fatalf("valid consume = %+v found=%t error=%v", consumed, found, err)
	}
	if _, found, err := repo.ConsumeTelegramLinkToken(ctx, hash, now.Add(2*time.Minute)); err != nil || found {
		t.Fatalf("second consume found=%t error=%v, want single use", found, err)
	}
	expired := sha256.Sum256([]byte("expired-link-token"))
	if err := repo.CreateTelegramLinkToken(ctx, user.ID, tenant.ID, expired, now.Add(-16*time.Minute), domain.TelegramLinkTokenTTL); err != nil {
		t.Fatalf("create expired token error = %v", err)
	}
	if _, found, err := repo.ConsumeTelegramLinkToken(ctx, expired, now); err != nil || found {
		t.Fatalf("expired consume found=%t error=%v, want rejection", found, err)
	}
}

func TestNewTelegramLinkTokenInvalidatesThePreviousOne(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tgnew@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "tgnew-user@example.com", domain.RoleOwner)
	now := time.Now().UTC()
	first := sha256.Sum256([]byte("first-link-token"))
	second := sha256.Sum256([]byte("second-link-token"))
	if err := repo.CreateTelegramLinkToken(ctx, user.ID, tenant.ID, first, now, domain.TelegramLinkTokenTTL); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateTelegramLinkToken(ctx, user.ID, tenant.ID, second, now, domain.TelegramLinkTokenTTL); err != nil {
		t.Fatal(err)
	}
	if _, found, err := repo.ConsumeTelegramLinkToken(ctx, first, now.Add(time.Minute)); err != nil || found {
		t.Fatalf("older token found=%t error=%v, want invalidated", found, err)
	}
	if _, found, err := repo.ConsumeTelegramLinkToken(ctx, second, now.Add(time.Minute)); err != nil || !found {
		t.Fatalf("newest token found=%t error=%v, want valid", found, err)
	}
}

func TestTelegramLinkMovesChatBetweenPeople(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tglinks@example.com")
	first := notificationTestUser(t, repo, tenant.ID, "tg-first@example.com", domain.RoleOwner)
	second := notificationTestUser(t, repo, tenant.ID, "tg-second@example.com", domain.RoleAdmin)
	now := time.Now().UTC()
	if err := repo.UpsertTelegramLink(ctx, first.ID, tenant.ID, 4242, now); err != nil {
		t.Fatalf("UpsertTelegramLink(first) error = %v", err)
	}
	if err := repo.UpsertTelegramLink(ctx, second.ID, tenant.ID, 4242, now); err != nil {
		t.Fatalf("UpsertTelegramLink(second) error = %v", err)
	}
	link, found, err := repo.TelegramLinkByChat(ctx, 4242)
	if err != nil || !found || link.UserID != second.ID {
		t.Fatalf("chat owner = %+v found=%t error=%v, want second person", link, found, err)
	}
	if _, found, _ := repo.TelegramLinkByUser(ctx, first.ID); found {
		t.Fatal("first person still owns the moved chat")
	}
	if err := repo.DeleteTelegramLink(ctx, second.ID); err != nil {
		t.Fatalf("DeleteTelegramLink() error = %v", err)
	}
	if _, found, _ := repo.TelegramLinkByChat(ctx, 4242); found {
		t.Fatal("deleted link still resolves")
	}
}

func TestTelegramOutboxClaimsOnceAndMarksSent(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tgout@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "tgout-user@example.com", domain.RoleOwner)
	now := time.Now().UTC()
	notification, _, err := repo.CreateNotification(ctx, domain.Notification{
		TenantID: tenant.ID, UserID: user.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelTelegram, DedupeKey: "tg-out", Title: "Pago", Body: "Pago confirmado", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.EnqueueTelegramNotification(ctx, tenant.ID, notification.ID, 77, "Pago confirmado", now); err != nil {
		t.Fatalf("EnqueueTelegramNotification() error = %v", err)
	}
	// Enqueueing the same notification again must not duplicate the message.
	if err := repo.EnqueueTelegramNotification(ctx, tenant.ID, notification.ID, 77, "Pago confirmado", now); err != nil {
		t.Fatalf("second enqueue error = %v", err)
	}
	claims, err := repo.ClaimPendingTelegram(ctx, now, time.Minute, 10)
	if err != nil || len(claims) != 1 || claims[0].ChatID != 77 {
		t.Fatalf("claims = %+v, %v", claims, err)
	}
	if again, _ := repo.ClaimPendingTelegram(ctx, now, time.Minute, 10); len(again) != 0 {
		t.Fatalf("leased row claimed twice: %+v", again)
	}
	if err := repo.MarkTelegramSent(ctx, claims[0].ID, now); err != nil {
		t.Fatalf("MarkTelegramSent() error = %v", err)
	}
	if claims, _ := repo.ClaimPendingTelegram(ctx, now.Add(2*time.Minute), time.Minute, 10); len(claims) != 0 {
		t.Fatalf("sent row claimed again: %+v", claims)
	}
}

func TestTelegramOutboxTruncatesLongBodyOnRuneBoundary(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tglut@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "tglut-user@example.com", domain.RoleOwner)
	now := time.Now().UTC()
	notification, _, err := repo.CreateNotification(ctx, domain.Notification{
		TenantID: tenant.ID, UserID: user.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelTelegram, DedupeKey: "tg-long", Title: "Pago", Body: "Pago confirmado", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", domain.TelegramMessageLimit-1) + "é" + strings.Repeat("b", 50)
	if err := repo.EnqueueTelegramNotification(ctx, tenant.ID, notification.ID, 88, long, now); err != nil {
		t.Fatalf("EnqueueTelegramNotification(long) error = %v", err)
	}
	claims, err := repo.ClaimPendingTelegram(ctx, now, time.Minute, 10)
	if err != nil || len(claims) != 1 {
		t.Fatalf("claims = %d, %v", len(claims), err)
	}
	if len(claims[0].Body) > domain.TelegramMessageLimit || !utf8.ValidString(claims[0].Body) {
		t.Fatalf("stored body bytes=%d valid=%t", len(claims[0].Body), utf8.ValidString(claims[0].Body))
	}
}

func TestReleasedTelegramMessageDoesNotBurnAttempts(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tgrel@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "tgrel-user@example.com", domain.RoleOwner)
	now := time.Now().UTC()
	notification, _, err := repo.CreateNotification(ctx, domain.Notification{
		TenantID: tenant.ID, UserID: user.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelTelegram, DedupeKey: "tg-release", Title: "Pago", Body: "Pago confirmado", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.EnqueueTelegramNotification(ctx, tenant.ID, notification.ID, 99, "Pago confirmado", now); err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimPendingTelegram(ctx, now, time.Minute, 10)
	if err != nil || len(claims) != 1 || claims[0].Attempts != 1 {
		t.Fatalf("first claim = %+v, %v", claims, err)
	}
	if err := repo.ReleaseTelegramMessage(ctx, claims[0].ID, now.Add(time.Second)); err != nil {
		t.Fatalf("ReleaseTelegramMessage() error = %v", err)
	}
	claims, err = repo.ClaimPendingTelegram(ctx, now.Add(2*time.Second), time.Minute, 10)
	if err != nil || len(claims) != 1 {
		t.Fatalf("second claim = %+v, %v", claims, err)
	}
	if claims[0].Attempts != 1 {
		t.Fatalf("attempts after rate-limit release = %d, want 1 (release must not burn retries)", claims[0].Attempts)
	}
}

func TestTelegramOutboxRetriesAfterTransientFailure(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "tgretry@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "tgretry-user@example.com", domain.RoleOwner)
	now := time.Now().UTC()
	notification, _, err := repo.CreateNotification(ctx, domain.Notification{
		TenantID: tenant.ID, UserID: user.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelTelegram, DedupeKey: "tg-retry", Title: "Pago", Body: "Pago confirmado", CreatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.EnqueueTelegramNotification(ctx, tenant.ID, notification.ID, 66, "Pago confirmado", now); err != nil {
		t.Fatal(err)
	}
	claims, err := repo.ClaimPendingTelegram(ctx, now, time.Minute, 10)
	if err != nil || len(claims) != 1 {
		t.Fatalf("claims = %d, %v", len(claims), err)
	}
	if err := repo.MarkTelegramFailed(ctx, claims[0].ID, now, now.Add(10*time.Second), "timeout", false); err != nil {
		t.Fatal(err)
	}
	if early, _ := repo.ClaimPendingTelegram(ctx, now.Add(5*time.Second), time.Minute, 10); len(early) != 0 {
		t.Fatalf("backed-off row claimed early: %+v", early)
	}
	retry, err := repo.ClaimPendingTelegram(ctx, now.Add(11*time.Second), time.Minute, 10)
	if err != nil || len(retry) != 1 || retry[0].Attempts != 2 {
		t.Fatalf("retry = %+v, %v, want the same row on its second attempt", retry, err)
	}
	if err := repo.MarkTelegramFailed(ctx, retry[0].ID, now, now.Add(time.Minute), "blocked", true); err != nil {
		t.Fatal(err)
	}
	if dead, _ := repo.ClaimPendingTelegram(ctx, now.Add(time.Hour), time.Minute, 10); len(dead) != 0 {
		t.Fatalf("dead-lettered row claimed again: %+v", dead)
	}
}

func TestCreateNotificationWithDeliveryIsAtomic(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "atomic@example.com")
	user := notificationTestUser(t, repo, tenant.ID, "atomic-user@example.com", domain.RoleOwner)
	now := time.Now().UTC()
	input := domain.Notification{
		TenantID: tenant.ID, UserID: user.ID, Event: domain.NotificationEventPaymentConfirmed,
		Channel: domain.NotificationChannelTelegram, DedupeKey: "atomic", Title: "Pago", Body: "Pago confirmado", CreatedAt: now,
	}
	// The Telegram row violates its CHECK (empty body), so the whole write must
	// roll back: a notification may never outlive a failed delivery enqueue.
	if _, _, err := repo.CreateNotificationWithDelivery(ctx, input, &domain.NotificationDelivery{
		Telegram: &domain.TelegramDelivery{ChatID: 5, Body: ""},
	}); err == nil {
		t.Fatal("CreateNotificationWithDelivery() accepted an empty Telegram body")
	}
	if _, created, err := repo.CreateNotificationWithDelivery(ctx, input, &domain.NotificationDelivery{
		Telegram: &domain.TelegramDelivery{ChatID: 5, Body: "Pago confirmado"},
	}); err != nil || !created {
		t.Fatalf("retry after rollback created=%t error=%v, want a fresh insert", created, err)
	}
	if claims, err := repo.ClaimPendingTelegram(ctx, now, time.Minute, 10); err != nil || len(claims) != 1 || claims[0].ChatID != 5 {
		t.Fatalf("telegram claims = %+v, %v", claims, err)
	}

	// Same guarantee for the mail leg.
	mailInput := input
	mailInput.Channel = domain.NotificationChannelEmail
	mailInput.DedupeKey = "atomic-mail"
	if _, _, err := repo.CreateNotificationWithDelivery(ctx, mailInput, &domain.NotificationDelivery{
		Mail: &domain.MailOutboxMessage{TenantID: tenant.ID, ToEmail: "owner@example.com", Subject: ""},
	}); err == nil {
		t.Fatal("CreateNotificationWithDelivery() accepted mail without a subject")
	}
	stored, created, err := repo.CreateNotificationWithDelivery(ctx, mailInput, &domain.NotificationDelivery{
		Mail: &domain.MailOutboxMessage{TenantID: tenant.ID, ToEmail: "owner@example.com", Subject: "Pago confirmado", BodyText: "Pago confirmado"},
	})
	if err != nil || !created {
		t.Fatalf("mail retry created=%t error=%v", created, err)
	}
	if stored.ID == "" {
		t.Fatal("mail notification has no id")
	}
}

func TestMarkIntentReviewEnqueuesOneNotificationEvent(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "review-event@example.com")
	intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, "review-event", 12345, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 2; i++ {
		if err := repo.withTenantTx(ctx, tenant.ID, func(tx pgx.Tx) error {
			_, err := markIntentReviewTx(ctx, tx, tenant.ID, intent.ID, "RISK_THRESHOLD", map[string]any{"score": 90})
			return err
		}); err != nil {
			t.Fatalf("markIntentReviewTx() run %d error = %v", i, err)
		}
	}
	claimAt := time.Now().UTC().Add(time.Minute)
	events, err := repo.ClaimPendingNotificationEvents(ctx, claimAt, time.Minute, 10)
	if err != nil {
		t.Fatalf("ClaimPendingNotificationEvents() error = %v", err)
	}
	var found []domain.NotificationEventRecord
	for _, event := range events {
		if event.TenantID == tenant.ID {
			found = append(found, event)
		}
	}
	if len(found) != 1 {
		t.Fatalf("review events = %+v, want exactly one despite two marks", found)
	}
	event := found[0]
	if event.Event != domain.NotificationEventReviewRequired || event.DedupeKey != "payment_intent:"+intent.ID+":review_required" || event.LinkPath != "/review" {
		t.Fatalf("review event = %+v", event)
	}
	if again, _ := repo.ClaimPendingNotificationEvents(ctx, claimAt, time.Minute, 10); len(again) != 0 {
		t.Fatalf("leased event claimed twice: %+v", again)
	}
	if err := repo.MarkNotificationEventProcessed(ctx, event.ID, now); err != nil {
		t.Fatalf("MarkNotificationEventProcessed() error = %v", err)
	}
	if again, _ := repo.ClaimPendingNotificationEvents(ctx, claimAt.Add(time.Hour), time.Minute, 10); len(again) != 0 {
		t.Fatalf("processed event claimed again: %+v", again)
	}
}

func TestNotificationRateWindowResets(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	bucket := fmt.Sprintf("telegram:chat:%d", time.Now().UnixNano())
	now := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		allowed, err := repo.ReserveNotificationRateSlot(ctx, bucket, 2, time.Second, now)
		if err != nil || !allowed {
			t.Fatalf("reserve %d allowed=%t error=%v", i, allowed, err)
		}
	}
	if allowed, err := repo.ReserveNotificationRateSlot(ctx, bucket, 2, time.Second, now); err != nil || allowed {
		t.Fatalf("third reserve allowed=%t error=%v, want limited", allowed, err)
	}
	if allowed, err := repo.ReserveNotificationRateSlot(ctx, bucket, 2, time.Second, now.Add(time.Second)); err != nil || !allowed {
		t.Fatalf("next window allowed=%t error=%v, want reset", allowed, err)
	}
}

func TestDailySummaryMarkerIsPerBogotaDay(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "summary-marker@example.com")
	day := time.Date(2026, 12, 16, 0, 0, 0, 0, notifyBogota(t))
	if pending, err := repo.DailySummaryPending(ctx, tenant.ID, day); err != nil || !pending {
		t.Fatalf("fresh day pending=%t error=%v, want true", pending, err)
	}
	if err := repo.MarkDailySummarySent(ctx, tenant.ID, day); err != nil {
		t.Fatalf("MarkDailySummarySent() error = %v", err)
	}
	if pending, err := repo.DailySummaryPending(ctx, tenant.ID, day); err != nil || pending {
		t.Fatalf("marked day pending=%t error=%v, want false", pending, err)
	}
	if pending, err := repo.DailySummaryPending(ctx, tenant.ID, day.Add(24*time.Hour)); err != nil || !pending {
		t.Fatalf("next day pending=%t error=%v, want true", pending, err)
	}
}

// notifyBogota mirrors the worker timezone without importing the notify package.
func notifyBogota(t *testing.T) *time.Location {
	t.Helper()
	location, err := time.LoadLocation("America/Bogota")
	if err != nil {
		t.Fatalf("load America/Bogota: %v", err)
	}
	return location
}

func TestDailySummaryStatsAndSettings(t *testing.T) {
	repo := newTestStore(t)
	ctx := context.Background()
	tenant := createWebhookTestTenant(t, repo, "summary@example.com")
	dayStart := time.Now().UTC().Truncate(24 * time.Hour)
	dayEnd := dayStart.Add(24 * time.Hour)
	type seed struct {
		id                   string
		status               string
		amount               int64
		paidAt               *time.Time
		review               bool
		createdAt, expiresAt time.Time
	}
	var seeds []seed
	makeIntent := func(status string, amount int64, paidAt *time.Time, review bool, createdAt, expiresAt time.Time) {
		t.Helper()
		intent, err := repo.CreatePaymentIntent(ctx, tenant.ID, fmt.Sprintf("summary-%d-%s", time.Now().UnixNano(), status), amount, time.Hour)
		if err != nil {
			t.Fatalf("CreatePaymentIntent() error = %v", err)
		}
		seeds = append(seeds, seed{id: intent.ID, status: status, amount: amount, paidAt: paidAt, review: review, createdAt: createdAt, expiresAt: expiresAt})
	}
	paidAt := dayStart.Add(10 * time.Hour)
	makeIntent("PAID", 50037, &paidAt, false, dayStart.Add(time.Hour), dayStart.Add(2*time.Hour))
	makeIntent("LATE_MATCHED", 20000, &paidAt, false, dayStart.Add(time.Hour), dayStart.Add(2*time.Hour))
	makeIntent("PENDING", 10000, nil, true, dayStart.Add(-time.Hour), dayStart.Add(2*time.Hour))
	makeIntent("EXPIRED", 30000, nil, false, dayStart.Add(time.Hour), dayStart.Add(3*time.Hour))
	makeIntent("PENDING", 40000, nil, false, dayStart.Add(4*time.Hour), dayEnd.Add(time.Hour))
	// Seed after every intent exists: creating a cobro expires past-grace siblings.
	for _, sd := range seeds {
		if _, err := repo.pool.Exec(ctx, `
			UPDATE payment_intents SET status=$2, expected_amount_cents=$3, paid_at=$4, review_required=$5, review_reason=$6, created_at=$7, expires_at=$8, grace_until=$9
			WHERE id=$1`, sd.id, sd.status, sd.amount, sd.paidAt, sd.review, map[bool]string{true: "review", false: ""}[sd.review], sd.createdAt, sd.expiresAt, sd.expiresAt.Add(24*time.Hour)); err != nil {
			t.Fatalf("seed intent: %v", err)
		}
	}
	summary, err := repo.DailySummaryStats(ctx, tenant.ID, dayStart, dayEnd)
	if err != nil {
		t.Fatalf("DailySummaryStats() error = %v", err)
	}
	if summary.PaidCount != 2 || summary.PaidTotal != 70037 || summary.ReviewCount != 1 || summary.ExpiredCount != 1 || summary.PendingCount != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.Date.Location() != time.UTC {
		t.Fatalf("summary date location = %v", summary.Date.Location())
	}
	settings, err := repo.NotificationSettings(ctx, tenant.ID)
	if err != nil || settings.DailySummaryHour != domain.DefaultDailySummaryHour {
		t.Fatalf("default settings = %+v, %v", settings, err)
	}
	if err := repo.SaveDailySummaryHour(ctx, tenant.ID, 9); err != nil {
		t.Fatalf("SaveDailySummaryHour() error = %v", err)
	}
	if settings, _ := repo.NotificationSettings(ctx, tenant.ID); settings.DailySummaryHour != 9 {
		t.Fatalf("saved hour = %d, want 9", settings.DailySummaryHour)
	}
	if err := repo.SaveDailySummaryHour(ctx, tenant.ID, 24); err == nil {
		t.Fatal("hour 24 accepted")
	}
	count, total, err := repo.PendingCobrosToday(ctx, tenant.ID, dayStart, dayEnd)
	if err != nil || count != 1 || total != 40000 {
		t.Fatalf("pending today = %d, %d, %v", count, total, err)
	}
}
