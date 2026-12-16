package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/notify"
)

type testTelegramSender struct {
	mu   sync.Mutex
	sent []string
}

func (s *testTelegramSender) SendMessage(_ context.Context, _ int64, text string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, text)
	return int64(len(s.sent)), nil
}

func (s *testTelegramSender) messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sent...)
}

// fakeNotificationRepo embeds the interface so only the methods a test uses
// need an implementation.
type fakeNotificationRepo struct {
	notify.Repository
	items      []domain.Notification
	unread     int
	prefs      []domain.NotificationPreference
	savedPrefs []domain.NotificationPreference
	link       domain.TelegramLink
	hasLink    bool
	chats      map[int64]domain.TelegramLink
	hour       int
	lastTenant string
	lastUser   string
}

func (f *fakeNotificationRepo) ListPanelNotifications(_ context.Context, tenantID, userID string, _ int) ([]domain.Notification, error) {
	f.lastTenant, f.lastUser = tenantID, userID
	return f.items, nil
}

func (f *fakeNotificationRepo) UnreadPanelNotificationCount(context.Context, string, string) (int, error) {
	return f.unread, nil
}

func (f *fakeNotificationRepo) EnsureNotificationPreferences(context.Context, string, string, []domain.NotificationPreference) error {
	return nil
}

func (f *fakeNotificationRepo) ListNotificationPreferences(context.Context, string, string) ([]domain.NotificationPreference, error) {
	return f.prefs, nil
}

func (f *fakeNotificationRepo) SaveNotificationPreferences(_ context.Context, _, _ string, prefs []domain.NotificationPreference) error {
	f.savedPrefs = prefs
	return nil
}

func (f *fakeNotificationRepo) TelegramLinkByUser(context.Context, string) (domain.TelegramLink, bool, error) {
	return f.link, f.hasLink, nil
}

func (f *fakeNotificationRepo) TelegramLinkByChat(_ context.Context, chatID int64) (domain.TelegramLink, bool, error) {
	link, ok := f.chats[chatID]
	return link, ok, nil
}

func (f *fakeNotificationRepo) DeleteTelegramLink(context.Context, string) error { return nil }

func (f *fakeNotificationRepo) NotificationSettings(context.Context, string) (domain.NotificationSettings, error) {
	return domain.NotificationSettings{DailySummaryHour: f.hour}, nil
}

func (f *fakeNotificationRepo) SaveDailySummaryHour(_ context.Context, _ string, hour int) error {
	f.hour = hour
	return nil
}

func notificationTestServer(t *testing.T, repo *fakeNotificationRepo, sender *testTelegramSender, secret string) http.Handler {
	t.Helper()
	fake := newFakeStore()
	service := notify.NewService(repo, sender, notify.Config{BotUsername: "PagosBot"})
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	server.notifications = service
	server.telegramWebhookSecret = secret
	return server.routes()
}

func TestTelegramWebhookRejectsInvalidSecret(t *testing.T) {
	repo := &fakeNotificationRepo{chats: map[int64]domain.TelegramLink{}}
	sender := &testTelegramSender{}
	handler := notificationTestServer(t, repo, sender, "webhook-secret")
	body := `{"update_id":1,"message":{"message_id":2,"text":"/estado","chat":{"id":42},"from":{"id":7}}}`

	request := httptest.NewRequest(http.MethodPost, "/webhooks/telegram", strings.NewReader(body))
	request.Header.Set(telegramSecretHeader, "wrong-secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("invalid secret status = %d, want 401", recorder.Code)
	}
	if len(sender.messages()) != 0 {
		t.Fatal("invalid secret reached the bot logic")
	}
}

func TestTelegramWebhookProcessesValidSecret(t *testing.T) {
	repo := &fakeNotificationRepo{chats: map[int64]domain.TelegramLink{
		42: {UserID: "user-1", TenantID: "tenant-1", ChatID: 42},
	}}
	repo.Repository = pendingCobrosRepo{count: 2, total: 5000}
	sender := &testTelegramSender{}
	handler := notificationTestServer(t, repo, sender, "webhook-secret")
	body := `{"update_id":1,"message":{"message_id":2,"text":"/estado","chat":{"id":42},"from":{"id":7}}}`

	request := httptest.NewRequest(http.MethodPost, "/webhooks/telegram", strings.NewReader(body))
	request.Header.Set(telegramSecretHeader, "webhook-secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("valid secret status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	messages := sender.messages()
	if len(messages) != 1 || !strings.Contains(messages[0], "2 cobros") {
		t.Fatalf("bot replies = %v", messages)
	}
}

// pendingCobrosRepo supplies the /estado query the embedded fake does not.
type pendingCobrosRepo struct {
	notify.Repository
	count int
	total int64
}

func (p pendingCobrosRepo) PendingCobrosToday(context.Context, string, time.Time, time.Time) (int, int64, error) {
	return p.count, p.total, nil
}

func TestTelegramWebhookIsDisabledWithoutSecret(t *testing.T) {
	repo := &fakeNotificationRepo{chats: map[int64]domain.TelegramLink{}}
	handler := notificationTestServer(t, repo, &testTelegramSender{}, "")
	request := httptest.NewRequest(http.MethodPost, "/webhooks/telegram", strings.NewReader(`{"update_id":1}`))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("unconfigured webhook status = %d, want 404", recorder.Code)
	}
}

func TestNotificationsPageRendersAndRedirectsAnonymous(t *testing.T) {
	repo := &fakeNotificationRepo{
		items: []domain.Notification{{
			ID: "n1", Event: domain.NotificationEventPaymentConfirmed, Channel: domain.NotificationChannelPanel,
			Title: "Pago confirmado", Body: "Pago confirmado $50.037", CreatedAt: time.Now(),
		}},
		unread: 1,
	}
	fake := newFakeStore()
	service := notify.NewService(repo, &testTelegramSender{}, notify.Config{})
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	server.notifications = service
	handler := server.routes()

	anonymous := httptest.NewRecorder()
	handler.ServeHTTP(anonymous, httptest.NewRequest(http.MethodGet, "/notifications", nil))
	if anonymous.Code != http.StatusSeeOther || anonymous.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous status=%d location=%q", anonymous.Code, anonymous.Header().Get("Location"))
	}

	cookie, _ := uiLogin(t, fake, "key-owner")
	request := httptest.NewRequest(http.MethodGet, "/notifications", nil)
	request.Header.Set("Cookie", cookie)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("page status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	body := recorder.Body.String()
	for _, want := range []string{"Notificaciones", "Pago confirmado", "Qué quieres recibir", "Conectar Telegram", "Resumen diario"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page missing %q", want)
		}
	}
}

func TestNotificationPreferencesSaveEveryCombination(t *testing.T) {
	repo := &fakeNotificationRepo{}
	fake := newFakeStore()
	service := notify.NewService(repo, &testTelegramSender{}, notify.Config{})
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	server.notifications = service
	handler := server.routes()
	cookie, csrf := uiLogin(t, fake, "key-owner")

	form := "csrf_token=" + csrf + "&_csrf=" + csrf
	form += "&pref_DAILY_SUMMARY_TELEGRAM=on"
	request := httptest.NewRequest(http.MethodPost, "/notifications/preferences", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Cookie", cookie)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("save status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	want := len(domain.NotificationEvents) * len(domain.NotificationChannels)
	if len(repo.savedPrefs) != want {
		t.Fatalf("saved %d preferences, want %d", len(repo.savedPrefs), want)
	}
	if !domain.NotificationPreferenceEnabled(repo.savedPrefs, domain.RoleOwner, domain.NotificationEventDailySummary, domain.NotificationChannelTelegram) {
		t.Fatal("checked Telegram summary preference was not saved")
	}
	if domain.NotificationPreferenceEnabled(repo.savedPrefs, domain.RoleOwner, domain.NotificationEventPaymentConfirmed, domain.NotificationChannelEmail) {
		t.Fatal("unchecked channel stayed enabled")
	}
}

func TestDailySummaryHourRequiresSettingsCapability(t *testing.T) {
	repo := &fakeNotificationRepo{hour: 18}
	fake := newFakeStore()
	service := notify.NewService(repo, &testTelegramSender{}, notify.Config{})
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	server.notifications = service
	handler := server.routes()

	for _, key := range []string{"key-cashier", "key-viewer"} {
		cookie, csrf := uiLogin(t, fake, key)
		form := "csrf_token=" + csrf + "&_csrf=" + csrf + "&daily_summary_hour=9"
		request := httptest.NewRequest(http.MethodPost, "/notifications/settings", strings.NewReader(form))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Cookie", cookie)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", key, recorder.Code)
		}
		if repo.hour != 18 {
			t.Fatalf("%s changed summary hour to %d", key, repo.hour)
		}
	}

	cookie, csrf := uiLogin(t, fake, "key-owner")
	form := "csrf_token=" + csrf + "&_csrf=" + csrf + "&daily_summary_hour=9"
	request := httptest.NewRequest(http.MethodPost, "/notifications/settings", strings.NewReader(form))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Cookie", cookie)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther || repo.hour != 9 {
		t.Fatalf("owner status=%d hour=%d", recorder.Code, repo.hour)
	}
}

func TestNotificationsEventsStreamsScopedSnapshotWithResumeID(t *testing.T) {
	repo := &fakeNotificationRepo{
		items: []domain.Notification{{
			ID: "n1", Event: domain.NotificationEventPaymentConfirmed, Channel: domain.NotificationChannelPanel,
			Title: "Pago confirmado", Body: "Pago confirmado $50.037", CreatedAt: time.Now(),
		}},
		unread: 1,
	}
	fake := newFakeStore()
	service := notify.NewService(repo, &testTelegramSender{}, notify.Config{})
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	server.notifications = service
	handler := server.routes()
	cookie, _ := uiLogin(t, fake, "key-owner")

	readStream := func(lastEventID string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer cancel()
		request := httptest.NewRequest(http.MethodGet, "/notifications/events", nil).WithContext(ctx)
		request.Header.Set("Cookie", cookie)
		if lastEventID != "" {
			request.Header.Set("Last-Event-ID", lastEventID)
		}
		recorder := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { handler.ServeHTTP(recorder, request); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("SSE handler did not stop when the request context ended")
		}
		return recorder.Body.String()
	}

	body := readStream("")
	for _, want := range []string{"retry: 2000", "id: 1", "event: notifications", `"unread":1`, `"title":"Pago confirmado"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("stream %q missing %q", body, want)
		}
	}
	if repo.lastTenant != "11111111-1111-4111-8111-111111111111" || repo.lastUser != "11111111-1111-4111-8111-111111111112" {
		t.Fatalf("stream queried tenant=%q user=%q, want the session scope", repo.lastTenant, repo.lastUser)
	}
	resumed := readStream("7")
	if !strings.Contains(resumed, "id: 8") {
		t.Fatalf("resumed stream missing id: 8: %q", resumed)
	}

	anonymous := httptest.NewRecorder()
	handler.ServeHTTP(anonymous, httptest.NewRequest(http.MethodGet, "/notifications/events", nil))
	if anonymous.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous stream status = %d, want 401", anonymous.Code)
	}
}

func TestForwardingBrokenLinkOpensOnboardingStepFour(t *testing.T) {
	fake := newFakeStore()
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	handler := server.routes()
	cookie, _ := uiLogin(t, fake, "key-owner")

	request := httptest.NewRequest(http.MethodGet, "/onboarding?paso=4", nil)
	request.Header.Set("Cookie", cookie)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", recorder.Code, recorder.Body.String())
	}
	if !strings.Contains(recorder.Body.String(), "Paso 4: Conectar el reenvío") {
		t.Fatalf("paso=4 did not open the forwarding step")
	}
}
