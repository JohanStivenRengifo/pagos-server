package notify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"pagos/internal/domain"
)

type fakeSender struct {
	mu   sync.Mutex
	sent []sentTelegram
	err  error
}

type sentTelegram struct {
	chatID int64
	text   string
}

func (f *fakeSender) SendMessage(_ context.Context, chatID int64, text string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.sent = append(f.sent, sentTelegram{chatID: chatID, text: text})
	return int64(len(f.sent)), nil
}

func (f *fakeSender) messages() []sentTelegram {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentTelegram(nil), f.sent...)
}

// fakeRepo embeds the interface so only the methods a test needs are wired.
type fakeRepo struct {
	Repository
	recipients     []domain.NotificationRecipient
	prefs          []domain.NotificationPreference
	notifications  map[string]domain.Notification
	telegramLinks  map[string]domain.TelegramLink
	tokens         map[string]domain.TelegramLinkToken
	telegramQueued int
	telegramBodies []string
	mails          []domain.MailOutboxMessage
	upserts        []domain.TelegramLink
	deleted        []string
	pendingCount   int
	pendingTotal   int64
	ensureCalls    int
	mailErr        error
	telegramErr    error
}

func newFakeRepo() *fakeRepo {
	return &fakeRepo{
		notifications: map[string]domain.Notification{},
		telegramLinks: map[string]domain.TelegramLink{},
		tokens:        map[string]domain.TelegramLinkToken{},
	}
}

func (f *fakeRepo) NotificationRecipients(context.Context, string) ([]domain.NotificationRecipient, error) {
	return f.recipients, nil
}

func (f *fakeRepo) EnsureNotificationPreferences(context.Context, string, string, []domain.NotificationPreference) error {
	f.ensureCalls++
	return nil
}

func (f *fakeRepo) ListNotificationPreferences(context.Context, string, string) ([]domain.NotificationPreference, error) {
	return f.prefs, nil
}

func (f *fakeRepo) CreateNotificationWithDelivery(_ context.Context, n domain.Notification, delivery *domain.NotificationDelivery) (domain.Notification, bool, error) {
	key := n.UserID + "|" + string(n.Event) + "|" + string(n.Channel) + "|" + n.DedupeKey
	if existing, ok := f.notifications[key]; ok {
		return existing, false, nil
	}
	// Mirror the store's atomicity: a failed enqueue stores nothing.
	if delivery != nil {
		if delivery.Telegram != nil {
			if f.telegramErr != nil {
				return domain.Notification{}, false, f.telegramErr
			}
			f.telegramQueued++
			f.telegramBodies = append(f.telegramBodies, delivery.Telegram.Body)
		}
		if delivery.Mail != nil {
			if f.mailErr != nil {
				return domain.Notification{}, false, f.mailErr
			}
			f.mails = append(f.mails, *delivery.Mail)
		}
	}
	n.ID = "notification-" + key
	f.notifications[key] = n
	return n, true, nil
}

func (f *fakeRepo) TelegramLinkByUser(_ context.Context, userID string) (domain.TelegramLink, bool, error) {
	link, ok := f.telegramLinks["user:"+userID]
	return link, ok, nil
}

func (f *fakeRepo) TelegramLinkByChat(_ context.Context, chatID int64) (domain.TelegramLink, bool, error) {
	link, ok := f.telegramLinks["chat:"+itoa(chatID)]
	return link, ok, nil
}

func (f *fakeRepo) CreateTelegramLinkToken(_ context.Context, userID, tenantID string, hash [32]byte, _ time.Time, _ time.Duration) error {
	f.tokens[hex.EncodeToString(hash[:])] = domain.TelegramLinkToken{UserID: userID, TenantID: tenantID}
	return nil
}

func (f *fakeRepo) ConsumeTelegramLinkToken(_ context.Context, hash [32]byte, _ time.Time) (domain.TelegramLinkToken, bool, error) {
	key := hex.EncodeToString(hash[:])
	token, ok := f.tokens[key]
	if !ok {
		return domain.TelegramLinkToken{}, false, nil
	}
	delete(f.tokens, key)
	return token, true, nil
}

func (f *fakeRepo) UpsertTelegramLink(_ context.Context, userID, tenantID string, chatID int64, _ time.Time) error {
	link := domain.TelegramLink{UserID: userID, TenantID: tenantID, ChatID: chatID}
	f.upserts = append(f.upserts, link)
	f.telegramLinks["user:"+userID] = link
	f.telegramLinks["chat:"+itoa(chatID)] = link
	return nil
}

func (f *fakeRepo) DeleteTelegramLink(_ context.Context, userID string) error {
	f.deleted = append(f.deleted, userID)
	delete(f.telegramLinks, "user:"+userID)
	return nil
}

func (f *fakeRepo) PendingCobrosToday(context.Context, string, time.Time, time.Time) (int, int64, error) {
	return f.pendingCount, f.pendingTotal, nil
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func TestNotifyRespectsPreferencesPerChannel(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.prefs = []domain.NotificationPreference{
		{Event: domain.NotificationEventPaymentConfirmed, Channel: domain.NotificationChannelPanel, Enabled: true},
		{Event: domain.NotificationEventPaymentConfirmed, Channel: domain.NotificationChannelTelegram, Enabled: true},
		{Event: domain.NotificationEventPaymentConfirmed, Channel: domain.NotificationChannelEmail, Enabled: false},
	}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	service := NewService(repo, &fakeSender{}, Config{})

	created, err := service.Notify(context.Background(), NotifyInput{
		TenantID: "tenant-1", Event: domain.NotificationEventPaymentConfirmed,
		DedupeKey: "payment:1", Title: "Pago confirmado", Body: "Pago confirmado $50.037",
	})
	if err != nil || created != 2 {
		t.Fatalf("Notify() created=%d error=%v, want panel+telegram only", created, err)
	}
	if repo.telegramQueued != 1 || len(repo.mails) != 0 {
		t.Fatalf("telegram queued=%d mails=%d, want 1 and 0", repo.telegramQueued, len(repo.mails))
	}
}

func TestNotifyIsIdempotentOnRetry(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	service := NewService(repo, &fakeSender{}, Config{})
	input := NotifyInput{TenantID: "tenant-1", Event: domain.NotificationEventPaymentConfirmed, DedupeKey: "payment:1", Title: "Pago", Body: "Pago confirmado"}
	if _, err := service.Notify(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	firstQueued := repo.telegramQueued
	created, err := service.Notify(context.Background(), input)
	if err != nil || created != 0 {
		t.Fatalf("retry created=%d error=%v, want nothing new", created, err)
	}
	if repo.telegramQueued != firstQueued {
		t.Fatalf("retry queued %d more telegram messages", repo.telegramQueued-firstQueued)
	}
}

func TestHandleTelegramStartLinksOnlyOnce(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSender{}
	service := NewService(repo, sender, Config{})
	hash := sha256Hex("one-time-token")
	repo.tokens[hash] = domain.TelegramLinkToken{UserID: "user-1", TenantID: "tenant-1"}

	update := domain.TelegramUpdate{Message: &domain.TelegramMessage{ChatID: 99, Text: "/start one-time-token"}}
	if err := service.HandleTelegramUpdate(context.Background(), update); err != nil {
		t.Fatal(err)
	}
	if len(repo.upserts) != 1 || repo.upserts[0].ChatID != 99 || repo.upserts[0].UserID != "user-1" {
		t.Fatalf("upserts = %+v", repo.upserts)
	}
	if messages := sender.messages(); len(messages) != 1 || !strings.Contains(messages[0].text, "conectado") {
		t.Fatalf("replies = %+v", messages)
	}
	// Replaying the same /start must not link again.
	if err := service.HandleTelegramUpdate(context.Background(), update); err != nil {
		t.Fatal(err)
	}
	if len(repo.upserts) != 1 {
		t.Fatalf("replayed token linked again: %+v", repo.upserts)
	}
	if messages := sender.messages(); len(messages) != 2 || !strings.Contains(messages[1].text, "venció") {
		t.Fatalf("replay reply = %+v", messages)
	}
}

func TestHandleTelegramEstadoAndDesconectar(t *testing.T) {
	repo := newFakeRepo()
	sender := &fakeSender{}
	service := NewService(repo, sender, Config{Now: func() time.Time {
		return time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)
	}})
	repo.telegramLinks["chat:42"] = domain.TelegramLink{UserID: "user-1", TenantID: "tenant-1", ChatID: 42}
	repo.pendingCount, repo.pendingTotal = 2, 12345

	if err := service.HandleTelegramUpdate(context.Background(), domain.TelegramUpdate{Message: &domain.TelegramMessage{ChatID: 42, Text: "/estado"}}); err != nil {
		t.Fatal(err)
	}
	messages := sender.messages()
	if len(messages) != 1 || !strings.Contains(messages[0].text, "2 cobros") || !strings.Contains(messages[0].text, domain.FormatCOP(12345)) {
		t.Fatalf("estado reply = %+v", messages)
	}
	if err := service.HandleTelegramUpdate(context.Background(), domain.TelegramUpdate{Message: &domain.TelegramMessage{ChatID: 42, Text: "/desconectar"}}); err != nil {
		t.Fatal(err)
	}
	if len(repo.deleted) != 1 || repo.deleted[0] != "user-1" {
		t.Fatalf("deleted links = %+v", repo.deleted)
	}
}

func TestTelegramConnectLinkNeedsBotAndStoresOnlyHash(t *testing.T) {
	repo := newFakeRepo()
	service := NewService(repo, &fakeSender{}, Config{})
	if _, err := service.TelegramConnectLink(context.Background(), "tenant-1", "user-1"); err == nil {
		t.Fatal("connect link created without a bot username")
	}
	service = NewService(repo, &fakeSender{}, Config{BotUsername: "@PagosBot"})
	link, err := service.TelegramConnectLink(context.Background(), "tenant-1", "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "https://t.me/PagosBot?start=") {
		t.Fatalf("deep link = %q", link)
	}
	if len(repo.tokens) != 1 {
		t.Fatalf("stored tokens = %d, want one hashed token", len(repo.tokens))
	}
	for key := range repo.tokens {
		if strings.Contains(link, key) {
			t.Fatal("raw token was stored instead of its hash")
		}
	}
}

func TestNotifyAppendsPanelLinkToTelegramAndMail(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	service := NewService(repo, &fakeSender{}, Config{PanelBaseURL: "https://panel.example.com/"})

	if _, err := service.Notify(context.Background(), NotifyInput{
		TenantID: "tenant-1", Event: domain.NotificationEventPaymentConfirmed,
		DedupeKey: "payment:1", Title: "Pago confirmado", Body: "Pago confirmado $50.037",
		LinkPath: "/intents#intent-1",
	}); err != nil {
		t.Fatal(err)
	}
	link := "https://panel.example.com/intents#intent-1"
	if len(repo.telegramBodies) != 1 || !strings.Contains(repo.telegramBodies[0], link) {
		t.Fatalf("telegram bodies = %v, want the panel link", repo.telegramBodies)
	}
	if len(repo.mails) != 1 || !strings.Contains(repo.mails[0].BodyText, link) {
		t.Fatalf("mails = %+v, want the panel link", repo.mails)
	}

	repo = newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	service = NewService(repo, &fakeSender{}, Config{})
	if _, err := service.Notify(context.Background(), NotifyInput{
		TenantID: "tenant-1", Event: domain.NotificationEventPaymentConfirmed,
		DedupeKey: "payment:2", Title: "Pago", Body: "Pago confirmado", LinkPath: "/intents",
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(repo.telegramBodies[0], "http") {
		t.Fatalf("telegram body %q gained a link without a configured panel URL", repo.telegramBodies[0])
	}
}

func TestNotifySeedsRoleDefaultsOnlyWhenMissing(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Role: domain.RoleOwner}}
	service := NewService(repo, &fakeSender{}, Config{})
	input := NotifyInput{TenantID: "tenant-1", Event: domain.NotificationEventPaymentConfirmed, DedupeKey: "payment:1", Title: "Pago", Body: "Pago confirmado"}
	if _, err := service.Notify(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if repo.ensureCalls != 1 {
		t.Fatalf("ensure calls with no rows = %d, want 1 seed", repo.ensureCalls)
	}
	repo.prefs = []domain.NotificationPreference{{Event: domain.NotificationEventPaymentConfirmed, Channel: domain.NotificationChannelPanel, Enabled: true}}
	if _, err := service.Notify(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if repo.ensureCalls != 1 {
		t.Fatalf("ensure calls after rows exist = %d, want no reseed", repo.ensureCalls)
	}
}

func TestForwardingBrokenNotifiesEveryChannelWithOnboardingStepFour(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	service := NewService(repo, &fakeSender{}, Config{PanelBaseURL: "https://panel.example.com"})

	if err := service.NotifySilentTenant(context.Background(), "tenant-1", 7, domain.SilentTenantReasonParseFailureRate); err != nil {
		t.Fatal(err)
	}
	var panel domain.Notification
	for _, n := range repo.notifications {
		if n.Channel == domain.NotificationChannelPanel {
			panel = n
		}
	}
	if panel.Event != domain.NotificationEventForwardingBroken || panel.LinkPath != "/onboarding?paso=4" {
		t.Fatalf("panel notification = %+v, want the broken forwarding event with the step 4 link", panel)
	}
	if !strings.Contains(panel.Body, "no pudimos leerlas") {
		t.Fatalf("parse-failure body = %q", panel.Body)
	}
	if len(repo.mails) != 1 || !strings.Contains(repo.mails[0].BodyText, "https://panel.example.com/onboarding?paso=4") {
		t.Fatalf("mails = %+v, want the step 4 link", repo.mails)
	}
	if len(repo.telegramBodies) != 1 || !strings.Contains(repo.telegramBodies[0], "https://panel.example.com/onboarding?paso=4") {
		t.Fatalf("telegram bodies = %v, want the step 4 link", repo.telegramBodies)
	}
	// Replaying the same incident must not notify again.
	if err := service.NotifySilentTenant(context.Background(), "tenant-1", 7, domain.SilentTenantReasonParseFailureRate); err != nil {
		t.Fatal(err)
	}
	if len(repo.mails) != 1 {
		t.Fatalf("replayed incident sent %d mails", len(repo.mails))
	}
}

func TestNotifyFailsWhenDeliveryCannotBeQueued(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	repo.telegramErr = errors.New("telegram outbox down")
	service := NewService(repo, &fakeSender{}, Config{})
	_, err := service.Notify(context.Background(), NotifyInput{
		TenantID: "tenant-1", Event: domain.NotificationEventPaymentConfirmed,
		DedupeKey: "payment:1", Title: "Pago", Body: "Pago confirmado",
	})
	if err == nil {
		t.Fatal("Notify() hid a failed delivery enqueue")
	}
	for _, n := range repo.notifications {
		if n.Channel == domain.NotificationChannelTelegram {
			t.Fatalf("telegram notification was stored without its outbox row: %+v", n)
		}
	}
}

func TestPaymentMatchedMessageIsShortAndLocalized(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 1}
	service := NewService(repo, &fakeSender{}, Config{})
	paidAt := time.Date(2026, 12, 16, 20, 14, 0, 0, time.UTC) // 3:14 p. m. Bogota
	if err := service.NotifyPaymentMatched(context.Background(), domain.PaymentMatched{
		TenantID: "tenant-1", PaymentIntentID: "123e4567-e89b-12d3-a456-426614174123",
		AmountCents: 5003700, PayerName: "Ana Perez", PaidAt: paidAt,
	}); err != nil {
		t.Fatal(err)
	}
	var panel domain.Notification
	for _, n := range repo.notifications {
		if n.Channel == domain.NotificationChannelPanel {
			panel = n
		}
	}
	for _, want := range []string{"✅ Pago confirmado $50.037", "Pedido #174123", "Ana Perez", "3:14 p. m."} {
		if !strings.Contains(panel.Body, want) {
			t.Fatalf("body %q missing %q", panel.Body, want)
		}
	}
}

func sha256Hex(value string) string {
	hash := sha256.Sum256([]byte(value))
	return hex.EncodeToString(hash[:])
}
