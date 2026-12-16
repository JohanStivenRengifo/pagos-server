package notify

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pagos/internal/domain"
)

// Repository is the persistence surface of the notification center. The
// PostgreSQL store implements it; tests use a narrow fake.
type Repository interface {
	NotificationRecipients(ctx context.Context, tenantID string) ([]domain.NotificationRecipient, error)
	EnsureNotificationPreferences(ctx context.Context, tenantID, userID string, defaults []domain.NotificationPreference) error
	ListNotificationPreferences(ctx context.Context, tenantID, userID string) ([]domain.NotificationPreference, error)
	SaveNotificationPreferences(ctx context.Context, tenantID, userID string, prefs []domain.NotificationPreference) error
	CreateNotification(ctx context.Context, n domain.Notification) (domain.Notification, bool, error)
	ListPanelNotifications(ctx context.Context, tenantID, userID string, limit int) ([]domain.Notification, error)
	UnreadPanelNotificationCount(ctx context.Context, tenantID, userID string) (int, error)
	MarkNotificationRead(ctx context.Context, tenantID, userID, notificationID string, now time.Time) error
	MarkAllNotificationsRead(ctx context.Context, tenantID, userID string, now time.Time) error
	EnqueueTelegramNotification(ctx context.Context, tenantID, notificationID string, chatID int64, body string, now time.Time) error
	EnqueueMail(ctx context.Context, msg domain.MailOutboxMessage) (domain.MailOutboxMessage, error)

	CreateTelegramLinkToken(ctx context.Context, userID, tenantID string, tokenHash [32]byte, now time.Time, ttl time.Duration) error
	ConsumeTelegramLinkToken(ctx context.Context, tokenHash [32]byte, now time.Time) (domain.TelegramLinkToken, bool, error)
	UpsertTelegramLink(ctx context.Context, userID, tenantID string, chatID int64, now time.Time) error
	TelegramLinkByUser(ctx context.Context, userID string) (domain.TelegramLink, bool, error)
	TelegramLinkByChat(ctx context.Context, chatID int64) (domain.TelegramLink, bool, error)
	DeleteTelegramLink(ctx context.Context, userID string) error

	GetPaymentIntent(ctx context.Context, tenantID, id string) (domain.PaymentIntent, bool, error)
	PendingCobrosToday(ctx context.Context, tenantID string, dayStart, dayEnd time.Time) (int, int64, error)
	DailySummaryStats(ctx context.Context, tenantID string, dayStart, dayEnd time.Time) (domain.DailySummary, error)
	NotificationSettings(ctx context.Context, tenantID string) (domain.NotificationSettings, error)
	SaveDailySummaryHour(ctx context.Context, tenantID string, hour int) error
	ActiveTenantIDs(ctx context.Context, after string, limit int) ([]string, error)
}

type Config struct {
	Now         func() time.Time
	BotUsername string
	// PanelBaseURL is the absolute panel origin used to turn LinkPath into a
	// clickable link in Telegram and mail. Empty keeps messages link-free.
	PanelBaseURL string
}

type Service struct {
	repo     Repository
	telegram TelegramSender
	config   Config
}

func NewService(repo Repository, telegram TelegramSender, config Config) *Service {
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Service{repo: repo, telegram: telegram, config: config}
}

func (s *Service) now() time.Time { return s.config.Now().UTC() }

// panelLink turns a panel path into an absolute URL when the origin is known.
func (s *Service) panelLink(path string) string {
	base := strings.TrimRight(strings.TrimSpace(s.config.PanelBaseURL), "/")
	path = strings.TrimSpace(path)
	if base == "" || path == "" {
		return ""
	}
	return base + "/" + strings.TrimLeft(path, "/")
}

// withLink appends the panel link to a message. A positive limit keeps the
// result inside Telegram's message size.
func withLink(message, link string, limit int) string {
	if link == "" {
		return message
	}
	message = strings.TrimRight(message, "\n")
	if limit > 0 {
		room := limit - len(link) - 2
		if room <= 0 {
			return link
		}
		if len(message) > room {
			message = strings.ToValidUTF8(message[:room], "")
		}
	}
	return message + "\n\n" + link
}

// Notify fans an event out to every recipient of the business, honouring each
// person's channel preferences. It returns how many notification rows were new;
// retries return zero because (event, person, channel, dedupe key) is unique.
func (s *Service) Notify(ctx context.Context, in NotifyInput) (int, error) {
	if in.TenantID == "" || !in.Event.Valid() || strings.TrimSpace(in.DedupeKey) == "" ||
		strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.Body) == "" {
		return 0, fmt.Errorf("notify: invalid notification input")
	}
	recipients, err := s.repo.NotificationRecipients(ctx, in.TenantID)
	if err != nil {
		return 0, err
	}
	created := 0
	for _, recipient := range recipients {
		prefs, err := s.preferencesFor(ctx, in.TenantID, recipient)
		if err != nil {
			return created, err
		}
		for _, channel := range domain.NotificationChannels {
			if !domain.NotificationPreferenceEnabled(prefs, recipient.Role, in.Event, channel) {
				continue
			}
			var link domain.TelegramLink
			if channel == domain.NotificationChannelTelegram {
				found := false
				link, found, err = s.repo.TelegramLinkByUser(ctx, recipient.UserID)
				if err != nil {
					return created, err
				}
				if !found {
					continue
				}
			}
			stored, isNew, err := s.repo.CreateNotification(ctx, domain.Notification{
				TenantID: in.TenantID, UserID: recipient.UserID, Event: in.Event, Channel: channel,
				DedupeKey: in.DedupeKey, Title: in.Title, Body: in.Body, LinkPath: in.LinkPath, CreatedAt: s.now(),
			})
			if err != nil {
				return created, err
			}
			if !isNew {
				continue
			}
			created++
			switch channel {
			case domain.NotificationChannelTelegram:
				body := in.TelegramBody
				if strings.TrimSpace(body) == "" {
					body = in.Body
				}
				body = withLink(body, s.panelLink(in.LinkPath), domain.TelegramMessageLimit)
				if err := s.repo.EnqueueTelegramNotification(ctx, in.TenantID, stored.ID, link.ChatID, body, s.now()); err != nil {
					return created, err
				}
			case domain.NotificationChannelEmail:
				subject := in.EmailSubject
				if strings.TrimSpace(subject) == "" {
					subject = in.Title
				}
				body := in.EmailBody
				if strings.TrimSpace(body) == "" {
					body = in.Body
				}
				body = withLink(body, s.panelLink(in.LinkPath), 0)
				if _, err := s.repo.EnqueueMail(ctx, domain.MailOutboxMessage{
					TenantID: in.TenantID, ToEmail: recipient.Email, Subject: subject, BodyText: body,
					DedupeKey: "notification:" + stored.ID,
				}); err != nil {
					return created, err
				}
			}
		}
	}
	return created, nil
}

type NotifyInput struct {
	TenantID     string
	Event        domain.NotificationEvent
	DedupeKey    string
	Title        string
	Body         string
	LinkPath     string
	TelegramBody string
	EmailSubject string
	EmailBody    string
}

func (s *Service) preferencesFor(ctx context.Context, tenantID string, recipient domain.NotificationRecipient) ([]domain.NotificationPreference, error) {
	prefs, err := s.repo.ListNotificationPreferences(ctx, tenantID, recipient.UserID)
	if err != nil || len(prefs) > 0 {
		return prefs, err
	}
	if err := s.repo.EnsureNotificationPreferences(ctx, tenantID, recipient.UserID, domain.DefaultNotificationPreferences(recipient.Role)); err != nil {
		return nil, err
	}
	return s.repo.ListNotificationPreferences(ctx, tenantID, recipient.UserID)
}

// Preferences returns the person's effective rows, seeding role defaults first.
func (s *Service) Preferences(ctx context.Context, tenantID, userID string, role domain.Role) ([]domain.NotificationPreference, error) {
	return s.preferencesFor(ctx, tenantID, domain.NotificationRecipient{UserID: userID, Role: role})
}

func (s *Service) SavePreferences(ctx context.Context, tenantID, userID string, prefs []domain.NotificationPreference) error {
	return s.repo.SaveNotificationPreferences(ctx, tenantID, userID, prefs)
}

func (s *Service) DailySummaryHour(ctx context.Context, tenantID string) (int, error) {
	settings, err := s.repo.NotificationSettings(ctx, tenantID)
	return settings.DailySummaryHour, err
}

func (s *Service) SaveDailySummaryHour(ctx context.Context, tenantID string, hour int) error {
	return s.repo.SaveDailySummaryHour(ctx, tenantID, hour)
}

func (s *Service) PanelNotifications(ctx context.Context, tenantID, userID string, limit int) ([]domain.Notification, error) {
	return s.repo.ListPanelNotifications(ctx, tenantID, userID, limit)
}

func (s *Service) UnreadCount(ctx context.Context, tenantID, userID string) (int, error) {
	return s.repo.UnreadPanelNotificationCount(ctx, tenantID, userID)
}

func (s *Service) MarkRead(ctx context.Context, tenantID, userID, notificationID string) error {
	return s.repo.MarkNotificationRead(ctx, tenantID, userID, notificationID, s.now())
}

func (s *Service) MarkAllRead(ctx context.Context, tenantID, userID string) error {
	return s.repo.MarkAllNotificationsRead(ctx, tenantID, userID, s.now())
}

// NotifyPaymentMatched is the hook the inbound mail service calls after a
// transfer is matched to a cobro.
func (s *Service) NotifyPaymentMatched(ctx context.Context, in domain.PaymentMatched) error {
	event, title, icon := domain.NotificationEventPaymentConfirmed, "Pago confirmado", "✅"
	if in.Late {
		event, title, icon = domain.NotificationEventPaymentLate, "Pago tarde", "⏰"
	}
	reference := shortReference(in.PaymentIntentID)
	payer := strings.TrimSpace(in.PayerName)
	if payer == "" {
		payer = "cliente"
	}
	paidAt := in.PaidAt
	if paidAt.IsZero() {
		paidAt = s.now()
	}
	message := fmt.Sprintf("%s %s %s · Pedido #%s · de %s · %s",
		icon, title, domain.FormatCOP(in.AmountCents), reference, payer, FormatBogotaClock(paidAt))
	_, err := s.Notify(ctx, NotifyInput{
		TenantID: in.TenantID, Event: event, DedupeKey: "payment:" + in.PaymentIntentID + ":" + string(event),
		Title: title, Body: message, LinkPath: "/intents#intent-" + in.PaymentIntentID,
		EmailSubject: title + " " + domain.FormatCOP(in.AmountCents),
		EmailBody:    message + "\n\nAbre el panel para ver el cobro: /intents#intent-" + in.PaymentIntentID,
	})
	return err
}

// NotifyForwardingBroken tells the people who can fix the mail forwarding that
// their bank alerts stopped arriving, linking straight to the onboarding step.
func (s *Service) NotifyForwardingBroken(ctx context.Context, tenantID string, incidentNumber int64, reason string) error {
	detail := "No hemos recibido alertas de Bancolombia en las últimas horas."
	if strings.TrimSpace(reason) == "PARSE_FAILURE_RATE" {
		detail = "Muchas alertas de Bancolombia llegaron, pero no pudimos leerlas."
	}
	body := detail + " Revisa el reenvío en Gmail y reconéctalo en el paso 4 del onboarding."
	_, err := s.Notify(ctx, NotifyInput{
		TenantID: tenantID, Event: domain.NotificationEventForwardingBroken,
		DedupeKey: fmt.Sprintf("forwarding-broken:%s:%d", tenantID, incidentNumber),
		Title:     "Tus alertas de Bancolombia dejaron de llegar",
		Body:      body, LinkPath: "/onboarding?paso=4",
		EmailSubject: "Reconecta el reenvío de Bancolombia",
	})
	return err
}

// NotifySilentTenant turns an open silent-tenant incident into an actionable
// "reconnect your forwarding" notification. Incident number keeps it idempotent.
func (s *Service) NotifySilentTenant(ctx context.Context, tenantID string, incidentNumber int64, reason domain.SilentTenantReason) error {
	return s.NotifyForwardingBroken(ctx, tenantID, incidentNumber, string(reason))
}

func shortReference(id string) string {
	clean := strings.ReplaceAll(strings.TrimSpace(id), "-", "")
	if len(clean) <= 6 {
		return strings.ToUpper(clean)
	}
	return strings.ToUpper(clean[len(clean)-6:])
}

// FormatBogotaClock renders "3:14 p. m." in the business timezone.
func FormatBogotaClock(at time.Time) string {
	local := at.In(BogotaLocation())
	hour := local.Hour() % 12
	if hour == 0 {
		hour = 12
	}
	suffix := "a. m."
	if local.Hour() >= 12 {
		suffix = "p. m."
	}
	return fmt.Sprintf("%d:%02d %s", hour, local.Minute(), suffix)
}

// BogotaLocation is the single timezone for business days and clocks.
func BogotaLocation() *time.Location {
	loc, err := time.LoadLocation("America/Bogota")
	if err != nil {
		return time.FixedZone("America/Bogota", -5*60*60)
	}
	return loc
}

// DayBounds returns the Bogota calendar day containing at.
func DayBounds(at time.Time) (time.Time, time.Time) {
	local := at.In(BogotaLocation())
	start := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, BogotaLocation())
	return start, start.Add(24 * time.Hour)
}

// TelegramConnectLink creates a single-use 15 minute token and returns the
// t.me deep link that starts the bot.
func (s *Service) TelegramConnectLink(ctx context.Context, tenantID, userID string) (string, error) {
	if strings.TrimSpace(s.config.BotUsername) == "" {
		return "", domain.ErrTelegramNotConfigured
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256([]byte(token))
	if err := s.repo.CreateTelegramLinkToken(ctx, userID, tenantID, hash, s.now(), domain.TelegramLinkTokenTTL); err != nil {
		return "", err
	}
	return "https://t.me/" + strings.TrimPrefix(s.config.BotUsername, "@") + "?start=" + token, nil
}

func (s *Service) TelegramStatus(ctx context.Context, userID string) (domain.TelegramLink, bool, error) {
	return s.repo.TelegramLinkByUser(ctx, userID)
}

func (s *Service) DisconnectTelegram(ctx context.Context, userID string) error {
	return s.repo.DeleteTelegramLink(ctx, userID)
}

// HandleTelegramUpdate processes /start <token>, /estado and /desconectar.
func (s *Service) HandleTelegramUpdate(ctx context.Context, update domain.TelegramUpdate) error {
	if update.Message == nil {
		return nil
	}
	message := *update.Message
	command, args := telegramCommand(message.Text)
	switch command {
	case "/start":
		return s.handleStart(ctx, message.ChatID, args)
	case "/estado":
		return s.handleEstado(ctx, message.ChatID)
	case "/desconectar":
		return s.handleDesconectar(ctx, message.ChatID)
	default:
		s.reply(ctx, message.ChatID, "Comandos: /estado para ver tus cobros pendientes de hoy, /desconectar para desvincular este chat.")
		return nil
	}
}

func (s *Service) handleStart(ctx context.Context, chatID int64, args []string) error {
	if len(args) == 0 {
		s.reply(ctx, chatID, "Hola. Para conectar tu cuenta abre el panel de notificaciones y pulsa “Conectar Telegram”.")
		return nil
	}
	hash := sha256.Sum256([]byte(args[0]))
	token, found, err := s.repo.ConsumeTelegramLinkToken(ctx, hash, s.now())
	if err != nil {
		return err
	}
	if !found {
		s.reply(ctx, chatID, "El enlace de conexión venció o ya se usó. Genera uno nuevo en el panel de notificaciones.")
		return nil
	}
	if err := s.repo.UpsertTelegramLink(ctx, token.UserID, token.TenantID, chatID, s.now()); err != nil {
		return err
	}
	s.reply(ctx, chatID, "✅ Telegram conectado. Te enviaremos tus notificaciones aquí. Usa /estado o /desconectar cuando quieras.")
	return nil
}

func (s *Service) handleEstado(ctx context.Context, chatID int64) error {
	link, found, err := s.repo.TelegramLinkByChat(ctx, chatID)
	if err != nil {
		return err
	}
	if !found || link.TenantID == "" {
		s.reply(ctx, chatID, "Este chat no está conectado a un negocio. Conéctalo desde el panel de notificaciones.")
		return nil
	}
	dayStart, dayEnd := DayBounds(s.now())
	count, total, err := s.repo.PendingCobrosToday(ctx, link.TenantID, dayStart, dayEnd)
	if err != nil {
		return err
	}
	s.reply(ctx, chatID, fmt.Sprintf("Hoy tienes %d cobros pendientes por %s.", count, domain.FormatCOP(total)))
	return nil
}

func (s *Service) handleDesconectar(ctx context.Context, chatID int64) error {
	link, found, err := s.repo.TelegramLinkByChat(ctx, chatID)
	if err != nil {
		return err
	}
	if !found {
		s.reply(ctx, chatID, "Este chat no está conectado.")
		return nil
	}
	if err := s.repo.DeleteTelegramLink(ctx, link.UserID); err != nil {
		return err
	}
	s.reply(ctx, chatID, "Listo, desconectamos este chat. Ya no recibirás notificaciones por Telegram.")
	return nil
}

func (s *Service) reply(ctx context.Context, chatID int64, text string) {
	if s.telegram == nil {
		return
	}
	if _, err := s.telegram.SendMessage(ctx, chatID, text); err != nil {
		slog.Default().Warn("telegram reply failed", "error", err, "chat_id", chatID)
	}
}

// SummaryText is the shared body of the daily summary on every channel.
func SummaryText(summary domain.DailySummary) string {
	return fmt.Sprintf(
		"Resumen diario %s\n\nPagados: %d (%s)\nEn revisión: %d\nVencidos: %d\nPendientes: %d\nTotal cobrado: %s",
		summary.Date.Format("02/01/2006"), summary.PaidCount, domain.FormatCOP(summary.PaidTotal),
		summary.ReviewCount, summary.ExpiredCount, summary.PendingCount, domain.FormatCOP(summary.PaidTotal),
	)
}

// SendDailySummary delivers one business day's summary idempotently.
func (s *Service) SendDailySummary(ctx context.Context, tenantID string, summary domain.DailySummary) (int, error) {
	text := SummaryText(summary)
	return s.Notify(ctx, NotifyInput{
		TenantID: tenantID, Event: domain.NotificationEventDailySummary,
		DedupeKey: "daily-summary:" + tenantID + ":" + summary.Date.Format("2006-01-02"),
		Title:     "Resumen diario " + summary.Date.Format("02/01/2006"), Body: text, LinkPath: "/intents",
		EmailSubject: "Resumen diario de tu negocio " + summary.Date.Format("02/01/2006"),
	})
}
