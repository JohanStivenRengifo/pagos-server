package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/notify"
	"pagos/internal/ui"
)

const telegramSecretHeader = "X-Telegram-Bot-Api-Secret-Token"

func (s *Server) notificationsConfigured(w http.ResponseWriter) bool {
	if s.notifications == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return false
	}
	return true
}

// notificationSession requires a person with an active business; the center is
// per person, not per API key.
func (s *Server) notificationSession(w http.ResponseWriter, r *http.Request) (ui.Session, bool) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return ui.Session{}, false
	}
	if session.TenantID == "" || session.UserID == "" {
		http.Redirect(w, r, "/sessions", http.StatusSeeOther)
		return ui.Session{}, false
	}
	return session, true
}

func preferenceViews(prefs []domain.NotificationPreference, role domain.Role) []notificationPreferenceView {
	views := make([]notificationPreferenceView, 0, len(domain.NotificationEvents))
	for _, event := range domain.NotificationEvents {
		view := notificationPreferenceView{Event: event, Label: event.Label()}
		for _, channel := range domain.NotificationChannels {
			view.Channels = append(view.Channels, notificationChannelView{
				Channel: channel, Label: channel.Label(),
				Enabled: domain.NotificationPreferenceEnabled(prefs, role, event, channel),
			})
		}
		views = append(views, view)
	}
	return views
}

func (s *Server) renderNotifications(w http.ResponseWriter, r *http.Request, session ui.Session, errMsg, successMsg, connectURL string) {
	ctx := r.Context()
	items, _ := s.notifications.PanelNotifications(ctx, session.TenantID, session.UserID, 50)
	unread, _ := s.notifications.UnreadCount(ctx, session.TenantID, session.UserID)
	prefs, _ := s.notifications.Preferences(ctx, session.TenantID, session.UserID, session.Role)
	hour, err := s.notifications.DailySummaryHour(ctx, session.TenantID)
	if err != nil {
		hour = domain.DefaultDailySummaryHour
	}
	_, linked, _ := s.notifications.TelegramStatus(ctx, session.UserID)
	s.renderPage(w, "Notificaciones", "notificationsContent", pageData{
		Title: "Notificaciones", Session: &session, CSRFToken: session.CSRFToken,
		Notifications: items, UnreadCount: unread, NotificationPreferences: preferenceViews(prefs, session.Role),
		TelegramLinked: linked, TelegramConnectURL: connectURL, DailySummaryHour: hour,
		Error: errMsg, Success: successMsg,
	})
}

func (s *Server) notificationsPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.notificationSession(w, r)
	if !ok || !s.notificationsConfigured(w) {
		return
	}
	s.renderNotifications(w, r, session, "", "", "")
}

func (s *Server) notificationsRead(w http.ResponseWriter, r *http.Request) {
	session, ok := s.notificationSession(w, r)
	if !ok || !s.notificationsConfigured(w) {
		return
	}
	if !s.parseFormOr400(w, r) || !s.checkCSRF(w, r, session) {
		return
	}
	var err error
	if strings.TrimSpace(r.FormValue("action")) == "read_all" {
		err = s.notifications.MarkAllRead(r.Context(), session.TenantID, session.UserID)
	} else if id := strings.TrimSpace(r.FormValue("notification_id")); id != "" {
		err = s.notifications.MarkRead(r.Context(), session.TenantID, session.UserID, id)
	}
	if err != nil {
		slog.Default().Error("mark notifications read failed", "error", err)
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

func (s *Server) notificationsPreferences(w http.ResponseWriter, r *http.Request) {
	session, ok := s.notificationSession(w, r)
	if !ok || !s.notificationsConfigured(w) {
		return
	}
	if !s.parseFormOr400(w, r) || !s.checkCSRF(w, r, session) {
		return
	}
	prefs := make([]domain.NotificationPreference, 0, len(domain.NotificationEvents)*len(domain.NotificationChannels))
	for _, event := range domain.NotificationEvents {
		for _, channel := range domain.NotificationChannels {
			prefs = append(prefs, domain.NotificationPreference{
				TenantID: session.TenantID, UserID: session.UserID, Event: event, Channel: channel,
				Enabled: r.FormValue(fmt.Sprintf("pref_%s_%s", event, channel)) != "",
			})
		}
	}
	if err := s.notifications.SavePreferences(r.Context(), session.TenantID, session.UserID, prefs); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.renderNotifications(w, r, session, "No pudimos guardar tus preferencias.", "", "")
		return
	}
	http.Redirect(w, r, "/notifications#preferencias", http.StatusSeeOther)
}

func (s *Server) telegramConnect(w http.ResponseWriter, r *http.Request) {
	session, ok := s.notificationSession(w, r)
	if !ok || !s.notificationsConfigured(w) {
		return
	}
	if !s.parseFormOr400(w, r) || !s.checkCSRF(w, r, session) {
		return
	}
	link, err := s.notifications.TelegramConnectLink(r.Context(), session.TenantID, session.UserID)
	if err != nil {
		s.renderNotifications(w, r, session, "Telegram no está configurado en esta instalación.", "", "")
		return
	}
	s.renderNotifications(w, r, session, "", "Abre el enlace en Telegram y pulsa Iniciar. Vence en 15 minutos y sirve una sola vez.", link)
}

func (s *Server) telegramDisconnect(w http.ResponseWriter, r *http.Request) {
	session, ok := s.notificationSession(w, r)
	if !ok || !s.notificationsConfigured(w) {
		return
	}
	if !s.parseFormOr400(w, r) || !s.checkCSRF(w, r, session) {
		return
	}
	if err := s.notifications.DisconnectTelegram(r.Context(), session.UserID); err != nil {
		slog.Default().Error("disconnect telegram failed", "error", err)
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

func (s *Server) notificationSettings(w http.ResponseWriter, r *http.Request) {
	session, ok := s.notificationSession(w, r)
	if !ok || !s.notificationsConfigured(w) {
		return
	}
	if !s.parseFormOr400(w, r) || !s.checkCSRF(w, r, session) {
		return
	}
	if !s.uiCan(session, domain.CapSettingsManage) {
		s.uiForbidden(w)
		return
	}
	hour, err := strconv.Atoi(strings.TrimSpace(r.FormValue("daily_summary_hour")))
	if err != nil || hour < 0 || hour > 23 {
		w.WriteHeader(http.StatusBadRequest)
		s.renderNotifications(w, r, session, "Elige una hora entre 0 y 23.", "", "")
		return
	}
	if err := s.notifications.SaveDailySummaryHour(r.Context(), session.TenantID, hour); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		s.renderNotifications(w, r, session, "No pudimos guardar la hora del resumen.", "", "")
		return
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

// telegramWebhook authenticates the Bot API with its secret header before
// parsing or touching the database.
func (s *Server) telegramWebhook(w http.ResponseWriter, r *http.Request) {
	if s.notifications == nil || s.telegramWebhookSecret == "" {
		http.NotFound(w, r)
		return
	}
	if !notify.VerifyWebhookSecret(r.Header.Get(telegramSecretHeader), s.telegramWebhookSecret) {
		http.Error(w, "invalid telegram secret", http.StatusUnauthorized)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	update, err := notify.ParseTelegramUpdate(raw)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := s.notifications.HandleTelegramUpdate(r.Context(), update); err != nil {
		slog.Default().Error("telegram update failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

type notificationStreamItem struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Link      string    `json:"link"`
	CreatedAt time.Time `json:"created_at"`
	Read      bool      `json:"read"`
}

type notificationStreamPayload struct {
	Unread int                      `json:"unread"`
	Items  []notificationStreamItem `json:"items"`
}

func (s *Server) notificationsEvents(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if session.TenantID == "" || session.UserID == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.notifications == nil {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "retry: 2000\n\n")
	flusher.Flush()

	eventID := 0
	if last := strings.TrimSpace(r.Header.Get("Last-Event-ID")); last != "" {
		if n, err := strconv.Atoi(last); err == nil && n >= 0 {
			eventID = n
		}
	}
	var lastPayload string
	send := func() bool {
		items, err := s.notifications.PanelNotifications(r.Context(), session.TenantID, session.UserID, 20)
		if err != nil {
			return false
		}
		unread, err := s.notifications.UnreadCount(r.Context(), session.TenantID, session.UserID)
		if err != nil {
			return false
		}
		payload := notificationStreamPayload{Unread: unread, Items: make([]notificationStreamItem, 0, len(items))}
		for _, item := range items {
			payload.Items = append(payload.Items, notificationStreamItem{
				ID: item.ID, Title: item.Title, Body: item.Body, Link: item.LinkPath,
				CreatedAt: item.CreatedAt, Read: item.Read(),
			})
		}
		encoded, err := json.Marshal(payload)
		if err != nil || string(encoded) == lastPayload {
			return err == nil
		}
		lastPayload = string(encoded)
		eventID++
		if _, err := fmt.Fprintf(w, "id: %d\nevent: notifications\ndata: %s\n\n", eventID, encoded); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	sendHeartbeat := func() bool {
		if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send() {
		return
	}
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-heartbeat.C:
			if !sendHeartbeat() {
				return
			}
		case <-ticker.C:
			if !send() {
				return
			}
		}
	}
}
