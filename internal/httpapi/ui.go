package httpapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"html/template"
	"log/slog"
	"net/http"
	"strings"

	"pagos/internal/auth"
	"pagos/internal/domain"
	"pagos/internal/ui"
)

type pageData struct {
	Title          string
	Error          string
	Success        string
	CSRFToken      string
	Session        *ui.Session
	Content        template.HTML
	Accounts       []domain.TenantAccount
	APIKeys        []domain.APIKey
	Webhooks       []domain.WebhookEndpoint
	WebhookEvents  []domain.WebhookEvent
	Audit          []domain.AuditEntry
	GmailCode      string
	GmailFound     bool
	OutlookWarning bool
	CreatedKey     *domain.CreatedAPIKey
	PublicPayment  *domain.PublicPayment
	Token          string
	Status         string
	Email          string
	Step           string
	Sessions       []domain.SessionView
	Memberships    []domain.PersonMembership
	ActiveTenantID string
	IsNewUser      bool

	TeamMembers     []domain.TeamMember
	TeamInvitations []domain.TeamInvitation
	TeamOwnerCount  int
	Invitation      *domain.TeamInvitationContext
	InvitationToken string
	Permissions     domain.Permissions

	Wizard                *domain.OnboardingWizard
	Tenant                *domain.Tenant
	WizardStep            int
	OnboardingSteps       []onboardingStepView
	InboundAddress        string
	HasLogo               bool
	WizardProvider        string
	WizardDiagnosis       *onboardingDiagnosis
	VerificationChallenge *domain.VerificationChallenge

	IntentRows        []intentRowView
	IntentFilters     []intentFilterView
	IntentState       domain.IntentState
	NewIdempotencyKey string
	CreatedIntent     *domain.PaymentIntent
	PublicURL         string
	WhatsAppURL       string
	ShareText         string
	ReviewItems       []reviewItemView
	VerificationView  *verificationView
	BusinessName      string
	BusinessLogoURI   template.URL
	Concept           string
	StatusLabel       string
	NoIndex           bool
	VerifierIntentID  string
	ReviewIntents     []reviewIntentView

	Notifications           []domain.Notification
	UnreadCount             int
	NotificationPreferences []notificationPreferenceView
	TelegramLinked          bool
	TelegramConnectURL      string
	DailySummaryHour        int
}

type notificationPreferenceView struct {
	Event    domain.NotificationEvent
	Label    string
	Channels []notificationChannelView
}

type notificationChannelView struct {
	Channel domain.NotificationChannel
	Label   string
	Enabled bool
}

type onboardingStepView struct {
	Number int
	Title  string
	State  string // done, current, pending
}

type onboardingDiagnosis struct {
	AnyMailArrived  bool
	DKIMFailed      bool
	AccountMismatch bool
	TimedOut        bool
	Message         string
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) currentSession(r *http.Request) (ui.Session, bool) {
	cookie, err := r.Cookie(domain.SessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return ui.Session{}, false
	}
	raw := strings.TrimSpace(cookie.Value)
	hash := sha256.Sum256([]byte(raw))
	now := s.now().UTC()
	sess, ok, err := s.store.GetPersonSessionByTokenHash(r.Context(), hash, now)
	if err != nil || !ok {
		return ui.Session{}, false
	}
	// sliding inactivity
	_ = s.store.TouchPersonSession(r.Context(), sess.ID, now, now.Add(domain.SessionInactivityTTL))
	return ui.Session{
		ID:                sess.ID,
		TenantID:          sess.ActiveTenantID,
		UserID:            sess.ActiveUserID,
		Role:              sess.ActiveRole,
		Scopes:            sess.ActiveScopes,
		CSRFToken:         sess.CSRFToken,
		ExpiresAt:         sess.InactivityExpiresAt,
		AbsoluteExpiresAt: sess.AbsoluteExpiresAt,
		CreatedAt:         sess.CreatedAt,
		Email:             sess.Email,
	}, true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, rawToken string) {
	http.SetCookie(w, &http.Cookie{
		Name:     domain.SessionCookieName,
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     domain.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func (s *Server) checkOrigin(r *http.Request) bool {
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if sfs == "cross-site" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		if sfs == "same-origin" || sfs == "same-site" || sfs == "none" {
			return true
		}
		// If neither Sec-Fetch-Site nor Origin is present, fall back to CSRF token validation.
		return true
	}
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	originHost := origin
	if strings.Contains(originHost, "://") {
		originHost = strings.SplitN(originHost, "://", 2)[1]
	}
	originHost = strings.SplitN(originHost, "/", 2)[0]
	return strings.EqualFold(originHost, host)
}

// issuePreAuthCSRF issues a bootstrap CSRF token for pre-auth login forms only.
// Authenticated actions never accept this cookie; they require the session-bound CSRF token.
func (s *Server) issuePreAuthCSRF(w http.ResponseWriter) string {
	token, err := domain.GenerateCSRFToken()
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "pagos_csrf",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   3600,
	})
	return token
}

// checkPreAuthCSRF validates bootstrap CSRF for unauthenticated login endpoints only.
func (s *Server) checkPreAuthCSRF(r *http.Request) bool {
	if !s.checkOrigin(r) {
		return false
	}
	token := formOrHeaderCSRF(r)
	c, err := r.Cookie("pagos_csrf")
	if err != nil || strings.TrimSpace(c.Value) == "" || token == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), []byte(c.Value)) == 1
}

func formOrHeaderCSRF(r *http.Request) string {
	for _, name := range []string{"csrf_token", "_csrf", "csrf", "csrfToken"} {
		if v := strings.TrimSpace(r.FormValue(name)); v != "" {
			return v
		}
	}
	if v := strings.TrimSpace(r.Header.Get("X-CSRF-Token")); v != "" {
		return v
	}
	return ""
}

func (s *Server) checkCSRF(w http.ResponseWriter, r *http.Request, session ui.Session) bool {
	if !s.checkOrigin(r) {
		w.WriteHeader(http.StatusForbidden)
		s.renderPage(w, "Prohibido", "homeContent", pageData{Title: "Prohibido", Session: &session, CSRFToken: session.CSRFToken, Error: "Solicitud inválida"})
		return false
	}
	token := formOrHeaderCSRF(r)
	if subtle.ConstantTimeCompare([]byte(token), []byte(session.CSRFToken)) == 1 {
		return true
	}
	w.WriteHeader(http.StatusForbidden)
	s.renderPage(w, "Prohibido", "homeContent", pageData{Title: "Prohibido", Session: &session, CSRFToken: session.CSRFToken, Error: "Token CSRF inválido o ausente"})
	return false
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	csrf := s.issuePreAuthCSRF(w)
	s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", CSRFToken: csrf, Step: "email"})
}

func (s *Server) loginRequestOTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.checkPreAuthCSRF(r) {
		csrf := s.issuePreAuthCSRF(w)
		w.WriteHeader(http.StatusForbidden)
		s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", CSRFToken: csrf, Step: "email", Error: "Token CSRF inválido o ausente"})
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	// Always show the same response (no enumeration).
	if s.auth != nil {
		_ = s.auth.RequestOTP(r.Context(), auth.RequestOTPInput{Email: email, IP: requestIP(r)})
	}
	csrf := s.issuePreAuthCSRF(w)
	s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", CSRFToken: csrf, Step: "otp", Email: email, Success: "Si el correo es válido, enviamos un código de 6 dígitos."})
}

func (s *Server) loginVerifyOTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.checkPreAuthCSRF(r) {
		csrf := s.issuePreAuthCSRF(w)
		w.WriteHeader(http.StatusForbidden)
		s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", CSRFToken: csrf, Step: "email", Error: "Token CSRF inválido o ausente"})
		return
	}
	email := strings.TrimSpace(r.FormValue("email"))
	code := strings.TrimSpace(r.FormValue("code"))
	if s.auth == nil {
		csrf := s.issuePreAuthCSRF(w)
		w.WriteHeader(http.StatusInternalServerError)
		s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", CSRFToken: csrf, Step: "otp", Email: email, Error: "No se pudo iniciar sesión"})
		return
	}
	res, err := s.auth.VerifyOTP(r.Context(), auth.VerifyOTPInput{Email: email, Code: code, IP: requestIP(r), UserAgent: r.UserAgent()})
	if err != nil {
		csrf := s.issuePreAuthCSRF(w)
		msg := "Código inválido, vencido o con demasiados intentos. Solicita un código nuevo."
		w.WriteHeader(http.StatusUnauthorized)
		s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", CSRFToken: csrf, Step: "otp", Email: email, Error: msg})
		return
	}
	s.setSessionCookie(w, res.RawToken)
	s.auditLogin(r, res.Session, true)
	if res.IsNewUser || res.Session.ActiveTenantID == "" {
		http.Redirect(w, r, "/onboarding", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func requestIP(r *http.Request) string {
	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff != "" {
		parts := strings.Split(xff, ",")
		return strings.TrimSpace(parts[0])
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i > -1 {
		return host[:i]
	}
	return host
}

func (s *Server) auditLogin(r *http.Request, session domain.PersonSession, success bool) {
	action := "auth.login"
	if !success {
		action = "auth.login_failed"
	}
	if session.ActiveTenantID != "" {
		_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
			TenantID:    session.ActiveTenantID,
			ActorType:   "user",
			ActorUserID: session.ActiveUserID,
			Action:      action,
			TargetType:  "session",
			TargetID:    session.ID,
			IP:          requestIP(r),
			Diff:        map[string]any{"email": session.Email, "success": success},
		})
		return
	}
	memberships, err := s.store.FindUserMembershipsByEmail(r.Context(), session.Email)
	if err != nil {
		return
	}
	for _, m := range memberships {
		_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
			TenantID:    m.TenantID,
			ActorType:   "user",
			ActorUserID: m.UserID,
			Action:      action,
			TargetType:  "session",
			TargetID:    session.ID,
			IP:          requestIP(r),
			Diff:        map[string]any{"email": session.Email, "success": success},
		})
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, hasSession := s.currentSession(r)
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusForbidden)
		s.renderPage(w, "Ingresar", "loginContent", pageData{Title: "Ingresar", Error: "Token CSRF inválido o ausente", CSRFToken: s.issuePreAuthCSRF(w), Step: "email"})
		return
	}
	if !hasSession {
		s.clearSessionCookie(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	_ = s.store.RevokePersonSession(r.Context(), session.ID, "logout", s.now().UTC())
	if session.TenantID != "" {
		_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
			TenantID: session.TenantID, ActorType: "user", ActorUserID: session.UserID,
			Action: "auth.logout", TargetType: "session", TargetID: session.ID, IP: requestIP(r),
			Diff: map[string]any{"email": session.Email},
		})
	} else {
		if memberships, err := s.store.FindUserMembershipsByEmail(r.Context(), session.Email); err == nil {
			for _, m := range memberships {
				_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
					TenantID: m.TenantID, ActorType: "user", ActorUserID: m.UserID,
					Action: "auth.logout", TargetType: "session", TargetID: session.ID, IP: requestIP(r),
					Diff: map[string]any{"email": session.Email},
				})
			}
		}
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) logoutAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	session, hasSession := s.currentSession(r)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !hasSession {
		s.clearSessionCookie(w)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	count, _ := s.store.RevokeAllPersonSessions(r.Context(), session.Email, "logout_all", s.now().UTC())
	if session.TenantID != "" {
		_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
			TenantID: session.TenantID, ActorType: "user", ActorUserID: session.UserID,
			Action: "auth.logout_all", TargetType: "session", TargetID: session.ID, IP: requestIP(r),
			Diff: map[string]any{"email": session.Email, "revoked": count},
		})
	} else {
		if memberships, err := s.store.FindUserMembershipsByEmail(r.Context(), session.Email); err == nil {
			for _, m := range memberships {
				_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
					TenantID: m.TenantID, ActorType: "user", ActorUserID: m.UserID,
					Action: "auth.logout_all", TargetType: "session", TargetID: session.ID, IP: requestIP(r),
					Diff: map[string]any{"email": session.Email, "revoked": count},
				})
			}
		}
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) sessionsPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	now := s.now().UTC()
	list, err := s.store.ListPersonSessions(r.Context(), session.Email, now)
	if err != nil {
		slog.Default().Error("list sessions failed", "error", err)
	}
	views := make([]domain.SessionView, 0, len(list))
	for _, ps := range list {
		views = append(views, domain.SessionView{
			ID: ps.ID, CreatedAt: ps.CreatedAt, LastActivityAt: ps.LastActivityAt,
			IP: ps.IP, UserAgent: ps.UserAgent, Current: ps.ID == session.ID,
		})
	}
	memberships, _ := s.store.FindUserMembershipsByEmail(r.Context(), session.Email)
	s.renderPage(w, "Sesiones", "sessionsContent", pageData{
		Title: "Sesiones", Session: &session, CSRFToken: session.CSRFToken,
		Sessions: views, Memberships: memberships, ActiveTenantID: session.TenantID,
	})
}

func (s *Server) selectBusiness(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	tenantID := strings.TrimSpace(r.FormValue("tenant_id"))
	if tenantID == "" {
		http.Redirect(w, r, "/sessions", http.StatusSeeOther)
		return
	}
	memberships, err := s.store.FindUserMembershipsByEmail(r.Context(), session.Email)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var chosen *domain.PersonMembership
	for i := range memberships {
		if memberships[i].TenantID == tenantID {
			chosen = &memberships[i]
			break
		}
	}
	if chosen == nil {
		w.WriteHeader(http.StatusForbidden)
		s.renderPage(w, "Sesiones", "sessionsContent", pageData{Title: "Sesiones", Session: &session, CSRFToken: session.CSRFToken, Error: "No tienes acceso a ese negocio"})
		return
	}
	now := s.now().UTC()
	rawToken, tokenHash, err := domain.GenerateSessionToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	csrf, err := domain.GenerateCSRFToken()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	scopes := []domain.Scope{domain.ScopeIntentsRead, domain.ScopeIntentsWrite}
	if chosen.Role == domain.RoleOwner || chosen.Role == domain.RoleAdmin {
		scopes = []domain.Scope{domain.ScopeAdmin, domain.ScopeIntentsRead, domain.ScopeIntentsWrite, domain.ScopeWebhooksManage}
	}
	absoluteExpiresAt := session.AbsoluteExpiresAt
	if absoluteExpiresAt.IsZero() {
		absoluteExpiresAt = now.Add(domain.SessionAbsoluteTTL)
	}
	_, err = s.store.UpdatePersonSessionActiveTenant(r.Context(), session.ID, chosen.TenantID, chosen.UserID, chosen.Role, scopes, tokenHash, csrf, now, now.Add(domain.SessionInactivityTTL), absoluteExpiresAt)
	if err != nil {
		slog.Default().Error("select business failed", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.setSessionCookie(w, rawToken)
	_ = s.store.AppendAudit(r.Context(), domain.AuditEntry{
		TenantID: chosen.TenantID, ActorType: "user", ActorUserID: chosen.UserID,
		Action: "auth.change_active_business", TargetType: "session", TargetID: session.ID, IP: requestIP(r),
		Diff: map[string]any{"email": session.Email, "tenant_id": chosen.TenantID},
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) homePage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := pageData{Title: "Panel", Session: &session, CSRFToken: session.CSRFToken}
	s.renderPage(w, "Panel", "homeContent", data)
}

func (s *Server) renderPage(w http.ResponseWriter, title string, contentName string, data pageData) {
	data.Title = title
	if data.Session != nil {
		data.Permissions = s.permissionsFor(*data.Session)
	}
	var buf strings.Builder
	if err := ui.Templates.ExecuteTemplate(&buf, contentName, data); err != nil {
		slog.Default().Error("template content error", "error", err, "template", contentName)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	data.Content = template.HTML(buf.String())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := ui.Render(w, "base", data); err != nil {
		slog.Default().Error("render error", "error", err)
		http.Error(w, "render error", http.StatusInternalServerError)
		return
	}
}
