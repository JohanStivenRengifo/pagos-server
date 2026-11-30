package httpapi

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"html/template"
	"net/http"
	"strings"

	"pagos/internal/domain"
	"pagos/internal/ui"
)

type pageData struct {
	Title     string
	Error     string
	CSRFToken string
	Session   *ui.Session
	Content   template.HTML
}

func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) currentSession(r *http.Request) (ui.Session, bool) {
	for _, name := range []string{"pagos_session", "session", "sid"} {
		if cookie, err := r.Cookie(name); err == nil {
			if session, ok := s.sessions.Get(cookie.Value); ok {
				return session, true
			}
		}
	}
	return ui.Session{}, false
}

func (s *Server) setSessionCookie(w http.ResponseWriter, session ui.Session) {
	for _, name := range []string{"pagos_session", "session", "sid"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    session.ID,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int((8 * 3600)),
		})
	}
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	for _, name := range []string{"pagos_session", "session", "sid"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   -1,
		})
	}
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentSession(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	token := s.sessions.IssueLoginToken()
	for _, name := range []string{"pagos_csrf", "csrf", "_csrf", "csrftoken"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   3600,
		})
	}
	data := pageData{Title: "Login", CSRFToken: token}
	s.renderPage(w, "Login", "loginContent", data)
}

func (s *Server) loginSubmit(w http.ResponseWriter, r *http.Request) {
	jsonFields := map[string]string{}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err == nil {
			for k, v := range payload {
				if s, ok := v.(string); ok {
					jsonFields[k] = s
				}
			}
		}
	} else {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	getField := func(names ...string) string {
		for _, name := range names {
			if v, ok := jsonFields[name]; ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		for _, name := range names {
			if v := strings.TrimSpace(r.FormValue(name)); v != "" {
				return v
			}
		}
		return ""
	}
	// CSRF validation
	csrfToken := getField("csrf_token", "_csrf", "csrf", "csrfToken")
	cookieToken := ""
	for _, name := range []string{"pagos_csrf", "csrf", "_csrf", "csrftoken"} {
		if c, err := r.Cookie(name); err == nil && cookieToken == "" {
			cookieToken = c.Value
		}
	}
	session, hasSession := s.currentSession(r)
	csrfOK := false
	if hasSession {
		csrfOK = subtle.ConstantTimeCompare([]byte(csrfToken), []byte(session.CSRFToken)) == 1
	} else if cookieToken != "" {
		csrfOK = subtle.ConstantTimeCompare([]byte(csrfToken), []byte(cookieToken)) == 1
	} else {
		csrfOK = s.sessions.ValidateLoginToken(csrfToken)
	}
	_ = session
	if !csrfOK {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		s.renderPage(w, "Login", "loginContent", pageData{Title: "Login", Error: "Invalid or missing CSRF token", CSRFToken: csrfToken})
		return
	}

	credential := getField("api_key", "token", "key", "secret", "password", "apiToken", "apiKey")
	tenantID := getField("tenant_id", "tenant", "tenantId")
	email := getField("email")

	var newSession ui.Session
	var ok bool
	if credential != "" {
		resolution, resolved, err := s.store.ResolveAPIKey(r.Context(), credential)
		if err != nil || !resolved {
			s.renderLoginError(w, "Invalid credentials")
			return
		}
		if resolution.Tenant.Status != domain.TenantActive {
			s.renderLoginError(w, "Tenant is suspended")
			return
		}
		role := resolution.Role
		if role == "" {
			if domain.HasScope(resolution.Scopes, domain.ScopeAdmin) {
				role = domain.RoleAdmin
			} else {
				role = domain.RoleViewer
			}
		}
		newSession = s.sessions.Create(resolution.Tenant.ID, resolution.UserID, role, resolution.Scopes)
		ok = true
	} else if email != "" && tenantID != "" {
		users, err := s.store.ListUsers(r.Context(), tenantID)
		if err != nil {
			s.renderLoginError(w, "Invalid credentials")
			return
		}
		var userID string
		for _, u := range users {
			if strings.EqualFold(u.Email, email) {
				userID = u.ID
				break
			}
		}
		if userID == "" {
			s.renderLoginError(w, "Invalid credentials")
			return
		}
		memberships, err := s.store.ListMemberships(r.Context(), tenantID)
		if err != nil {
			s.renderLoginError(w, "Invalid credentials")
			return
		}
		var role domain.Role
		for _, m := range memberships {
			if m.UserID == userID {
				role = m.Role
				break
			}
		}
		if role == "" {
			role = domain.RoleViewer
		}
		newSession = s.sessions.Create(tenantID, userID, role, nil)
		ok = true
	} else {
		s.renderLoginError(w, "Missing credentials")
		return
	}

	if !ok {
		s.renderLoginError(w, "Invalid credentials")
		return
	}
	s.setSessionCookie(w, newSession)
	// consume login token
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) renderLoginError(w http.ResponseWriter, msg string) {
	token := s.sessions.IssueLoginToken()
	for _, name := range []string{"pagos_csrf", "csrf", "_csrf", "csrftoken"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   3600,
		})
	}
	w.WriteHeader(http.StatusUnauthorized)
	s.renderPage(w, "Login", "loginContent", pageData{Title: "Login", Error: msg, CSRFToken: token})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	session, hasSession := s.currentSession(r)
	if r.Method == http.MethodPost && hasSession {
		if err := r.ParseForm(); err == nil {
			token := firstNonEmpty(r.FormValue("csrf_token"), r.FormValue("_csrf"), r.FormValue("csrf"))
			if subtle.ConstantTimeCompare([]byte(token), []byte(session.CSRFToken)) != 1 {
				w.WriteHeader(http.StatusForbidden)
				s.renderPage(w, "Login", "loginContent", pageData{Title: "Login", Error: "Invalid or missing CSRF token", CSRFToken: session.CSRFToken})
				return
			}
		}
	}
	if hasSession {
		s.sessions.Delete(session.ID)
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) homePage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	data := pageData{Title: "Dashboard", Session: &session}
	s.renderPage(w, "Dashboard", "homeContent", data)
}

func (s *Server) renderPage(w http.ResponseWriter, title string, contentName string, data pageData) {
	data.Title = title
	var buf bytes.Buffer
	if err := ui.Templates.ExecuteTemplate(&buf, contentName, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	data.Content = template.HTML(buf.String())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = ui.Render(w, "base", data)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
