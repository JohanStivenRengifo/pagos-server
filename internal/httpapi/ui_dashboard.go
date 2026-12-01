package httpapi

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/ui"
)

func (s *Server) uiSession(w http.ResponseWriter, r *http.Request) (ui.Session, bool) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return ui.Session{}, false
	}
	return session, true
}

func (s *Server) uiAllowedRole(session ui.Session, roles ...domain.Role) bool {
	if len(roles) == 0 {
		return true
	}
	for _, role := range roles {
		if session.Role == role {
			return true
		}
	}
	// ScopeAdmin with no explicit user is treated as admin.
	if session.UserID == "" && hasScope(session.Scopes, domain.ScopeAdmin) {
		for _, role := range roles {
			if role == domain.RoleAdmin || role == domain.RoleOwner {
				return true
			}
		}
	}
	return false
}

func hasScope(scopes []domain.Scope, wanted domain.Scope) bool {
	return domain.HasScope(scopes, wanted)
}

func (s *Server) uiForbidden(w http.ResponseWriter) {
	http.Error(w, "forbidden", http.StatusForbidden)
}

func (s *Server) parseFormOr400(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) checkCSRF(w http.ResponseWriter, r *http.Request, session ui.Session) bool {
	token := firstNonEmpty(r.FormValue("csrf_token"), r.FormValue("_csrf"), r.FormValue("csrf"))
	if subtle.ConstantTimeCompare([]byte(token), []byte(session.CSRFToken)) == 1 {
		return true
	}
	w.WriteHeader(http.StatusForbidden)
	s.renderPage(w, "Forbidden", "homeContent", pageData{Title: "Forbidden", Session: &session, CSRFToken: session.CSRFToken, Error: "Invalid or missing CSRF token"})
	return false
}

// --- Intents ---

func (s *Server) intentsPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	intents, _ := s.store.ListPaymentIntents(r.Context(), session.TenantID, 50, 0)
	data := pageData{Title: "Intents", Session: &session, CSRFToken: session.CSRFToken, Intents: intents}
	s.renderPage(w, "Intents", "intentsContent", data)
}

func (s *Server) intentsAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.parseFormOr400(w, r) {
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	if !hasScope(session.Scopes, domain.ScopeIntentsWrite) && !hasScope(session.Scopes, domain.ScopeAdmin) {
		s.uiForbidden(w)
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "revoke_link" {
		intentID := strings.TrimSpace(r.FormValue("intent_id"))
		_, err := s.store.RevokePublicPaymentLink(r.Context(), session.TenantID, intentID)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			intents, _ := s.store.ListPaymentIntents(r.Context(), session.TenantID, 50, 0)
			s.renderPage(w, "Intents", "intentsContent", pageData{Title: "Intents", Session: &session, CSRFToken: session.CSRFToken, Intents: intents, Error: err.Error()})
			return
		}
		http.Redirect(w, r, "/intents", http.StatusSeeOther)
		return
	}
	base, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("base_amount_cents")), 10, 64)
	expires, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("expires_in_seconds")), 10, 64)
	if expires == 0 {
		expires = 3600
	}
	idempotency := strings.TrimSpace(r.FormValue("idempotency_key"))
	if idempotency == "" {
		idempotency = fmt.Sprintf("ui-%d", time.Now().UnixNano())
	}
	_, err := s.store.CreatePaymentIntent(r.Context(), session.TenantID, idempotency, base, time.Duration(expires)*time.Second)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		intents, _ := s.store.ListPaymentIntents(r.Context(), session.TenantID, 50, 0)
		s.renderPage(w, "Intents", "intentsContent", pageData{Title: "Intents", Session: &session, CSRFToken: session.CSRFToken, Intents: intents, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/intents", http.StatusSeeOther)
}

func (s *Server) intentsEvents(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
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

	send := func() bool {
		intents, err := s.store.ListPaymentIntents(r.Context(), session.TenantID, 50, 0)
		if err != nil {
			return false
		}
		eventID++
		payload, _ := json.Marshal(intents)
		if _, err := fmt.Fprintf(w, "id: %d\nevent: intents\ndata: %s\n\n", eventID, payload); err != nil {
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

// --- Review ---

func (s *Server) reviewPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	inbound, _ := s.store.ListInboundMessages(r.Context(), session.TenantID, "", 50, 0)
	data := pageData{Title: "Review", Session: &session, CSRFToken: session.CSRFToken, Inbound: inbound}
	s.renderPage(w, "Review", "reviewContent", data)
}

func (s *Server) reviewAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.parseFormOr400(w, r) {
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "" {
		action = "reconcile"
	}
	switch action {
	case "reconcile":
		if !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
			s.uiForbidden(w)
			return
		}
		intentID := strings.TrimSpace(r.FormValue("intent_id"))
		inboundID := strings.TrimSpace(r.FormValue("inbound_id"))
		reason := strings.TrimSpace(r.FormValue("reason"))
		if reason == "" {
			reason = "manual review"
		}
		_, err := s.store.ReconcilePaymentIntent(r.Context(), session.TenantID, intentID, inboundID, reason)
		if err != nil {
			inbound, _ := s.store.ListInboundMessages(r.Context(), session.TenantID, "", 50, 0)
			s.renderPage(w, "Review", "reviewContent", pageData{Title: "Review", Session: &session, CSRFToken: session.CSRFToken, Inbound: inbound, Error: err.Error()})
			return
		}
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	http.Redirect(w, r, "/review", http.StatusSeeOther)
}

// --- Verifier ---

func (s *Server) verifierPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	data := pageData{Title: "Verifier", Session: &session, CSRFToken: session.CSRFToken}
	s.renderPage(w, "Verifier", "verifierContent", data)
}

func (s *Server) verifierAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.parseFormOr400(w, r) {
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	if !hasScope(session.Scopes, domain.ScopeIntentsWrite) && !hasScope(session.Scopes, domain.ScopeAdmin) {
		s.uiForbidden(w)
		return
	}
	amount, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("amount_cents")), 10, 64)
	transferAt, _ := time.Parse(time.RFC3339, strings.TrimSpace(r.FormValue("transfer_at")))
	req := domain.VerificationRequest{
		PaymentIntentID: strings.TrimSpace(r.FormValue("payment_intent_id")),
		AmountCents:     amount,
		PayerName:       strings.TrimSpace(r.FormValue("payer_name")),
		TransferAt:      transferAt,
	}
	policy := domain.VerificationPolicy{TransferWindow: s.verificationWindow, ReceiptDistanceThreshold: defaultReceiptDistanceThreshold}
	result, err := s.store.CreateVerification(r.Context(), session.TenantID, req, policy)
	if err != nil {
		s.renderPage(w, "Verifier", "verifierContent", pageData{Title: "Verifier", Session: &session, CSRFToken: session.CSRFToken, Error: err.Error()})
		return
	}
	res := result
	s.renderPage(w, "Verifier", "verifierContent", pageData{Title: "Verifier", Session: &session, CSRFToken: session.CSRFToken, Success: "verification complete", VerificationResult: &res})
}

// --- Onboarding ---

func (s *Server) onboardingPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	accounts, _ := s.store.ListTenantAccounts(r.Context(), session.TenantID)
	code, found, _ := s.store.LatestGmailConfirmation(r.Context(), session.TenantID, time.Now())
	data := pageData{Title: "Onboarding", Session: &session, CSRFToken: session.CSRFToken, Accounts: accounts, GmailCode: code, GmailFound: found, OutlookWarning: true}
	s.renderPage(w, "Onboarding", "onboardingContent", data)
}

func (s *Server) onboardingAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.parseFormOr400(w, r) {
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	switch strings.TrimSpace(r.FormValue("action")) {
	case "verify_account":
		if !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
			s.uiForbidden(w)
			return
		}
		accountID := strings.TrimSpace(r.FormValue("account_id"))
		_, err := s.store.CreateAccountVerificationChallenge(r.Context(), session.TenantID, accountID, s.verificationMinCents, s.verificationMaxCents)
		if err != nil {
			accounts, _ := s.store.ListTenantAccounts(r.Context(), session.TenantID)
			code, found, _ := s.store.LatestGmailConfirmation(r.Context(), session.TenantID, time.Now())
			s.renderPage(w, "Onboarding", "onboardingContent", pageData{Title: "Onboarding", Session: &session, CSRFToken: session.CSRFToken, Accounts: accounts, GmailCode: code, GmailFound: found, Error: err.Error()})
			return
		}
	}
	http.Redirect(w, r, "/onboarding", http.StatusSeeOther)
}

// --- Keys ---

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
		s.uiForbidden(w)
		return
	}
	keys, _ := s.store.ListAPIKeys(r.Context(), session.TenantID)
	data := pageData{Title: "API keys", Session: &session, CSRFToken: session.CSRFToken, APIKeys: keys}
	s.renderPage(w, "Keys", "keysContent", data)
}

func (s *Server) keysAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
		s.uiForbidden(w)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.parseFormOr400(w, r) {
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	switch strings.TrimSpace(r.FormValue("action")) {
	case "create":
		name := strings.TrimSpace(r.FormValue("name"))
		scopes := []domain.Scope{}
		if v := strings.TrimSpace(r.FormValue("scopes")); v != "" {
			for _, part := range strings.Split(v, ",") {
				part = strings.TrimSpace(part)
				if part != "" {
					scopes = append(scopes, domain.Scope(part))
				}
			}
		}
		if len(scopes) == 0 {
			scopes = []domain.Scope{domain.ScopeIntentsRead}
		}
		created, err := s.store.CreateAPIKey(r.Context(), domain.NewAPIKey{TenantID: session.TenantID, Name: name, Scopes: scopes, CreatedByUserID: session.UserID})
		if err != nil {
			keys, _ := s.store.ListAPIKeys(r.Context(), session.TenantID)
			s.renderPage(w, "Keys", "keysContent", pageData{Title: "API keys", Session: &session, CSRFToken: session.CSRFToken, APIKeys: keys, Error: err.Error()})
			return
		}
		c := created
		keys, _ := s.store.ListAPIKeys(r.Context(), session.TenantID)
		s.renderPage(w, "Keys", "keysContent", pageData{Title: "API keys", Session: &session, CSRFToken: session.CSRFToken, APIKeys: keys, CreatedKey: &c, Success: "key created"})
		return
	case "revoke":
		id := strings.TrimSpace(r.FormValue("key_id"))
		if err := s.store.RevokeAPIKey(r.Context(), session.TenantID, id); err != nil {
			keys, _ := s.store.ListAPIKeys(r.Context(), session.TenantID)
			s.renderPage(w, "Keys", "keysContent", pageData{Title: "API keys", Session: &session, CSRFToken: session.CSRFToken, APIKeys: keys, Error: err.Error()})
			return
		}
	case "rotate":
		id := strings.TrimSpace(r.FormValue("key_id"))
		created, err := s.store.RotateAPIKey(r.Context(), session.TenantID, id)
		if err != nil {
			keys, _ := s.store.ListAPIKeys(r.Context(), session.TenantID)
			s.renderPage(w, "Keys", "keysContent", pageData{Title: "API keys", Session: &session, CSRFToken: session.CSRFToken, APIKeys: keys, Error: err.Error()})
			return
		}
		c := created
		keys, _ := s.store.ListAPIKeys(r.Context(), session.TenantID)
		s.renderPage(w, "Keys", "keysContent", pageData{Title: "API keys", Session: &session, CSRFToken: session.CSRFToken, APIKeys: keys, CreatedKey: &c, Success: "key rotated"})
		return
	}
	http.Redirect(w, r, "/keys", http.StatusSeeOther)
}

// --- Webhooks ---

func (s *Server) webhooksPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !hasScope(session.Scopes, domain.ScopeWebhooksManage) && !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
		s.uiForbidden(w)
		return
	}
	endpoints, _ := s.store.ListWebhookEndpoints(r.Context(), session.TenantID)
	events, _ := s.store.ListWebhookEvents(r.Context(), session.TenantID, "", 50)
	data := pageData{Title: "Webhooks", Session: &session, CSRFToken: session.CSRFToken, Webhooks: endpoints, WebhookEvents: events}
	s.renderPage(w, "Webhooks", "webhooksContent", data)
}

func (s *Server) webhooksAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !hasScope(session.Scopes, domain.ScopeWebhooksManage) && !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
		s.uiForbidden(w)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.parseFormOr400(w, r) {
		return
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	url := strings.TrimSpace(r.FormValue("url"))
	secret := strings.TrimSpace(r.FormValue("secret"))
	eventTypes := []domain.WebhookEventType{}
	for _, part := range strings.Split(r.FormValue("event_types"), ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			eventTypes = append(eventTypes, domain.WebhookEventType(part))
		}
	}
	_, err := s.store.CreateWebhookEndpoint(r.Context(), domain.NewWebhookEndpoint{TenantID: session.TenantID, URL: url, Secret: secret, EventTypes: eventTypes})
	if err != nil {
		endpoints, _ := s.store.ListWebhookEndpoints(r.Context(), session.TenantID)
		events, _ := s.store.ListWebhookEvents(r.Context(), session.TenantID, "", 50)
		s.renderPage(w, "Webhooks", "webhooksContent", pageData{Title: "Webhooks", Session: &session, CSRFToken: session.CSRFToken, Webhooks: endpoints, WebhookEvents: events, Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/webhooks", http.StatusSeeOther)
}

// --- Audit ---

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiAllowedRole(session, domain.RoleOwner, domain.RoleAdmin) {
		s.uiForbidden(w)
		return
	}
	entries, _ := s.store.ListAudit(r.Context(), session.TenantID, 50, 0)
	data := pageData{Title: "Audit", Session: &session, CSRFToken: session.CSRFToken, Audit: entries}
	s.renderPage(w, "Audit", "auditContent", data)
}

// --- Public payment page ---

func publicPaymentStatus(pp domain.PublicPayment, now time.Time) string {
	switch pp.Intent.Status {
	case "PAID", "LATE_MATCHED":
		return "paid"
	case "EXPIRED":
		return "expired"
	}
	graceUntil := pp.Intent.GraceUntil
	if graceUntil.IsZero() {
		graceUntil = pp.Intent.ExpiresAt
	}
	if pp.Intent.Status == "PENDING" && !graceUntil.IsZero() && !now.Before(graceUntil) {
		return "expired"
	}
	expiresAt := pp.Intent.ExpiresAt
	if pp.Intent.Status == "PENDING" && !expiresAt.IsZero() && !now.Before(expiresAt) {
		return "verifying"
	}
	if pp.Intent.ReviewRequired {
		return "verifying"
	}
	return "waiting"
}

func (s *Server) publicPaymentPage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	pp, found, err := s.store.GetPublicPayment(r.Context(), token)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}
	status := publicPaymentStatus(pp, s.now())
	data := pageData{Title: "Payment", PublicPayment: &pp, Token: token, Status: status}
	s.renderPage(w, "Payment", "publicPaymentContent", data)
}

func (s *Server) publicPaymentEvents(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	_, found, err := s.store.GetPublicPayment(r.Context(), token)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !found {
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

	send := func() (string, bool) {
		current, found, err := s.store.GetPublicPayment(r.Context(), token)
		if err != nil || !found {
			return "", false
		}
		eventID++
		status := publicPaymentStatus(current, s.now())
		payload, _ := json.Marshal(map[string]any{
			"status":       status,
			"amount_cents": current.Intent.ExpectedAmountCents,
			"expires_at":   current.Intent.ExpiresAt,
			"grace_until":  current.Intent.GraceUntil,
			"bank_key":     current.BankKey,
		})
		if _, err := fmt.Fprintf(w, "id: %d\nevent: status\ndata: %s\n\n", eventID, payload); err != nil {
			return "", false
		}
		flusher.Flush()
		return status, true
	}

	sendHeartbeat := func() bool {
		if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	status, ok := send()
	if !ok || status == "paid" || status == "expired" {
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
			status, ok := send()
			if !ok || status == "paid" || status == "expired" {
				return
			}
		}
	}
}
