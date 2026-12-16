package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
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

// uiCan is the single capability check for dashboard pages and actions.
func (s *Server) uiCan(session ui.Session, capability domain.Capability) bool {
	if domain.RoleCan(session.Role, capability) {
		return true
	}
	// Compatibility: an admin-scoped session without a person is treated as an admin.
	if session.UserID == "" && hasScope(session.Scopes, domain.ScopeAdmin) {
		return domain.RoleCan(domain.RoleAdmin, capability)
	}
	return false
}

func (s *Server) permissionsFor(session ui.Session) domain.Permissions {
	permissions := make(domain.Permissions)
	for _, capability := range domain.AllCapabilities {
		if s.uiCan(session, capability) {
			permissions[capability] = true
		}
	}
	return permissions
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

// --- Intents ---

func (s *Server) intentsPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiCan(session, domain.CapIntentsView) {
		s.uiForbidden(w)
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
	if !s.uiCan(session, domain.CapIntentsCreate) {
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
	if !s.uiCan(session, domain.CapIntentsView) {
		http.Error(w, "forbidden", http.StatusForbidden)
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
	if !s.uiCan(session, domain.CapReviewReconcile) {
		s.uiForbidden(w)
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
		if !s.uiCan(session, domain.CapReviewReconcile) {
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
	if !s.uiCan(session, domain.CapVerifierUse) {
		s.uiForbidden(w)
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
	if !s.uiCan(session, domain.CapVerifierUse) {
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
	// Sessions without a business (new user) still land here after OTP; a member
	// of a business needs the settings capability to see accounts and business data.
	if session.TenantID != "" && !s.uiCan(session, domain.CapSettingsManage) {
		s.uiForbidden(w)
		return
	}
	data := s.buildOnboardingPageData(r, session, "", "")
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
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := r.ParseMultipartForm(2 << 20); err != nil {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}
	if !s.checkCSRF(w, r, session) {
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "" {
		http.Redirect(w, r, "/onboarding", http.StatusSeeOther)
		return
	}
	if !s.uiCan(session, domain.CapSettingsManage) {
		s.uiForbidden(w)
		return
	}
	ctx := r.Context()
	tenantID := session.TenantID
	var errMsg, successMsg string

	switch action {
	case "save_business":
		name := strings.TrimSpace(r.FormValue("business_name"))
		docType := domain.DocumentType(strings.TrimSpace(r.FormValue("document_type")))
		docNumber := strings.TrimSpace(r.FormValue("document_number"))
		var logoCT string
		var logoData []byte
		file, header, ferr := r.FormFile("logo")
		if ferr == nil {
			defer file.Close()
			if header.Size > 512*1024 {
				errMsg = "El logo debe pesar máximo 512 KB."
				break
			}
			raw, rerr := io.ReadAll(io.LimitReader(file, 512*1024+1))
			if rerr != nil {
				errMsg = "No pudimos leer el logo."
				break
			}
			if len(raw) > 512*1024 {
				errMsg = "El logo debe pesar máximo 512 KB."
				break
			}
			ct, clean, lerr := sanitizeLogo(raw)
			if lerr != nil {
				errMsg = "El logo debe ser una imagen PNG, JPEG o GIF válida."
				break
			}
			logoCT, logoData = ct, clean
		} else if errors.Is(ferr, http.ErrMissingFile) || errors.Is(ferr, http.ErrNotMultipart) {
			// keep existing logo
			if branding, found, berr := s.store.TenantBranding(ctx, tenantID); berr == nil && found {
				logoCT, logoData = branding.LogoContentType, branding.LogoData
			}
		} else {
			errMsg = "No pudimos leer el logo."
			break
		}
		_, err := s.store.SaveOnboardingBusiness(ctx, tenantID, name, docType, docNumber, logoCT, logoData)
		if err != nil {
			errMsg = onboardingErrMsg(err)
		}
	case "save_account":
		last4 := strings.TrimSpace(r.FormValue("last4"))
		keyType := domain.BrebKeyType(strings.TrimSpace(r.FormValue("breb_key_type")))
		keyValue := strings.TrimSpace(r.FormValue("breb_key"))
		_, err := s.store.SaveOnboardingAccount(ctx, tenantID, "BANCOLOMBIA", last4, keyValue, keyType)
		if err != nil {
			errMsg = onboardingErrMsg(err)
		}
	case "save_provider":
		provider := domain.ProviderChoice(strings.ToUpper(strings.TrimSpace(r.FormValue("provider"))))
		ack := strings.TrimSpace(r.FormValue("acknowledge_risk")) == "1" || strings.TrimSpace(r.FormValue("acknowledge_risk")) == "on"
		_, err := s.store.SaveOnboardingProvider(ctx, tenantID, provider, ack)
		if err != nil {
			errMsg = onboardingErrMsg(err)
		}
	case "advance_gmail":
		wiz, found, _ := s.store.GetOnboardingWizard(ctx, tenantID)
		if !found {
			wiz = domain.OnboardingWizard{TenantID: tenantID, CurrentStep: 1}
		}
		if wiz.CurrentStep < 5 {
			wiz.CurrentStep = 5
			wiz.UpdatedAt = time.Now().UTC()
			if _, err := s.store.UpsertOnboardingWizard(ctx, wiz); err != nil {
				errMsg = onboardingErrMsg(err)
			}
		}
	case "start_verification":
		accounts, _ := s.store.ListTenantAccounts(ctx, tenantID)
		var target *domain.TenantAccount
		for i := range accounts {
			if !accounts[i].Verified {
				target = &accounts[i]
				break
			}
		}
		if target == nil && len(accounts) > 0 {
			target = &accounts[0]
		}
		if target == nil {
			errMsg = "Primero registra tu cuenta Bancolombia en el paso 2."
			break
		}
		if _, err := s.store.CreateAccountVerificationChallenge(ctx, tenantID, target.ID, 100100, 109900); err != nil {
			errMsg = onboardingErrMsg(err)
			break
		}
		wiz, found, _ := s.store.GetOnboardingWizard(ctx, tenantID)
		if !found {
			wiz = domain.OnboardingWizard{TenantID: tenantID, CurrentStep: 5}
		}
		if wiz.CurrentStep < 5 {
			wiz.CurrentStep = 5
		}
		wiz.TestVerificationStartedAt = ptrTime(time.Now().UTC())
		if _, err := s.store.UpsertOnboardingWizard(ctx, wiz); err != nil {
			errMsg = onboardingErrMsg(err)
			break
		}
		successMsg = "Listo. Haz la transferencia de prueba por el monto exacto."
	case "generate_inbound_address":
		if _, err := s.store.RotateInboundAddress(ctx, tenantID, 24*60*60); err != nil {
			errMsg = onboardingErrMsg(err)
		} else {
			successMsg = "Generamos tu dirección de reenvío."
		}
	case "complete_onboarding":
		_, err := s.store.CompleteOnboarding(ctx, tenantID)
		if err != nil {
			errMsg = onboardingErrMsg(err)
		} else {
			http.Redirect(w, r, "/intents", http.StatusSeeOther)
			return
		}
	case "verify_account":
		// Backward compatibility for older tests/flows
		accountID := strings.TrimSpace(r.FormValue("account_id"))
		_, err := s.store.CreateAccountVerificationChallenge(ctx, tenantID, accountID, s.verificationMinCents, s.verificationMaxCents)
		if err != nil {
			errMsg = onboardingErrMsg(err)
		}
	default:
		errMsg = "Acción no válida."
	}

	if errMsg != "" || successMsg != "" {
		data := s.buildOnboardingPageData(r, session, errMsg, successMsg)
		if errMsg != "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
		}
		s.renderPage(w, "Onboarding", "onboardingContent", data)
		return
	}
	http.Redirect(w, r, "/onboarding", http.StatusSeeOther)
}

func (s *Server) onboardingEvents(w http.ResponseWriter, r *http.Request) {
	session, ok := s.currentSession(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if session.TenantID == "" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !s.uiCan(session, domain.CapSettingsManage) {
		http.Error(w, "forbidden", http.StatusForbidden)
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
		payload, err := s.onboardingEventPayload(r, session)
		if err != nil {
			return false
		}
		if string(payload) == lastPayload {
			return true
		}
		lastPayload = string(payload)
		eventID++
		if _, err := fmt.Fprintf(w, "id: %d\nevent: onboarding\ndata: %s\n\n", eventID, payload); err != nil {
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

func (s *Server) onboardingEventPayload(r *http.Request, session ui.Session) ([]byte, error) {
	ctx := r.Context()
	tenantID := session.TenantID
	code, found, _ := s.store.LatestGmailConfirmation(ctx, tenantID, time.Now())
	accounts, _ := s.store.ListTenantAccounts(ctx, tenantID)
	wiz, ok, _ := s.store.GetOnboardingWizard(ctx, tenantID)
	if !ok {
		wiz = domain.OnboardingWizard{TenantID: tenantID, CurrentStep: 1}
	}
	verified := false
	for _, a := range accounts {
		if a.Verified {
			verified = true
			break
		}
	}
	diag := s.onboardingDiagnosis(ctx, tenantID, wiz.TestVerificationStartedAt)
	if !verified && wiz.TestVerificationStartedAt != nil {
		hasActive := false
		for i := range accounts {
			if _, ok, err := s.store.LatestActiveVerificationChallenge(ctx, tenantID, accounts[i].ID); err == nil && ok {
				hasActive = true
				break
			}
		}
		if !hasActive {
			diag.TimedOut = true
			diag.Message = "Se agotó el tiempo de la prueba. " + diag.Message
		}
	}
	return json.Marshal(map[string]any{
		"gmail_code":       code,
		"gmail_found":      found,
		"current_step":     wiz.CurrentStep,
		"completed":        wiz.Completed(),
		"account_verified": verified,
		"diagnosis":        diag,
	})
}

func (s *Server) buildOnboardingPageData(r *http.Request, session ui.Session, errMsg, successMsg string) pageData {
	ctx := r.Context()
	tenantID := session.TenantID
	accounts, _ := s.store.ListTenantAccounts(ctx, tenantID)
	wiz, ok, _ := s.store.GetOnboardingWizard(ctx, tenantID)
	if !ok {
		wiz = domain.OnboardingWizard{TenantID: tenantID, CurrentStep: 1, UpdatedAt: time.Now().UTC()}
	}
	tenant, foundTenant, _ := s.store.TenantByID(ctx, tenantID)
	var tptr *domain.Tenant
	if foundTenant {
		t := tenant
		tptr = &t
	}
	branding, hasBranding, _ := s.store.TenantBranding(ctx, tenantID)
	code, codeFound, _ := s.store.LatestGmailConfirmation(ctx, tenantID, time.Now())
	inboundAddr, _, _ := s.store.CurrentInboundAddress(ctx, tenantID)
	step := wiz.CurrentStep
	if wiz.Completed() {
		step = 6 // all steps done; the completed panel takes over
	}
	steps := buildOnboardingSteps(step)
	diag := s.onboardingDiagnosis(ctx, tenantID, wiz.TestVerificationStartedAt)
	var challenge *domain.VerificationChallenge
	if c, ok := s.latestActiveVerificationChallenge(ctx, tenantID, accounts); ok {
		cc := c
		challenge = &cc
	}
	verified := false
	for _, a := range accounts {
		if a.Verified {
			verified = true
			break
		}
	}
	if !verified && challenge == nil && wiz.TestVerificationStartedAt != nil {
		diag.TimedOut = true
		diag.Message = "Se agotó el tiempo de la prueba. " + diag.Message
	}
	data := pageData{
		Title: "Onboarding", Session: &session, CSRFToken: session.CSRFToken,
		Accounts: accounts, GmailCode: code, GmailFound: codeFound,
		Wizard: &wiz, Tenant: tptr, WizardStep: step, OnboardingSteps: steps,
		InboundAddress: inboundAddr, HasLogo: hasBranding && len(branding.LogoData) > 0,
		WizardProvider:  string(wiz.ProviderChoice),
		WizardDiagnosis: diag, VerificationChallenge: challenge,
		Error: errMsg, Success: successMsg,
	}
	return data
}

func buildOnboardingSteps(current int) []onboardingStepView {
	titles := []string{"Tu negocio", "Tu cuenta Bancolombia", "Correo de alertas", "Conectar el reenvío", "Prueba de verificación"}
	out := make([]onboardingStepView, 0, 5)
	for i, t := range titles {
		n := i + 1
		state := "pending"
		if n < current {
			state = "done"
		}
		if n == current {
			state = "current"
		}
		out = append(out, onboardingStepView{Number: n, Title: t, State: state})
	}
	return out
}

func (s *Server) onboardingDiagnosis(ctx context.Context, tenantID string, since *time.Time) *onboardingDiagnosis {
	diag := &onboardingDiagnosis{}
	msgs, err := s.store.ListInboundMessages(ctx, tenantID, "", 20, 0)
	if err == nil {
		for _, m := range msgs {
			if since != nil && m.ReceivedAt.Before(*since) {
				continue
			}
			diag.AnyMailArrived = true
			if m.Status == "REJECTED_AUTH" || m.Status == "DKIM_BODY_MODIFIED" {
				diag.DKIMFailed = true
			}
			if m.Status == "REJECTED_FOREIGN_ACCOUNT" || m.Status == "ACCOUNT_UNVERIFIED" {
				diag.AccountMismatch = true
			}
		}
	}
	if !diag.AnyMailArrived {
		diag.Message = "No ha llegado ningún correo a tu dirección. Revisa el reenvío y el filtro en Gmail."
	} else if diag.AccountMismatch {
		diag.Message = "Llegó un correo, pero no coincide con la cuenta registrada (últimos 4 dígitos o llave Bre-B)."
	} else if diag.DKIMFailed {
		diag.Message = "Llegó un correo, pero falló la verificación DKIM. Si usas Outlook, cambia el correo de alertas a Gmail."
	} else {
		diag.Message = "Llegaron correos, pero ninguno coincide con la prueba. Verifica el monto exacto, los últimos 4 dígitos y la llave registrada."
	}
	return diag
}

func (s *Server) latestActiveVerificationChallenge(ctx context.Context, tenantID string, accounts []domain.TenantAccount) (domain.VerificationChallenge, bool) {
	for i := range accounts {
		if ch, ok, err := s.store.LatestActiveVerificationChallenge(ctx, tenantID, accounts[i].ID); err == nil && ok {
			return ch, true
		}
	}
	return domain.VerificationChallenge{}, false
}

func onboardingErrMsg(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, store.ErrAccountAlreadyVerified):
		return "La cuenta ya está verificada."
	case errors.Is(err, store.ErrVerificationChallengeExists):
		return "Ya tienes una prueba de verificación activa. Revisa el monto pendiente."
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "invalid document number"):
		return "El número de documento no es válido."
	case strings.Contains(msg, "business name"):
		return "El nombre del negocio es obligatorio."
	case strings.Contains(msg, "invalid Bre-B key type"):
		return "Selecciona un tipo de llave Bre-B válido."
	case strings.Contains(msg, "celular"):
		return "La llave celular debe tener 10 dígitos y empezar por 3."
	case strings.Contains(msg, "cédula"):
		return "La llave cédula debe tener entre 5 y 10 dígitos."
	case strings.Contains(msg, "correo Bre-B"):
		return "La llave correo debe ser un correo válido."
	case strings.Contains(msg, "alias"):
		return "El alias Bre-B debe empezar por @ y usar solo letras, números o guion bajo."
	case strings.Contains(msg, "invalid last4"):
		return "Ingresa los últimos 4 dígitos de la cuenta."
	case strings.Contains(msg, "risky provider requires acknowledgment"):
		return "Debes confirmar que entiendes el riesgo para continuar con este proveedor."
	case strings.Contains(msg, "invalid document type"):
		return "Selecciona el tipo de documento (NIT o cédula)."
	case strings.Contains(msg, "account key already registered"):
		return "Esa llave Bre-B ya está registrada en otra cuenta."
	case strings.Contains(msg, "no unique verification amount"):
		return "No hay montos de prueba disponibles. Intenta de nuevo."
	case strings.Contains(msg, "must be verified"):
		return "Primero verifica tu cuenta con la transferencia de prueba."
	case errors.Is(err, store.ErrInvalidInput):
		return "Revisa los datos ingresados."
	}
	return "No pudimos guardar este paso. Intenta de nuevo."
}

func sanitizeLogo(raw []byte) (string, []byte, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return "", nil, err
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 2048 || cfg.Height > 2048 {
		return "", nil, fmt.Errorf("invalid image dimensions")
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return "", nil, err
	}
	// Re-encode to PNG: decoding drops metadata and any appended payload.
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return "", nil, err
	}
	out := buf.Bytes()
	if len(out) > 512*1024 {
		return "", nil, fmt.Errorf("logo too large")
	}
	return "image/png", out, nil
}

func ptrTime(t time.Time) *time.Time { return &t }

// --- Keys ---

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiCan(session, domain.CapKeysManage) {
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
	if !s.uiCan(session, domain.CapKeysManage) {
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
	if !s.uiCan(session, domain.CapWebhooksManage) {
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
	if !s.uiCan(session, domain.CapWebhooksManage) {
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
	if !s.uiCan(session, domain.CapAuditView) {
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
