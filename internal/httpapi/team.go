package httpapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	personauth "pagos/internal/auth"
	"pagos/internal/domain"
	"pagos/internal/store"
	"pagos/internal/ui"
)

// --- Team screen ---

func (s *Server) teamPage(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiCan(session, domain.CapTeamManage) {
		s.uiForbidden(w)
		return
	}
	s.renderTeam(w, r, session, "", "")
}

func (s *Server) renderTeam(w http.ResponseWriter, r *http.Request, session ui.Session, errMsg, successMsg string) {
	members, err := s.store.ListTeamMembers(r.Context(), session.TenantID)
	if err != nil {
		errMsg = "No pudimos cargar el equipo."
	}
	invitations, err := s.store.ListTeamInvitations(r.Context(), session.TenantID)
	if err != nil {
		errMsg = "No pudimos cargar las invitaciones."
	}
	ownerCount := 0
	for _, member := range members {
		if member.Role == domain.RoleOwner {
			ownerCount++
		}
	}
	data := pageData{
		Title: "Equipo", Session: &session, CSRFToken: session.CSRFToken,
		TeamMembers: members, TeamInvitations: invitations, TeamOwnerCount: ownerCount,
		Error: errMsg, Success: successMsg,
	}
	s.renderPage(w, "Equipo", "teamContent", data)
}

func (s *Server) teamAction(w http.ResponseWriter, r *http.Request) {
	session, ok := s.uiSession(w, r)
	if !ok {
		return
	}
	if !s.uiCan(session, domain.CapTeamManage) {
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
	ctx := domain.WithAuditActor(r.Context(), domain.AuditActor{Type: "user", UserID: session.UserID, IP: requestIP(r)})
	var errMsg, successMsg string
	switch strings.TrimSpace(r.FormValue("action")) {
	case "invite":
		email := strings.TrimSpace(r.FormValue("email"))
		role := domain.Role(strings.TrimSpace(r.FormValue("role")))
		created, err := s.store.CreateTeamInvitation(ctx, domain.NewTeamInvitation{
			TenantID: session.TenantID, Email: email, Role: role, InvitedByUserID: session.UserID,
		})
		if err != nil {
			errMsg = teamErrMsg(err)
			break
		}
		tenant, _, _ := s.store.TenantByID(ctx, session.TenantID)
		if err := s.enqueueInvitationMail(ctx, created, tenant, requestBaseURL(r)); err != nil {
			_ = s.store.RevokeTeamInvitation(ctx, session.TenantID, created.ID)
			errMsg = "No pudimos enviar la invitación por correo. Intenta de nuevo."
			break
		}
		successMsg = "Invitación enviada a " + created.Email + "."
	case "change_role":
		membershipID := strings.TrimSpace(r.FormValue("membership_id"))
		role := domain.Role(strings.TrimSpace(r.FormValue("role")))
		if !validUUID(membershipID) {
			errMsg = "Miembro no válido."
			break
		}
		_, err := s.store.UpdateMembershipRole(ctx, session.TenantID, membershipID, role, session.Role, session.UserID)
		if err != nil {
			errMsg = teamErrMsg(err)
			break
		}
		successMsg = "Rol actualizado. La persona deberá iniciar sesión de nuevo."
	case "revoke":
		membershipID := strings.TrimSpace(r.FormValue("membership_id"))
		if !validUUID(membershipID) {
			errMsg = "Miembro no válido."
			break
		}
		if err := s.store.RevokeMembership(ctx, session.TenantID, membershipID, session.Role, session.UserID); err != nil {
			errMsg = teamErrMsg(err)
			break
		}
		successMsg = "Acceso revocado y sesiones de ese negocio cerradas."
	case "revoke_invitation":
		invitationID := strings.TrimSpace(r.FormValue("invitation_id"))
		if !validUUID(invitationID) {
			errMsg = "Invitación no válida."
			break
		}
		if err := s.store.RevokeTeamInvitation(ctx, session.TenantID, invitationID); err != nil {
			errMsg = teamErrMsg(err)
			break
		}
		successMsg = "Invitación cancelada."
	default:
		errMsg = "Acción no válida."
	}
	if errMsg != "" {
		w.WriteHeader(http.StatusBadRequest)
		s.renderTeam(w, r, session, errMsg, "")
		return
	}
	s.renderTeam(w, r, session, "", successMsg)
}

func teamErrMsg(err error) string {
	switch {
	case errors.Is(err, store.ErrLastOwner):
		return "El último OWNER del negocio no puede eliminarse ni degradarse. Asigna otro OWNER primero."
	case errors.Is(err, store.ErrRoleNotAssignable):
		return "No tienes permiso para ese cambio de rol. Solo un OWNER puede gestionar OWNER."
	case errors.Is(err, store.ErrMembershipNotFound):
		return "Ese miembro ya no existe."
	case errors.Is(err, store.ErrInvitationNotFound):
		return "Esa invitación no existe."
	case errors.Is(err, store.ErrInvitationUsed):
		return "Esa invitación ya fue aceptada."
	case errors.Is(err, store.ErrInvitationExpired):
		return "Esa invitación venció."
	case errors.Is(err, store.ErrInvitationEmailMismatch):
		return "Esa invitación es para otro correo."
	case errors.Is(err, store.ErrInvalidInput):
		return "Revisa los datos: el rol debe ser ADMIN, CASHIER o VIEWER."
	}
	return "No pudimos completar la acción. Intenta de nuevo."
}

// --- Invitation acceptance (public link, OTP login when needed) ---

func (s *Server) resolveInvitationToken(ctx context.Context, token string) (domain.TeamInvitationContext, [32]byte, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return domain.TeamInvitationContext{}, [32]byte{}, false
	}
	hash := sha256.Sum256([]byte(token))
	invitation, found, err := s.store.ResolveTeamInvitation(ctx, hash)
	if err != nil || !found || !invitation.Invitation.Pending(s.now().UTC()) {
		return domain.TeamInvitationContext{}, [32]byte{}, false
	}
	return invitation, hash, true
}

func (s *Server) teamAcceptPage(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.URL.Query().Get("token"))
	invitation, _, found := s.resolveInvitationToken(r.Context(), token)
	if !found {
		s.renderPage(w, "Invitación", "inviteAcceptContent", pageData{Title: "Invitación", Error: "Esta invitación no es válida, ya fue usada o venció."})
		return
	}
	s.renderInviteAccept(w, r, invitation, token, "", "", "")
}

func (s *Server) renderInviteAccept(w http.ResponseWriter, r *http.Request, invitation domain.TeamInvitationContext, token, step, errMsg, successMsg string) {
	data := pageData{
		Title: "Invitación", Invitation: &invitation, InvitationToken: token,
		Email: invitation.Invitation.Email, Step: step, Error: errMsg, Success: successMsg,
	}
	if session, ok := s.currentSession(r); ok {
		data.Session = &session
		data.CSRFToken = session.CSRFToken
		if step == "" {
			if strings.EqualFold(session.Email, invitation.Invitation.Email) {
				data.Step = "confirm"
			} else {
				data.Step = "wrong_user"
			}
		}
	} else {
		data.CSRFToken = s.issuePreAuthCSRF(w)
		if step == "" {
			data.Step = "email"
		}
	}
	s.renderPage(w, "Invitación", "inviteAcceptContent", data)
}

func (s *Server) teamAcceptAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	token := strings.TrimSpace(r.FormValue("token"))
	invitation, hash, found := s.resolveInvitationToken(r.Context(), token)
	if !found {
		s.renderPage(w, "Invitación", "inviteAcceptContent", pageData{Title: "Invitación", Error: "Esta invitación no es válida, ya fue usada o venció."})
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	accept := func(ctx context.Context, email string) {
		acceptance, err := s.store.AcceptTeamInvitation(ctx, hash, email, s.now().UTC())
		if err != nil {
			s.renderInviteAccept(w, r, invitation, token, "", teamErrMsg(err), "")
			return
		}
		_ = acceptance
		http.Redirect(w, r, "/sessions", http.StatusSeeOther)
	}

	if session, ok := s.currentSession(r); ok {
		if !s.checkCSRF(w, r, session) {
			return
		}
		if !strings.EqualFold(session.Email, invitation.Invitation.Email) {
			w.WriteHeader(http.StatusForbidden)
			s.renderInviteAccept(w, r, invitation, token, "wrong_user", "Esta invitación es para otro correo. Cierra sesión e ingresa con "+invitation.Invitation.Email+".", "")
			return
		}
		if action == "accept" {
			accept(domain.WithAuditActor(r.Context(), domain.AuditActor{Type: "user", UserID: session.UserID, IP: requestIP(r)}), session.Email)
			return
		}
		s.renderInviteAccept(w, r, invitation, token, "", "", "")
		return
	}

	if !s.checkPreAuthCSRF(r) {
		w.WriteHeader(http.StatusForbidden)
		s.renderInviteAccept(w, r, invitation, token, "", "Token CSRF inválido o ausente.", "")
		return
	}
	if s.auth == nil {
		w.WriteHeader(http.StatusInternalServerError)
		s.renderInviteAccept(w, r, invitation, token, "", "No se pudo iniciar sesión.", "")
		return
	}
	switch action {
	case "request_code":
		_ = s.auth.RequestOTP(r.Context(), personauth.RequestOTPInput{Email: invitation.Invitation.Email, IP: requestIP(r)})
		s.renderInviteAccept(w, r, invitation, token, "otp", "", "Si el correo es válido, enviamos un código de 6 dígitos.")
	case "verify_code":
		code := strings.TrimSpace(r.FormValue("code"))
		result, err := s.auth.VerifyOTP(r.Context(), personauth.VerifyOTPInput{
			Email: invitation.Invitation.Email, Code: code, IP: requestIP(r), UserAgent: r.UserAgent(),
		})
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			s.renderInviteAccept(w, r, invitation, token, "otp", "Código inválido, vencido o con demasiados intentos. Solicita uno nuevo.", "")
			return
		}
		s.setSessionCookie(w, result.RawToken)
		accept(domain.WithAuditActor(r.Context(), domain.AuditActor{Type: "user", UserID: result.Session.ActiveUserID, IP: requestIP(r)}), invitation.Invitation.Email)
	default:
		s.renderInviteAccept(w, r, invitation, token, "email", "Acción no válida.", "")
	}
}

func requestBaseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); forwarded == "http" || forwarded == "https" {
		scheme = forwarded
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = strings.TrimSpace(r.URL.Host)
	}
	// The Host header is client-controlled: only allow characters that are valid
	// in a host so it can never inject headers or markup into the invitation mail.
	for _, char := range host {
		valid := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' ||
			char == '.' || char == '-' || char == ':' || char == '[' || char == ']'
		if !valid {
			return ""
		}
	}
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func (s *Server) enqueueInvitationMail(ctx context.Context, created domain.CreatedTeamInvitation, tenant domain.Tenant, baseURL string) error {
	if baseURL == "" {
		return fmt.Errorf("cannot build the invitation link without a valid host")
	}
	name := strings.TrimSpace(tenant.BusinessName)
	if name == "" {
		name = tenant.RegisteredEmail
	}
	link := strings.TrimRight(baseURL, "/") + "/team/accept?token=" + created.Token
	body := fmt.Sprintf(
		"Hola,\n\nTe invitaron a unirte a %s con el rol %s.\n\nAbre este enlace para aceptar (vence en 72 horas y se usa una sola vez):\n%s\n\nSi no esperabas esta invitación, ignora este correo.\n",
		name, created.Role, link)
	_, err := s.store.EnqueueMail(ctx, domain.MailOutboxMessage{
		TenantID: created.TenantID, ToEmail: created.Email,
		Subject: "Invitación a " + name, BodyText: body,
		DedupeKey: "team-invite:" + created.ID,
	})
	return err
}

// --- Identity API: memberships and invitations ---

type updateMembershipRequest struct {
	Role domain.Role `json:"role"`
}

type createInvitationRequest struct {
	Email string      `json:"email"`
	Role  domain.Role `json:"role"`
}

type invitationResponse struct {
	ID        string      `json:"id"`
	Email     string      `json:"email"`
	Role      domain.Role `json:"role"`
	ExpiresAt time.Time   `json:"expires_at"`
	CreatedAt time.Time   `json:"created_at"`
}

func invitationDTO(invitation domain.TeamInvitation) invitationResponse {
	return invitationResponse{
		ID: invitation.ID, Email: invitation.Email, Role: invitation.Role,
		ExpiresAt: invitation.ExpiresAt, CreatedAt: invitation.CreatedAt,
	}
}

// actorRoleForAssignment treats an unbound admin-scoped key as the bootstrap OWNER
// so the first OWNER can still be created, matching the existing API behavior.
func actorRoleForAssignment(auth tenantAuth) domain.Role {
	if auth.UserID == "" {
		return domain.RoleOwner
	}
	return auth.Role
}

func (s *Server) updateMembership(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	membershipID := r.PathValue("id")
	if !validUUID(membershipID) {
		writeError(w, http.StatusBadRequest, "invalid membership UUID")
		return
	}
	var input updateMembershipRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !input.Role.Valid() {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}
	auth, _ := authFromContext(r.Context())
	updated, err := s.store.UpdateMembershipRole(r.Context(), tenantID, membershipID, input.Role, actorRoleForAssignment(auth), auth.UserID)
	switch {
	case errors.Is(err, store.ErrMembershipNotFound):
		writeError(w, http.StatusNotFound, "membership not found")
	case errors.Is(err, store.ErrRoleNotAssignable):
		writeError(w, http.StatusForbidden, "owner role required for this change")
	case errors.Is(err, store.ErrLastOwner):
		writeError(w, http.StatusConflict, "the last OWNER cannot be demoted")
	case errors.Is(err, store.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid role")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "could not update membership")
	default:
		writeJSON(w, http.StatusOK, membershipDTO(updated))
	}
}

func (s *Server) revokeMembership(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	membershipID := r.PathValue("id")
	if !validUUID(membershipID) {
		writeError(w, http.StatusBadRequest, "invalid membership UUID")
		return
	}
	auth, _ := authFromContext(r.Context())
	err := s.store.RevokeMembership(r.Context(), tenantID, membershipID, actorRoleForAssignment(auth), auth.UserID)
	switch {
	case errors.Is(err, store.ErrMembershipNotFound):
		writeError(w, http.StatusNotFound, "membership not found")
	case errors.Is(err, store.ErrRoleNotAssignable):
		writeError(w, http.StatusForbidden, "owner role required for this change")
	case errors.Is(err, store.ErrLastOwner):
		writeError(w, http.StatusConflict, "the last OWNER cannot be removed")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "could not revoke membership")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input createInvitationRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	auth, _ := authFromContext(r.Context())
	created, err := s.store.CreateTeamInvitation(r.Context(), domain.NewTeamInvitation{
		TenantID: tenantID, Email: input.Email, Role: input.Role, InvitedByUserID: auth.UserID,
	})
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid email or role (ADMIN, CASHIER or VIEWER)")
		return
	}
	if errors.Is(err, store.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create invitation")
		return
	}
	tenant, _, _ := s.store.TenantByID(r.Context(), tenantID)
	if err := s.enqueueInvitationMail(r.Context(), created, tenant, requestBaseURL(r)); err != nil {
		_ = s.store.RevokeTeamInvitation(r.Context(), tenantID, created.ID)
		writeError(w, http.StatusServiceUnavailable, "could not send invitation email")
		return
	}
	writeJSON(w, http.StatusCreated, invitationDTO(created.TeamInvitation))
}

func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	invitations, err := s.store.ListTeamInvitations(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list invitations")
		return
	}
	items := make([]invitationResponse, 0, len(invitations))
	for _, invitation := range invitations {
		items = append(items, invitationDTO(invitation))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) revokeInvitation(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	invitationID := r.PathValue("id")
	if !validUUID(invitationID) {
		writeError(w, http.StatusBadRequest, "invalid invitation UUID")
		return
	}
	err := s.store.RevokeTeamInvitation(r.Context(), tenantID, invitationID)
	switch {
	case errors.Is(err, store.ErrInvitationNotFound):
		writeError(w, http.StatusNotFound, "invitation not found")
	case errors.Is(err, store.ErrInvitationUsed):
		writeError(w, http.StatusConflict, "invitation already accepted")
	case err != nil:
		writeError(w, http.StatusInternalServerError, "could not revoke invitation")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}
