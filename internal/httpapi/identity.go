package httpapi

import (
	"errors"
	"net/http"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

type createAPIKeyRequest struct {
	Name            string         `json:"name"`
	Scopes          []domain.Scope `json:"scopes"`
	CreatedByUserID string         `json:"created_by_user_id"`
}

type createUserRequest struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
}

type createMembershipRequest struct {
	UserID string      `json:"user_id"`
	Role   domain.Role `json:"role"`
}

type apiKeyResponse struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Prefix          string         `json:"prefix"`
	Scopes          []domain.Scope `json:"scopes"`
	CreatedByUserID string         `json:"created_by_user_id,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	LastUsedAt      *time.Time     `json:"last_used_at,omitempty"`
	RevokedAt       *time.Time     `json:"revoked_at,omitempty"`
	Secret          string         `json:"secret,omitempty"`
}

type userResponse struct {
	ID          string    `json:"id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	CreatedAt   time.Time `json:"created_at"`
}

type membershipResponse struct {
	ID        string      `json:"id"`
	UserID    string      `json:"user_id"`
	Role      domain.Role `json:"role"`
	CreatedAt time.Time   `json:"created_at"`
}

type auditResponse struct {
	ID          string         `json:"id"`
	ActorUserID string         `json:"actor_user_id,omitempty"`
	ActorKeyID  string         `json:"actor_key_id,omitempty"`
	ActorType   string         `json:"actor_type"`
	Action      string         `json:"action"`
	TargetType  string         `json:"target_type"`
	TargetID    string         `json:"target_id"`
	IP          string         `json:"ip,omitempty"`
	Diff        map[string]any `json:"diff"`
	CreatedAt   time.Time      `json:"created_at"`
}

func (s *Server) listAPIKeys(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	keys, err := s.store.ListAPIKeys(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list API keys")
		return
	}
	items := make([]apiKeyResponse, 0, len(keys))
	for _, key := range keys {
		items = append(items, apiKeyDTO(key, ""))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createAPIKey(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input createAPIKeyRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validScopes(input.Scopes) {
		writeError(w, http.StatusBadRequest, "invalid scopes")
		return
	}
	if input.CreatedByUserID != "" && !validUUID(input.CreatedByUserID) {
		writeError(w, http.StatusBadRequest, "invalid user UUID")
		return
	}
	auth, _ := authFromContext(r.Context())
	createdBy := input.CreatedByUserID
	if createdBy == "" {
		createdBy = auth.UserID
	}
	created, err := s.store.CreateAPIKey(r.Context(), domain.NewAPIKey{
		TenantID: tenantID, Name: input.Name, Scopes: input.Scopes, CreatedByUserID: createdBy,
	})
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid API key data")
		return
	}
	if errors.Is(err, store.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create API key")
		return
	}
	writeJSON(w, http.StatusCreated, apiKeyDTO(created.APIKey, created.Secret))
}

func (s *Server) rotateAPIKey(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	keyID := r.PathValue("id")
	if !validUUID(keyID) {
		writeError(w, http.StatusBadRequest, "invalid API key UUID")
		return
	}
	created, err := s.store.RotateAPIKey(r.Context(), tenantID, keyID)
	if errors.Is(err, store.ErrAPIKeyNotFound) {
		writeError(w, http.StatusNotFound, "API key not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not rotate API key")
		return
	}
	writeJSON(w, http.StatusCreated, apiKeyDTO(created.APIKey, created.Secret))
}

func (s *Server) revokeAPIKey(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	keyID := r.PathValue("id")
	if !validUUID(keyID) {
		writeError(w, http.StatusBadRequest, "invalid API key UUID")
		return
	}
	err := s.store.RevokeAPIKey(r.Context(), tenantID, keyID)
	if errors.Is(err, store.ErrAPIKeyNotFound) {
		writeError(w, http.StatusNotFound, "API key not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not revoke API key")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input createUserRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	user, err := s.store.CreateUser(r.Context(), domain.NewUser{
		TenantID: tenantID, Email: input.Email, DisplayName: input.DisplayName,
	})
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid user data")
		return
	}
	if errors.Is(err, store.ErrUserExists) {
		writeError(w, http.StatusConflict, "user already exists")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create user")
		return
	}
	writeJSON(w, http.StatusCreated, userDTO(user))
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	users, err := s.store.ListUsers(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list users")
		return
	}
	items := make([]userResponse, 0, len(users))
	for _, user := range users {
		items = append(items, userDTO(user))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createMembership(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input createMembershipRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validUUID(input.UserID) || !input.Role.Valid() {
		writeError(w, http.StatusBadRequest, "invalid user or role")
		return
	}
	auth, _ := authFromContext(r.Context())
	if !domain.CanAssignRole(actorRoleForAssignment(auth), input.Role) {
		writeError(w, http.StatusForbidden, "owner role required to assign OWNER")
		return
	}
	membership, err := s.store.CreateMembership(r.Context(), domain.NewMembership{
		TenantID: tenantID, UserID: input.UserID, Role: input.Role,
	})
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid role")
		return
	}
	if errors.Is(err, store.ErrUserNotFound) {
		writeError(w, http.StatusNotFound, "user not found")
		return
	}
	if errors.Is(err, store.ErrMembershipExists) {
		writeError(w, http.StatusConflict, "membership already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create membership")
		return
	}
	writeJSON(w, http.StatusCreated, membershipDTO(membership))
}

func (s *Server) listMemberships(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	memberships, err := s.store.ListMemberships(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list memberships")
		return
	}
	items := make([]membershipResponse, 0, len(memberships))
	for _, membership := range memberships {
		items = append(items, membershipDTO(membership))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	limit, offset, ok := pageParams(w, r)
	if !ok {
		return
	}
	entries, err := s.store.ListAudit(r.Context(), tenantID, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list audit entries")
		return
	}
	items := make([]auditResponse, 0, len(entries))
	for _, entry := range entries {
		items = append(items, auditResponse{
			ID: entry.ID, ActorUserID: entry.ActorUserID, ActorKeyID: entry.ActorKeyID,
			ActorType: entry.ActorType, Action: entry.Action, TargetType: entry.TargetType,
			TargetID: entry.TargetID, IP: entry.IP, Diff: entry.Diff, CreatedAt: entry.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func validScopes(scopes []domain.Scope) bool {
	if len(scopes) == 0 {
		return false
	}
	seen := make(map[domain.Scope]bool, len(scopes))
	for _, scope := range scopes {
		if !scope.Valid() || seen[scope] {
			return false
		}
		seen[scope] = true
	}
	return true
}

func apiKeyDTO(key domain.APIKey, secret string) apiKeyResponse {
	return apiKeyResponse{
		ID: key.ID, Name: key.Name, Prefix: key.Prefix, Scopes: key.Scopes,
		CreatedByUserID: key.CreatedByUserID, CreatedAt: key.CreatedAt,
		LastUsedAt: key.LastUsedAt, RevokedAt: key.RevokedAt, Secret: secret,
	}
}

func userDTO(user domain.User) userResponse {
	return userResponse{ID: user.ID, Email: user.Email, DisplayName: user.DisplayName, CreatedAt: user.CreatedAt}
}

func membershipDTO(membership domain.Membership) membershipResponse {
	return membershipResponse{ID: membership.ID, UserID: membership.UserID, Role: membership.Role, CreatedAt: membership.CreatedAt}
}
