package httpapi

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"strings"

	"pagos/internal/domain"
)

type contextKey string

const (
	tenantContextKey contextKey = "tenant"
	authContextKey   contextKey = "auth"
)

type tenantAuth struct {
	Scopes []domain.Scope
	UserID string
	Role   domain.Role
}

func (s *Server) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		actor := domain.AuditActor{Type: "admin_token", IP: clientIP(r)}
		next(w, r.WithContext(domain.WithAuditActor(r.Context(), actor)))
	}
}

func (s *Server) tenantAuthenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		resolved, ok, err := s.store.ResolveAPIKey(r.Context(), token)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
			return
		}
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if resolved.Tenant.Status != domain.TenantActive {
			writeError(w, http.StatusForbidden, "tenant is suspended")
			return
		}
		auth := tenantAuth{
			Scopes: resolved.Scopes, UserID: resolved.UserID, Role: resolved.Role,
		}
		ctx := context.WithValue(r.Context(), tenantContextKey, resolved.Tenant)
		ctx = context.WithValue(ctx, authContextKey, auth)
		ctx = domain.WithAuditActor(ctx, domain.AuditActor{
			Type: "api_key", UserID: resolved.UserID, KeyID: resolved.KeyID, IP: clientIP(r),
		})
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) tenantScope(scope domain.Scope, next http.HandlerFunc) http.HandlerFunc {
	return s.tenantAuthenticated(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := r.Context().Value(authContextKey).(tenantAuth)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !domain.HasScope(auth.Scopes, scope) {
			writeError(w, http.StatusForbidden, "insufficient scope")
			return
		}
		s.consumeTenantRateLimit(w, r, next)
	})
}

func (s *Server) tenantAdminOnly(next http.HandlerFunc) http.HandlerFunc {
	return s.tenantAuthenticated(func(w http.ResponseWriter, r *http.Request) {
		auth, ok := r.Context().Value(authContextKey).(tenantAuth)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !domain.HasScope(auth.Scopes, domain.ScopeAdmin) {
			writeError(w, http.StatusForbidden, "insufficient scope")
			return
		}
		if auth.UserID != "" && auth.Role != domain.RoleOwner && auth.Role != domain.RoleAdmin {
			writeError(w, http.StatusForbidden, "owner or admin role required")
			return
		}
		s.consumeTenantRateLimit(w, r, next)
	})
}

func authFromContext(ctx context.Context) (tenantAuth, bool) {
	auth, ok := ctx.Value(authContextKey).(tenantAuth)
	return auth, ok
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = strings.Trim(r.RemoteAddr, "[]")
	}
	if net.ParseIP(host) == nil {
		return ""
	}
	return host
}

func bearerToken(r *http.Request) string {
	header := r.Header.Get("Authorization")
	scheme, token, found := strings.Cut(header, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func tenantFromContext(ctx context.Context) (string, bool) {
	tenant, ok := ctx.Value(tenantContextKey).(domain.Tenant)
	if !ok {
		return "", false
	}
	return tenant.ID, tenant.ID != ""
}
