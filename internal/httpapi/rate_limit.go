package httpapi

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"pagos/internal/domain"
)

func (s *Server) consumeTenantRateLimit(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	tenant, ok := r.Context().Value(tenantContextKey).(domain.Tenant)
	if !ok || tenant.ID == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	now := s.now().UTC()
	decision, err := s.store.ConsumeAPIRateLimit(
		r.Context(), tenant.ID, tenant.APIRateLimit,
		time.Duration(tenant.APIRateWindowSeconds)*time.Second, now,
	)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "rate limiter temporarily unavailable")
		return
	}
	resetSeconds := int64(math.Ceil(decision.ResetAt.Sub(now).Seconds()))
	if resetSeconds < 1 {
		resetSeconds = 1
	}
	w.Header().Set("RateLimit-Limit", strconv.Itoa(decision.Limit))
	w.Header().Set("RateLimit-Remaining", strconv.Itoa(decision.Remaining))
	w.Header().Set("RateLimit-Reset", strconv.FormatInt(resetSeconds, 10))
	if !decision.Allowed {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	next(w, r)
}
