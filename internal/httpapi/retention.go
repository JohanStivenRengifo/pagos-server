package httpapi

import (
	"errors"
	"net/http"

	"pagos/internal/store"
)

func (s *Server) deletePayer(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	payerID := r.PathValue("payer_id")
	if !validPayerID(payerID) {
		writeError(w, http.StatusBadRequest, "invalid payer ID")
		return
	}
	result, err := s.store.DeletePayerData(r.Context(), tenantID, payerID)
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid payer ID")
		return
	}
	if errors.Is(err, store.ErrTenantSuspended) {
		writeError(w, http.StatusForbidden, "tenant is suspended")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not delete payer data")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "deleted", "deleted_messages": result.DeletedMessages, "raw_bytes": result.RawBytes,
	})
}

func validPayerID(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
