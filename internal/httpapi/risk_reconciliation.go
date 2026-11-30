package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

type riskPolicyRequest struct {
	ReviewThreshold       int                       `json:"review_threshold"`
	NotFoundCount         int                       `json:"not_found_count"`
	VelocityCount         int                       `json:"velocity_count"`
	VelocityWindowSeconds int64                     `json:"velocity_window_seconds"`
	Weights               map[domain.RiskRuleID]int `json:"weights"`
}

type riskPolicyResponse struct {
	ReviewThreshold       int                       `json:"review_threshold"`
	NotFoundCount         int                       `json:"not_found_count"`
	VelocityCount         int                       `json:"velocity_count"`
	VelocityWindowSeconds int64                     `json:"velocity_window_seconds"`
	Weights               map[domain.RiskRuleID]int `json:"weights"`
}

type reconcilePaymentIntentRequest struct {
	InboundMessageID string `json:"inbound_message_id"`
	Reason           string `json:"reason"`
}

func (s *Server) getRiskPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	policy, err := s.store.GetRiskPolicy(r.Context(), tenantID)
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load risk policy")
		return
	}
	writeJSON(w, http.StatusOK, riskPolicyDTO(policy))
}

func (s *Server) updateRiskPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input riskPolicyRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if input.VelocityWindowSeconds < 1 || input.VelocityWindowSeconds > 86400 {
		writeError(w, http.StatusBadRequest, "invalid risk policy")
		return
	}
	policy := domain.RiskPolicy{
		ReviewThreshold: input.ReviewThreshold,
		NotFoundCount:   input.NotFoundCount,
		VelocityCount:   input.VelocityCount,
		VelocityWindow:  time.Duration(input.VelocityWindowSeconds) * time.Second,
		Weights:         input.Weights,
	}
	if !policy.Valid() {
		writeError(w, http.StatusBadRequest, "invalid risk policy")
		return
	}
	updated, err := s.store.UpdateRiskPolicy(r.Context(), tenantID, policy)
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid risk policy")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if errors.Is(err, store.ErrTenantSuspended) {
		writeError(w, http.StatusForbidden, "tenant is suspended")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update risk policy")
		return
	}
	writeJSON(w, http.StatusOK, riskPolicyDTO(updated))
}

func (s *Server) reconcilePaymentIntent(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	intentID := r.PathValue("id")
	if !validUUID(intentID) {
		writeError(w, http.StatusBadRequest, "invalid payment intent UUID")
		return
	}
	var input reconcilePaymentIntentRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	reason := strings.TrimSpace(input.Reason)
	if !validUUID(input.InboundMessageID) || reason == "" || len(reason) > 500 {
		writeError(w, http.StatusBadRequest, "invalid reconciliation data")
		return
	}
	result, err := s.store.ReconcilePaymentIntent(r.Context(), tenantID, intentID, input.InboundMessageID, reason)
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid reconciliation data")
		return
	}
	if errors.Is(err, store.ErrPaymentIntentNotFound) || errors.Is(err, store.ErrInboundMessageNotFound) {
		writeError(w, http.StatusNotFound, "payment intent or inbound message not found")
		return
	}
	if errors.Is(err, store.ErrPaymentIntentNotPending) || errors.Is(err, store.ErrTransferNotReconcilable) {
		writeError(w, http.StatusConflict, "payment intent or transfer cannot be reconciled")
		return
	}
	if errors.Is(err, store.ErrTenantSuspended) {
		writeError(w, http.StatusForbidden, "tenant is suspended")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not reconcile payment intent")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func riskPolicyDTO(policy domain.RiskPolicy) riskPolicyResponse {
	return riskPolicyResponse{
		ReviewThreshold:       policy.ReviewThreshold,
		NotFoundCount:         policy.NotFoundCount,
		VelocityCount:         policy.VelocityCount,
		VelocityWindowSeconds: int64(policy.VelocityWindow / time.Second),
		Weights:               policy.Weights,
	}
}
