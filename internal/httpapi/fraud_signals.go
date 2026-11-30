package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

const maxFraudSignalJSONBytes = 16 << 10

type fraudSignalTermsRequest struct {
	TermsVersion string `json:"terms_version"`
}

type fraudSignalReasonRequest struct {
	Reason string `json:"reason"`
}

type fraudSignalIdentifierRequest struct {
	Kind       domain.FraudSignalKind `json:"kind"`
	Identifier string                 `json:"identifier"`
}

type reportFraudSignalRequest struct {
	VerificationRequestID string                 `json:"verification_request_id"`
	Kind                  domain.FraudSignalKind `json:"kind"`
	Identifier            string                 `json:"identifier"`
}

type fraudSignalConsentResponse struct {
	Accepted     bool       `json:"accepted"`
	TermsVersion string     `json:"terms_version"`
	AcceptedAt   *time.Time `json:"accepted_at,omitempty"`
	WithdrawnAt  *time.Time `json:"withdrawn_at,omitempty"`
}

type fraudSignalStatusResponse struct {
	Enabled      bool                       `json:"enabled"`
	TermsVersion string                     `json:"terms_version"`
	Consent      fraudSignalConsentResponse `json:"consent"`
}

type fraudSignalLookupResponse struct {
	Visible bool                       `json:"visible"`
	Signal  *domain.FraudSignalSummary `json:"signal,omitempty"`
}

func (s *Server) getFraudSignalStatus(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	status, err := s.store.GetFraudSignalStatus(r.Context(), tenantID)
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not load fraud signal status")
		return
	}
	writeJSON(w, http.StatusOK, fraudSignalStatusResponse{
		Enabled: status.Enabled, TermsVersion: status.TermsVersion, Consent: fraudSignalConsentDTO(status.Consent),
	})
}

func (s *Server) acceptFraudSignalTerms(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input fraudSignalTermsRequest
	if err := decodeJSONWithLimit(w, r, &input, maxFraudSignalJSONBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	termsVersion := strings.TrimSpace(input.TermsVersion)
	if termsVersion == "" || len(termsVersion) > 80 {
		writeError(w, http.StatusBadRequest, "invalid fraud signal terms version")
		return
	}
	consent, err := s.store.AcceptFraudSignalTerms(r.Context(), tenantID, termsVersion)
	if err != nil {
		writeFraudSignalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, fraudSignalConsentDTO(consent))
}

func (s *Server) withdrawFraudSignalConsent(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	reason, ok := decodeFraudSignalReason(w, r)
	if !ok {
		return
	}
	if err := s.store.WithdrawFraudSignalConsent(r.Context(), tenantID, reason); err != nil {
		writeFraudSignalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) reportFraudSignal(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input reportFraudSignalRequest
	if err := decodeJSONWithLimit(w, r, &input, maxFraudSignalJSONBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validUUID(input.VerificationRequestID) {
		writeError(w, http.StatusBadRequest, "invalid verification request UUID")
		return
	}
	if _, err := domain.CanonicalFraudSignalIdentifier(input.Kind, input.Identifier); err != nil {
		writeError(w, http.StatusBadRequest, "invalid fraud signal identifier")
		return
	}
	report, err := s.store.ReportFraudSignal(r.Context(), tenantID, domain.FraudSignalReport{
		VerificationRequestID: input.VerificationRequestID, Kind: input.Kind, Identifier: input.Identifier,
	})
	if err != nil {
		writeFraudSignalError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, report)
}

func (s *Server) lookupFraudSignal(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input fraudSignalIdentifierRequest
	if err := decodeJSONWithLimit(w, r, &input, maxFraudSignalJSONBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if _, err := domain.CanonicalFraudSignalIdentifier(input.Kind, input.Identifier); err != nil {
		writeError(w, http.StatusBadRequest, "invalid fraud signal identifier")
		return
	}
	summary, err := s.store.LookupFraudSignal(r.Context(), tenantID, input.Kind, input.Identifier, s.now())
	if err != nil {
		writeFraudSignalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, fraudSignalLookupResponse{Visible: summary != nil, Signal: summary})
}

func (s *Server) disputeFraudSignal(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	signalID := r.PathValue("id")
	if !validUUID(signalID) {
		writeError(w, http.StatusBadRequest, "invalid fraud signal UUID")
		return
	}
	reason, ok := decodeFraudSignalReason(w, r)
	if !ok {
		return
	}
	report, err := s.store.DisputeFraudSignal(r.Context(), tenantID, signalID, reason)
	if err != nil {
		writeFraudSignalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) withdrawFraudSignal(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	signalID := r.PathValue("id")
	if !validUUID(signalID) {
		writeError(w, http.StatusBadRequest, "invalid fraud signal UUID")
		return
	}
	reason, ok := decodeFraudSignalReason(w, r)
	if !ok {
		return
	}
	report, err := s.store.WithdrawFraudSignal(r.Context(), tenantID, signalID, reason)
	if err != nil {
		writeFraudSignalError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func decodeFraudSignalReason(w http.ResponseWriter, r *http.Request) (string, bool) {
	var input fraudSignalReasonRequest
	if err := decodeJSONWithLimit(w, r, &input, maxFraudSignalJSONBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return "", false
	}
	reason := strings.TrimSpace(input.Reason)
	if reason == "" || len(reason) > 500 {
		writeError(w, http.StatusBadRequest, "invalid fraud signal reason")
		return "", false
	}
	return reason, true
}

func fraudSignalConsentDTO(consent domain.FraudSignalConsent) fraudSignalConsentResponse {
	response := fraudSignalConsentResponse{Accepted: consent.Accepted, TermsVersion: consent.TermsVersion}
	if !consent.AcceptedAt.IsZero() {
		acceptedAt := consent.AcceptedAt.UTC()
		response.AcceptedAt = &acceptedAt
	}
	if consent.WithdrawnAt != nil {
		withdrawnAt := consent.WithdrawnAt.UTC()
		response.WithdrawnAt = &withdrawnAt
	}
	return response
}

func writeFraudSignalError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "invalid fraud signal data")
	case errors.Is(err, store.ErrTenantNotFound), errors.Is(err, store.ErrFraudSignalNotFound),
		errors.Is(err, store.ErrFraudSignalVerificationNotFound), errors.Is(err, store.ErrFraudSignalReceiptNotFound):
		writeError(w, http.StatusNotFound, "fraud signal resource not found")
	case errors.Is(err, store.ErrFraudSignalDisabled):
		writeError(w, http.StatusForbidden, "fraud signal network is disabled")
	case errors.Is(err, store.ErrFraudSignalConsentRequired):
		writeError(w, http.StatusForbidden, "fraud signal consent is required")
	case errors.Is(err, store.ErrFraudSignalTermsMismatch):
		writeError(w, http.StatusConflict, "fraud signal terms version does not match")
	case errors.Is(err, store.ErrFraudSignalNotActive):
		writeError(w, http.StatusConflict, "fraud signal is not active")
	case errors.Is(err, store.ErrTenantSuspended):
		writeError(w, http.StatusForbidden, "tenant is suspended")
	default:
		writeError(w, http.StatusInternalServerError, "could not complete fraud signal operation")
	}
}
