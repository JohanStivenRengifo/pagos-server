package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

type updateTenantLifecycleRequest struct {
	Status               *domain.TenantStatus `json:"status"`
	Plan                 *string              `json:"plan"`
	APIRateLimit         *int                 `json:"api_rate_limit"`
	APIRateWindowSeconds *int64               `json:"api_rate_window_seconds"`
	RawRetentionSeconds  *int64               `json:"raw_retention_seconds"`
}

type rotateInboundAddressRequest struct {
	OverlapSeconds int64 `json:"overlap_seconds"`
}

type tenantAccountResponse struct {
	ID         string     `json:"id"`
	Bank       string     `json:"bank"`
	Last4      string     `json:"last4"`
	Key        string     `json:"key"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verified_at,omitempty"`
}

type verificationChallengeResponse struct {
	ID          string    `json:"id"`
	AccountID   string    `json:"account_id"`
	AmountCents int64     `json:"amount_cents"`
	ExpiresAt   time.Time `json:"expires_at"`
}

func (s *Server) updateTenantLifecycle(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	if !validUUID(tenantID) {
		writeError(w, http.StatusBadRequest, "invalid tenant UUID")
		return
	}
	var input updateTenantLifecycleRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	tenant, err := s.store.UpdateTenantLifecycle(r.Context(), tenantID, domain.TenantLifecycleUpdate{
		Status: input.Status, Plan: input.Plan, APIRateLimit: input.APIRateLimit,
		APIRateWindowSeconds: input.APIRateWindowSeconds, RawRetentionSeconds: input.RawRetentionSeconds,
	})
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid tenant lifecycle or quota")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update tenant")
		return
	}
	writeJSON(w, http.StatusOK, tenantDTO(tenant))
}

func (s *Server) rotateInboundAddress(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	if !validUUID(tenantID) {
		writeError(w, http.StatusBadRequest, "invalid tenant UUID")
		return
	}
	var input rotateInboundAddressRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	address, err := s.store.RotateInboundAddress(r.Context(), tenantID, input.OverlapSeconds)
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid overlap")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not rotate inbound address")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"inbound_address": address, "overlap_seconds": input.OverlapSeconds})
}

func (s *Server) listTenantAccounts(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	accounts, err := s.store.ListTenantAccounts(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list accounts")
		return
	}
	items := make([]tenantAccountResponse, 0, len(accounts))
	for _, account := range accounts {
		items = append(items, tenantAccountResponse{
			ID: account.ID, Bank: account.Bank, Last4: account.Last4, Key: account.Key,
			Verified: account.Verified, VerifiedAt: account.VerifiedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) createVerificationChallenge(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	accountID := r.PathValue("id")
	if !validUUID(accountID) {
		writeError(w, http.StatusBadRequest, "invalid account UUID")
		return
	}
	challenge, err := s.store.CreateAccountVerificationChallenge(r.Context(), tenantID, accountID, s.verificationMinCents, s.verificationMaxCents)
	if errors.Is(err, store.ErrTenantAccountNotFound) {
		writeError(w, http.StatusNotFound, "account not found")
		return
	}
	if errors.Is(err, store.ErrAccountAlreadyVerified) || errors.Is(err, store.ErrVerificationChallengeExists) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, store.ErrTenantSuspended) {
		writeError(w, http.StatusForbidden, "tenant is suspended")
		return
	}
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusInternalServerError, "verification amount range is invalid")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create verification challenge")
		return
	}
	writeJSON(w, http.StatusCreated, verificationChallengeResponse{
		ID: challenge.ID, AccountID: challenge.AccountID, AmountCents: challenge.AmountCents, ExpiresAt: challenge.ExpiresAt,
	})
}

func tenantDTO(tenant domain.Tenant) tenantResponse {
	return tenantResponse{
		ID: tenant.ID, Status: tenant.Status, RegisteredEmail: tenant.RegisteredEmail,
		AccountSuffix: tenant.AccountSuffix, Plan: tenant.Plan, APIRateLimit: tenant.APIRateLimit,
		APIRateWindowSeconds:   tenant.APIRateWindowSeconds,
		RawRetentionSeconds:    int64(tenant.RawRetention / time.Second),
		ParsedRetentionSeconds: int64(tenant.ParsedRetention / time.Second),
		OutlookWarning:         strings.EqualFold(tenant.EmailProvider, "OUTLOOK"),
	}
}
