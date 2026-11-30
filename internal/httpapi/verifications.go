package httpapi

import (
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"pagos/internal/domain"
	"pagos/internal/receipt"
	"pagos/internal/store"
)

const (
	maxReceiptImageBytes     = 3 << 20
	maxReceiptEncodedBytes   = (maxReceiptImageBytes + 2) / 3 * 4
	maxVerificationJSONBytes = maxReceiptEncodedBytes + 16<<10
)

type createVerificationRequest struct {
	PaymentIntentID    string    `json:"payment_intent_id"`
	AmountCents        int64     `json:"amount_cents"`
	PayerName          string    `json:"payer_name"`
	TransferAt         time.Time `json:"transfer_at"`
	ReceiptImageBase64 string    `json:"receipt_image_base64"`
}

type verificationResponse struct {
	ID                string                             `json:"id"`
	PaymentIntentID   string                             `json:"payment_intent_id"`
	Status            domain.VerificationStatus          `json:"status"`
	MatchedTransferID string                             `json:"matched_transfer_id,omitempty"`
	MismatchFields    []domain.VerificationMismatchField `json:"mismatch_fields"`
	ReviewRequired    bool                               `json:"review_required"`
	Reason            string                             `json:"reason,omitempty"`
	Risk              *domain.RiskAssessment             `json:"risk,omitempty"`
	Suggestion        *domain.ReconciliationSuggestion   `json:"suggestion,omitempty"`
	CreatedAt         time.Time                          `json:"created_at"`
}

func (s *Server) createVerification(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input createVerificationRequest
	if err := decodeJSONWithLimit(w, r, &input, maxVerificationJSONBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if !validUUID(input.PaymentIntentID) || input.AmountCents <= 0 || len(input.PayerName) > 200 ||
		domain.NormalizePayerName(input.PayerName) == "" || input.TransferAt.IsZero() {
		writeError(w, http.StatusBadRequest, "invalid verification data")
		return
	}

	request := domain.VerificationRequest{
		PaymentIntentID: input.PaymentIntentID,
		AmountCents:     input.AmountCents,
		PayerName:       input.PayerName,
		TransferAt:      input.TransferAt,
	}
	if input.ReceiptImageBase64 != "" {
		if len(input.ReceiptImageBase64) > maxReceiptEncodedBytes {
			writeError(w, http.StatusBadRequest, "receipt image is too large")
			return
		}
		encoded, err := base64.StdEncoding.DecodeString(input.ReceiptImageBase64)
		if err != nil || len(encoded) > maxReceiptImageBytes {
			writeError(w, http.StatusBadRequest, "invalid receipt image")
			return
		}
		hashes, err := receipt.HashReceipt(encoded)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid receipt image")
			return
		}
		request.Receipt = &hashes
	}

	result, err := s.store.CreateVerification(r.Context(), tenantID, request, domain.VerificationPolicy{
		TransferWindow: s.verificationWindow, ReceiptDistanceThreshold: defaultReceiptDistanceThreshold,
	})
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid verification data")
		return
	}
	if errors.Is(err, store.ErrPaymentIntentNotFound) {
		writeError(w, http.StatusNotFound, "payment intent not found")
		return
	}
	if errors.Is(err, store.ErrTenantSuspended) {
		writeError(w, http.StatusForbidden, "tenant is suspended")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create verification")
		return
	}
	writeJSON(w, http.StatusCreated, verificationDTO(result))
}

func verificationDTO(result domain.VerificationResult) verificationResponse {
	fields := result.MismatchFields
	if fields == nil {
		fields = []domain.VerificationMismatchField{}
	}
	return verificationResponse{
		ID: result.ID, PaymentIntentID: result.PaymentIntentID, Status: result.Status,
		MatchedTransferID: result.MatchedTransferID, MismatchFields: fields,
		ReviewRequired: result.ReviewRequired, Reason: result.Reason, Risk: result.Risk,
		Suggestion: result.Suggestion, CreatedAt: result.CreatedAt,
	}
}
