package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	stdmail "net/mail"
	"strconv"
	"strings"
	"time"

	"pagos/internal/store"
)

const maxJSONBytes = 16 << 10

type createTenantRequest struct {
	RegisteredEmail string `json:"registered_email"`
	AccountSuffix   string `json:"account_suffix"`
	InboundDomain   string `json:"inbound_domain"`
}

type createPaymentIntentRequest struct {
	BaseAmountCents  int64 `json:"base_amount_cents"`
	ExpiresInSeconds int64 `json:"expires_in_seconds"`
}

type tenantResponse struct {
	ID              string `json:"id"`
	RegisteredEmail string `json:"registered_email"`
	AccountSuffix   string `json:"account_suffix"`
	InboundAddress  string `json:"inbound_address,omitempty"`
	APIKey          string `json:"api_key,omitempty"`
}

type paymentIntentResponse struct {
	ID                  string     `json:"id"`
	TenantID            string     `json:"tenant_id"`
	ExpectedAmountCents int64      `json:"expected_amount_cents"`
	Status              string     `json:"status"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	PaidAt              *time.Time `json:"paid_at,omitempty"`
	MatchedMessageID    string     `json:"matched_message_id,omitempty"`
}

type inboundMessageResponse struct {
	ID                     string     `json:"id"`
	TenantID               string     `json:"tenant_id"`
	Source                 string     `json:"source"`
	MessageID              string     `json:"message_id,omitempty"`
	DKIMDomain             string     `json:"dkim_domain,omitempty"`
	SignedHeaders          []string   `json:"signed_headers"`
	FromAddress            string     `json:"from_address,omitempty"`
	ToAddresses            []string   `json:"to_addresses"`
	MessageDate            *time.Time `json:"message_date,omitempty"`
	AmountCents            *int64     `json:"amount_cents,omitempty"`
	AccountSuffix          string     `json:"account_suffix,omitempty"`
	Status                 string     `json:"status"`
	Reason                 string     `json:"reason,omitempty"`
	RawMessage             []byte     `json:"raw_message,omitempty"`
	ReceivedAt             time.Time  `json:"received_at"`
	MatchedPaymentIntentID string     `json:"matched_payment_intent_id,omitempty"`
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ping(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) createTenant(w http.ResponseWriter, r *http.Request) {
	var input createTenantRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	email := strings.ToLower(strings.TrimSpace(input.RegisteredEmail))
	parsed, err := stdmail.ParseAddress(email)
	if err != nil || parsed.Address != email || !validAccountSuffix(input.AccountSuffix) || strings.TrimSpace(input.InboundDomain) == "" {
		writeError(w, http.StatusBadRequest, "invalid tenant data")
		return
	}
	created, err := s.store.CreateTenant(r.Context(), store.NewTenant{
		RegisteredEmail: email,
		AccountSuffix:   input.AccountSuffix,
		InboundDomain:   input.InboundDomain,
	})
	if errors.Is(err, store.ErrEmailExists) {
		writeError(w, http.StatusConflict, "registered email already exists")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create tenant")
		return
	}
	writeJSON(w, http.StatusCreated, tenantResponse{
		ID:              created.ID,
		RegisteredEmail: created.RegisteredEmail,
		AccountSuffix:   created.AccountSuffix,
		InboundAddress:  created.InboundAddress,
		APIKey:          created.APIKey,
	})
}

func (s *Server) createPaymentIntent(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if len(idempotencyKey) < 1 || len(idempotencyKey) > 128 {
		writeError(w, http.StatusBadRequest, "Idempotency-Key must contain between 1 and 128 bytes")
		return
	}
	var input createPaymentIntentRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if input.BaseAmountCents <= 0 || input.ExpiresInSeconds < 1 || input.ExpiresInSeconds > 7*24*60*60 {
		writeError(w, http.StatusBadRequest, "invalid amount or expiry")
		return
	}
	intent, err := s.store.CreatePaymentIntent(r.Context(), tenantID, idempotencyKey, input.BaseAmountCents, time.Duration(input.ExpiresInSeconds)*time.Second)
	if errors.Is(err, store.ErrNoUniqueAmount) || errors.Is(err, store.ErrIdempotencyConflict) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create payment intent")
		return
	}
	writeJSON(w, http.StatusCreated, paymentIntentDTO(intent))
}

func (s *Server) listPaymentIntents(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	limit, offset, ok := pageParams(w, r)
	if !ok {
		return
	}
	intents, err := s.store.ListPaymentIntents(r.Context(), tenantID, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list payment intents")
		return
	}
	items := make([]paymentIntentResponse, 0, len(intents))
	for _, intent := range intents {
		items = append(items, paymentIntentDTO(intent))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) getPaymentIntent(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	intent, found, err := s.store.GetPaymentIntent(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read payment intent")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "payment intent not found")
		return
	}
	writeJSON(w, http.StatusOK, paymentIntentDTO(intent))
}

func (s *Server) listInboundMessages(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	limit, offset, ok := pageParams(w, r)
	if !ok {
		return
	}
	status := r.URL.Query().Get("status")
	if status != "" && status != "MATCHED" && status != "UNMATCHED" && status != "REVIEW" {
		writeError(w, http.StatusBadRequest, "invalid status")
		return
	}
	messages, err := s.store.ListInboundMessages(r.Context(), tenantID, status, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list inbound messages")
		return
	}
	items := make([]inboundMessageResponse, 0, len(messages))
	for _, message := range messages {
		message.RawMessage = nil
		items = append(items, inboundMessageDTO(message))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) getInboundMessage(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	message, found, err := s.store.GetInboundMessage(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read inbound message")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "inbound message not found")
		return
	}
	writeJSON(w, http.StatusOK, inboundMessageDTO(message))
}

func (s *Server) gmailConfirmation(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	code, found, err := s.store.LatestGmailConfirmation(r.Context(), tenantID, time.Now())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read Gmail confirmation")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "Gmail confirmation not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"code": code})
}

func requireTenant(w http.ResponseWriter, r *http.Request) (string, bool) {
	tenantID, ok := tenantFromContext(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized")
	}
	return tenantID, ok
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBytes)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("body must contain exactly one JSON value")
	}
	return nil
}

func pageParams(w http.ResponseWriter, r *http.Request) (int, int, bool) {
	limit, err := queryInt(r, "limit", 50)
	if err != nil || limit < 1 || limit > 100 {
		writeError(w, http.StatusBadRequest, "limit must be between 1 and 100")
		return 0, 0, false
	}
	offset, err := queryInt(r, "offset", 0)
	if err != nil || offset < 0 {
		writeError(w, http.StatusBadRequest, "offset must be non-negative")
		return 0, 0, false
	}
	return limit, offset, true
}

func queryInt(r *http.Request, name string, fallback int) (int, error) {
	value := r.URL.Query().Get(name)
	if value == "" {
		return fallback, nil
	}
	return strconv.Atoi(value)
}

func validAccountSuffix(value string) bool {
	if len(value) != 4 {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func paymentIntentDTO(intent store.PaymentIntent) paymentIntentResponse {
	return paymentIntentResponse{
		ID:                  intent.ID,
		TenantID:            intent.TenantID,
		ExpectedAmountCents: intent.ExpectedAmountCents,
		Status:              intent.Status,
		CreatedAt:           intent.CreatedAt,
		ExpiresAt:           intent.ExpiresAt,
		PaidAt:              intent.PaidAt,
		MatchedMessageID:    intent.MatchedMessageID,
	}
}

func inboundMessageDTO(message store.InboundMessage) inboundMessageResponse {
	return inboundMessageResponse{
		ID:                     message.ID,
		TenantID:               message.TenantID,
		Source:                 message.Source,
		MessageID:              message.MessageID,
		DKIMDomain:             message.DKIMDomain,
		SignedHeaders:          message.SignedHeaders,
		FromAddress:            message.FromAddress,
		ToAddresses:            message.ToAddresses,
		MessageDate:            message.MessageDate,
		AmountCents:            message.AmountCents,
		AccountSuffix:          message.AccountSuffix,
		Status:                 message.Status,
		Reason:                 message.Reason,
		RawMessage:             message.RawMessage,
		ReceivedAt:             message.ReceivedAt,
		MatchedPaymentIntentID: message.MatchedPaymentIntentID,
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
