package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	stdmail "net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

const maxJSONBytes = 16 << 10

var uuidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type createTenantRequest struct {
	RegisteredEmail    string `json:"registered_email"`
	AccountSuffix      string `json:"account_suffix"`
	AccountKey         string `json:"account_key"`
	InboundDomain      string `json:"inbound_domain"`
	IntentTTLSeconds   int64  `json:"intent_ttl_seconds"`
	GraceWindowSeconds *int64 `json:"grace_window_seconds"`
	EmailProvider      string `json:"email_provider"`
}

type updateTenantAccountRequest struct {
	Bank       string `json:"bank"`
	AcctLast4  string `json:"acct_last4"`
	AccountKey string `json:"account_key"`
}

type updateMailPolicyRequest struct {
	Policies []domain.MailSenderPolicy `json:"policies"`
}

type createPaymentIntentRequest struct {
	BaseAmountCents  int64  `json:"base_amount_cents"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
	Concept          string `json:"concept"`
	CustomerName     string `json:"customer_name"`
	CustomerPhone    string `json:"customer_phone"`
}

type tenantResponse struct {
	ID                     string              `json:"id"`
	Status                 domain.TenantStatus `json:"status"`
	RegisteredEmail        string              `json:"registered_email"`
	AccountSuffix          string              `json:"account_suffix"`
	Plan                   string              `json:"plan"`
	APIRateLimit           int                 `json:"api_rate_limit"`
	APIRateWindowSeconds   int64               `json:"api_rate_window_seconds"`
	RawRetentionSeconds    int64               `json:"raw_retention_seconds,omitempty"`
	ParsedRetentionSeconds int64               `json:"parsed_retention_seconds,omitempty"`
	InboundAddress         string              `json:"inbound_address,omitempty"`
	APIKey                 string              `json:"api_key,omitempty"`
	OutlookWarning         bool                `json:"outlook_warning"`
}

type paymentIntentResponse struct {
	ID                  string     `json:"id"`
	TenantID            string     `json:"tenant_id"`
	ExpectedAmountCents int64      `json:"expected_amount_cents"`
	Status              string     `json:"status"`
	CreatedAt           time.Time  `json:"created_at"`
	ExpiresAt           time.Time  `json:"expires_at"`
	GraceUntil          time.Time  `json:"grace_until"`
	PaidAt              *time.Time `json:"paid_at,omitempty"`
	MatchedMessageID    string     `json:"matched_message_id,omitempty"`
	ReviewRequired      bool       `json:"review_required"`
	ReviewReason        string     `json:"review_reason,omitempty"`
	Concept             string     `json:"concept,omitempty"`
	CustomerName        string     `json:"customer_name,omitempty"`
	CustomerPhone       string     `json:"customer_phone,omitempty"`
	PublicToken         string     `json:"public_token,omitempty"`
	PublicURL           string     `json:"public_url,omitempty"`
	PaymentURL          string     `json:"payment_url,omitempty"`
	URL                 string     `json:"url,omitempty"`
	Token               string     `json:"token,omitempty"`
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
	PayerName              string     `json:"payer_name,omitempty"`
	AccountKey             string     `json:"account_key,omitempty"`
	PayerID                string     `json:"payer_id,omitempty"`
	Classification         string     `json:"classification,omitempty"`
	ParserVersion          string     `json:"parser_version,omitempty"`
	Status                 string     `json:"status"`
	Reason                 string     `json:"reason,omitempty"`
	RawMessage             []byte     `json:"raw_message,omitempty"`
	ReceivedAt             time.Time  `json:"received_at"`
	MatchedPaymentIntentID string     `json:"matched_payment_intent_id,omitempty"`
	ReviewSuggestion       string     `json:"review_suggestion,omitempty"`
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
	if err != nil || parsed.Address != email || !validAccountSuffix(input.AccountSuffix) || strings.TrimSpace(input.AccountKey) == "" || strings.TrimSpace(input.InboundDomain) == "" {
		writeError(w, http.StatusBadRequest, "invalid tenant data")
		return
	}
	created, err := s.store.CreateTenant(r.Context(), domain.NewTenant{
		RegisteredEmail:    email,
		AccountSuffix:      input.AccountSuffix,
		AccountKey:         input.AccountKey,
		InboundDomain:      input.InboundDomain,
		IntentTTLSeconds:   input.IntentTTLSeconds,
		GraceWindowSeconds: input.GraceWindowSeconds,
		EmailProvider:      input.EmailProvider,
	})
	if errors.Is(err, store.ErrEmailExists) {
		writeError(w, http.StatusConflict, "registered email already exists")
		return
	}
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid tenant data")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create tenant")
		return
	}
	writeJSON(w, http.StatusCreated, tenantResponse{
		ID: created.ID, Status: created.Status, RegisteredEmail: created.RegisteredEmail,
		AccountSuffix: created.AccountSuffix, Plan: created.Plan, APIRateLimit: created.APIRateLimit,
		APIRateWindowSeconds: created.APIRateWindowSeconds,
		RawRetentionSeconds:  int64(created.RawRetention / time.Second), ParsedRetentionSeconds: int64(created.ParsedRetention / time.Second),
		InboundAddress: created.InboundAddress, APIKey: created.APIKey, OutlookWarning: strings.EqualFold(created.EmailProvider, "OUTLOOK"),
	})
}

func (s *Server) updateTenantAccount(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	if !validUUID(tenantID) {
		writeError(w, http.StatusBadRequest, "invalid tenant UUID")
		return
	}
	var input updateTenantAccountRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	err := s.store.UpsertTenantAccount(r.Context(), tenantID, input.Bank, input.AcctLast4, input.AccountKey)
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid bank account")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update bank account")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) updateMailPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("id")
	if !validUUID(tenantID) {
		writeError(w, http.StatusBadRequest, "invalid tenant UUID")
		return
	}
	var input updateMailPolicyRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(input.Policies) == 0 {
		writeError(w, http.StatusBadRequest, "at least one mail policy is required")
		return
	}
	err := s.store.UpdateMailPolicy(r.Context(), tenantID, input.Policies)
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid mail policy")
		return
	}
	if errors.Is(err, store.ErrTenantNotFound) {
		writeError(w, http.StatusNotFound, "tenant not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not update mail policy")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) mailMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metrics == nil {
		writeError(w, http.StatusServiceUnavailable, "metrics unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.metrics.Snapshot())
}

func (s *Server) silentTenantMetrics(w http.ResponseWriter, r *http.Request) {
	if s.silentMetrics == nil {
		writeError(w, http.StatusServiceUnavailable, "metrics unavailable")
		return
	}
	metrics, err := s.silentMetrics.SilentTenantMetrics(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read silent tenant metrics")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"thresholds": s.silentPolicy,
		"metrics":    metrics,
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
	if input.BaseAmountCents <= 0 || input.ExpiresInSeconds < 0 || input.ExpiresInSeconds > 7*24*60*60 {
		writeError(w, http.StatusBadRequest, "invalid amount or expiry")
		return
	}
	input.Concept = strings.TrimSpace(input.Concept)
	input.CustomerName = strings.TrimSpace(input.CustomerName)
	input.CustomerPhone = strings.TrimSpace(input.CustomerPhone)
	if len(input.Concept) > 200 || len(input.CustomerName) > 120 || !domain.ValidCustomerPhone(input.CustomerPhone) {
		writeError(w, http.StatusBadRequest, "invalid concept or customer details")
		return
	}
	intent, err := s.store.CreatePaymentIntentDetailed(r.Context(), domain.NewPaymentIntent{
		TenantID: tenantID, IdempotencyKey: idempotencyKey, BaseAmountCents: input.BaseAmountCents,
		TTL:     time.Duration(input.ExpiresInSeconds) * time.Second,
		Concept: input.Concept, CustomerName: input.CustomerName, CustomerPhone: input.CustomerPhone,
	})
	if errors.Is(err, store.ErrNoUniqueAmount) || errors.Is(err, store.ErrIdempotencyConflict) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if errors.Is(err, store.ErrInvalidInput) {
		writeError(w, http.StatusBadRequest, "invalid payment intent")
		return
	}
	if errors.Is(err, store.ErrTenantSuspended) {
		writeError(w, http.StatusForbidden, "tenant is suspended")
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
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid payment intent UUID")
		return
	}
	intent, found, err := s.store.GetPaymentIntent(r.Context(), tenantID, id)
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

func (s *Server) revokePublicPaymentLink(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid payment intent UUID")
		return
	}
	token, err := s.store.RevokePublicPaymentLink(r.Context(), tenantID, id)
	if errors.Is(err, store.ErrPaymentIntentNotFound) || errors.Is(err, store.ErrPublicPaymentTokenNotFound) {
		writeError(w, http.StatusNotFound, "payment intent not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not revoke public payment link")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"payment_intent_id": id, "public_token": token})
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
	if status != "" && !validInboundStatus(status) {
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
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid inbound message UUID")
		return
	}
	message, found, err := s.store.GetInboundMessage(r.Context(), tenantID, id)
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
	return decodeJSONWithLimit(w, r, destination, maxJSONBytes)
}

func decodeJSONWithLimit(w http.ResponseWriter, r *http.Request, destination any, limit int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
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

func validUUID(value string) bool { return uuidPattern.MatchString(value) }

func validInboundStatus(value string) bool {
	switch value {
	case "MATCHED", "LATE_MATCHED", "UNMATCHED", "REVIEW", "IGNORED", "REJECTED_FOREIGN_ACCOUNT", "REJECTED_AUTH", "DKIM_BODY_MODIFIED", "ACCOUNT_UNVERIFIED", "ACCOUNT_VERIFIED", "TENANT_SUSPENDED", "PARSE_FAILED":
		return true
	default:
		return false
	}
}

func paymentIntentDTO(intent domain.PaymentIntent) paymentIntentResponse {
	dto := paymentIntentResponse{
		ID:                  intent.ID,
		TenantID:            intent.TenantID,
		ExpectedAmountCents: intent.ExpectedAmountCents,
		Status:              intent.Status,
		CreatedAt:           intent.CreatedAt,
		ExpiresAt:           intent.ExpiresAt,
		GraceUntil:          intent.GraceUntil,
		PaidAt:              intent.PaidAt,
		MatchedMessageID:    intent.MatchedMessageID,
		ReviewRequired:      intent.ReviewRequired,
		ReviewReason:        intent.ReviewReason,
		Concept:             intent.Concept,
		CustomerName:        intent.CustomerName,
		CustomerPhone:       intent.CustomerPhone,
	}
	if intent.PublicToken != "" {
		dto.PublicToken = intent.PublicToken
		dto.PublicURL = "/p/" + intent.PublicToken
		dto.PaymentURL = "/p/" + intent.PublicToken
		dto.URL = "/p/" + intent.PublicToken
		dto.Token = intent.PublicToken
	}
	return dto
}

func inboundMessageDTO(message domain.InboundMessage) inboundMessageResponse {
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
		PayerName:              message.PayerName,
		AccountKey:             message.AccountKey,
		PayerID:                message.PayerID,
		Classification:         message.Classification,
		ParserVersion:          message.ParserVersion,
		Status:                 message.Status,
		Reason:                 message.Reason,
		RawMessage:             message.RawMessage,
		ReceivedAt:             message.ReceivedAt,
		MatchedPaymentIntentID: message.MatchedPaymentIntentID,
		ReviewSuggestion:       message.ReviewSuggestion,
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
