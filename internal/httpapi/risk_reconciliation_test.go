package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

const validRiskPolicyJSON = `{"review_threshold":50,"not_found_count":3,"velocity_count":10,"velocity_window_seconds":60,"weights":{"AMOUNT_MISMATCH":30,"PAYER_MISMATCH":25,"REPEATED_NOT_FOUND":20,"ANOMALOUS_VELOCITY":25,"SELF_TRANSFER":40,"RECEIPT_REUSED":35}}`

func TestRiskPolicyEndpointsRequireTenantAdmin(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/risk-policy", "", "").Code; got != http.StatusUnauthorized {
		t.Fatalf("missing key status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/risk-policy", "key-read", "").Code; got != http.StatusForbidden {
		t.Fatalf("read-only key status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/risk-policy", "key-cashier", "").Code; got != http.StatusForbidden {
		t.Fatalf("cashier key status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/risk-policy", "key-admin", "").Code; got != http.StatusOK {
		t.Fatalf("admin key status = %d", got)
	}
	if got := request(t, handler, http.MethodPut, "/v1/risk-policy", "key-admin", validRiskPolicyJSON).Code; got != http.StatusOK {
		t.Fatalf("admin update status = %d", got)
	}
	if fake.lastRiskPolicyTenant != "11111111-1111-4111-8111-111111111111" || !fake.riskPolicy.Valid() {
		t.Fatalf("risk policy store input = tenant %q policy %+v", fake.lastRiskPolicyTenant, fake.riskPolicy)
	}
}

func TestRiskPolicyRejectsInvalidConfiguration(t *testing.T) {
	for name, body := range map[string]string{
		"malformed":      `{`,
		"unknown field":  strings.TrimSuffix(validRiskPolicyJSON, "}") + `,"unknown":true}`,
		"zero threshold": strings.Replace(validRiskPolicyJSON, `"review_threshold":50`, `"review_threshold":0`, 1),
		"missing weight": strings.Replace(validRiskPolicyJSON, `"AMOUNT_MISMATCH":30,`, "", 1),
		"unknown weight": strings.Replace(validRiskPolicyJSON, `"AMOUNT_MISMATCH":30`, `"UNKNOWN":30`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			fake := newFakeStore()
			handler := New(fake, "admin-token-1234567890123456789012")
			if got := request(t, handler, http.MethodPut, "/v1/risk-policy", "key-admin", body).Code; got != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", got, body)
			}
		})
	}
}

func TestManualReconciliationRequiresAdminRoleAndScope(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	path := "/v1/payment-intents/33333333-3333-4333-8333-333333333333/reconciliations"
	body := `{"inbound_message_id":"44444444-4444-4444-8444-444444444444","reason":"Verified against bank evidence"}`
	for name, token := range map[string]string{
		"missing key":  "",
		"write scope":  "key-write",
		"cashier role": "key-cashier",
	} {
		t.Run(name, func(t *testing.T) {
			if got := request(t, handler, http.MethodPost, path, token, body).Code; got != http.StatusUnauthorized && got != http.StatusForbidden {
				t.Fatalf("status = %d, want 401 or 403", got)
			}
		})
	}
	response := request(t, handler, http.MethodPost, path, "key-admin", body)
	if response.Code != http.StatusOK {
		t.Fatalf("admin status = %d, body = %s", response.Code, response.Body.String())
	}
	if fake.lastReconciliationTenant != "11111111-1111-4111-8111-111111111111" ||
		fake.lastReconciliationIntentID != "33333333-3333-4333-8333-333333333333" ||
		fake.lastReconciliationTransferID != "44444444-4444-4444-8444-444444444444" ||
		fake.lastReconciliationReason != "Verified against bank evidence" {
		t.Fatalf("reconciliation store input = %+v", fake)
	}
}

func TestManualReconciliationValidatesInput(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	path := "/v1/payment-intents/33333333-3333-4333-8333-333333333333/reconciliations"
	for name, body := range map[string]string{
		"malformed":             `{`,
		"unknown field":         `{"inbound_message_id":"44444444-4444-4444-8444-444444444444","reason":"valid","unknown":true}`,
		"blank reason":          `{"inbound_message_id":"44444444-4444-4444-8444-444444444444","reason":"   "}`,
		"invalid transfer UUID": `{"inbound_message_id":"bad","reason":"valid"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := request(t, handler, http.MethodPost, path, "key-admin", body).Code; got != http.StatusBadRequest {
				t.Fatalf("status = %d, body = %s", got, body)
			}
		})
	}
	if got := request(t, handler, http.MethodPost, "/v1/payment-intents/bad/reconciliations", "key-admin",
		`{"inbound_message_id":"44444444-4444-4444-8444-444444444444","reason":"valid"}`).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid intent UUID status = %d", got)
	}
}

func TestManualReconciliationMapsStoreErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"invalid", store.ErrInvalidInput, http.StatusBadRequest},
		{"missing intent", store.ErrPaymentIntentNotFound, http.StatusNotFound},
		{"missing transfer", store.ErrInboundMessageNotFound, http.StatusNotFound},
		{"intent not pending", store.ErrPaymentIntentNotPending, http.StatusConflict},
		{"transfer not reconcilable", store.ErrTransferNotReconcilable, http.StatusConflict},
		{"suspended", store.ErrTenantSuspended, http.StatusForbidden},
		{"database", errors.New("database down"), http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeStore()
			fake.reconciliationErr = tc.err
			handler := New(fake, "admin-token-1234567890123456789012")
			response := request(t, handler, http.MethodPost, "/v1/payment-intents/33333333-3333-4333-8333-333333333333/reconciliations", "key-admin",
				`{"inbound_message_id":"44444444-4444-4444-8444-444444444444","reason":"Verified against bank evidence"}`)
			if response.Code != tc.want {
				t.Fatalf("status = %d, want %d, body = %s", response.Code, tc.want, response.Body.String())
			}
		})
	}
}

func TestVerificationResponseIncludesRiskAndSuggestion(t *testing.T) {
	fake := newFakeStore()
	fake.verificationResult = domain.VerificationResult{
		ID: "55555555-5555-4555-8555-555555555555", PaymentIntentID: "33333333-3333-4333-8333-333333333333",
		Status: domain.VerificationPending, ReviewRequired: true, Reason: domain.ReviewReasonPartialPayment,
		Risk: &domain.RiskAssessment{
			ID: "66666666-6666-4666-8666-666666666666", PaymentIntentID: "33333333-3333-4333-8333-333333333333",
			Score: 0, Threshold: 50, ReviewRequired: false, TriggeredRules: []domain.TriggeredRiskRule{},
			Explanation: "No risk rules triggered; score=0; review_threshold=50; review_required=false", CreatedAt: time.Now().UTC(),
		},
		Suggestion: &domain.ReconciliationSuggestion{
			Kind: domain.ReconciliationSuggestionPartial, PaymentIntentID: "33333333-3333-4333-8333-333333333333",
			InboundMessageID: "44444444-4444-4444-8444-444444444444", ExpectedAmountCents: 100001,
			ReceivedAmountCents: 90000, Message: "Review partial payment",
		},
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	body := `{"payment_intent_id":"33333333-3333-4333-8333-333333333333","amount_cents":100001,"payer_name":"Juan Garcia","transfer_at":"2026-11-29T12:00:00Z"}`
	response := request(t, handler, http.MethodPost, "/v1/verifications", "key-write", body)
	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var payload struct {
		Risk       *domain.RiskAssessment           `json:"risk"`
		Suggestion *domain.ReconciliationSuggestion `json:"suggestion"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Risk == nil || payload.Risk.ID != fake.verificationResult.Risk.ID || payload.Suggestion == nil ||
		payload.Suggestion.Kind != domain.ReconciliationSuggestionPartial {
		t.Fatalf("response = %s", response.Body.String())
	}
}

func TestReviewStateIsExposedInTenantResponses(t *testing.T) {
	fake := newFakeStore()
	fake.intents["33333333-3333-4333-8333-333333333333"] = store.PaymentIntent{
		ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111",
		ExpectedAmountCents: 100001, Status: "PENDING", ReviewRequired: true, ReviewReason: "RISK_THRESHOLD",
	}
	fake.inbound["44444444-4444-4444-8444-444444444444"] = store.InboundMessage{
		ID: "44444444-4444-4444-8444-444444444444", TenantID: "11111111-1111-4111-8111-111111111111",
		Status: "REVIEW", Reason: "PARTIAL_PAYMENT", ReviewSuggestion: "Review pending intent",
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	intentResponse := request(t, handler, http.MethodGet, "/v1/payment-intents/33333333-3333-4333-8333-333333333333", "key-read", "")
	var intent struct {
		ReviewRequired bool   `json:"review_required"`
		ReviewReason   string `json:"review_reason"`
	}
	if err := json.Unmarshal(intentResponse.Body.Bytes(), &intent); err != nil || !intent.ReviewRequired || intent.ReviewReason != "RISK_THRESHOLD" {
		t.Fatalf("intent response = %s, %v", intentResponse.Body.String(), err)
	}
	messageResponse := request(t, handler, http.MethodGet, "/v1/inbound-messages/44444444-4444-4444-8444-444444444444", "key-read", "")
	var message struct {
		ReviewSuggestion string `json:"review_suggestion"`
	}
	if err := json.Unmarshal(messageResponse.Body.Bytes(), &message); err != nil || message.ReviewSuggestion != "Review pending intent" {
		t.Fatalf("message response = %s, %v", messageResponse.Body.String(), err)
	}
}
