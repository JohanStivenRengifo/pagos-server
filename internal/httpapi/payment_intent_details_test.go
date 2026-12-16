package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCreatePaymentIntentAcceptsBusinessDetails(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	body := `{"base_amount_cents":50036,"expires_in_seconds":3600,"concept":"Camisa talla M","customer_name":"Ana Pérez","customer_phone":"3001234567"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "details-api")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if fake.lastIntentInput.Concept != "Camisa talla M" || fake.lastIntentInput.CustomerName != "Ana Pérez" || fake.lastIntentInput.CustomerPhone != "3001234567" {
		t.Fatalf("details not passed to store: %+v", fake.lastIntentInput)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["concept"] != "Camisa talla M" {
		t.Fatalf("response concept = %v", payload["concept"])
	}
}

func TestCreatePaymentIntentRejectsBadCustomerPhone(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	body := `{"base_amount_cents":50036,"concept":"Camisa","customer_phone":"no-es-telefono"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "details-api-bad")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}
