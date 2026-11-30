package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func TestDeletePayerRequiresTenantAdministrator(t *testing.T) {
	fake := newFakeStore()
	fake.deleteResult = domain.PayerDeletionResult{DeletedMessages: 2}
	handler := New(fake, "admin-token-1234567890123456789012")
	payerID := strings.Repeat("a", 64)
	path := "/v1/payers/" + payerID

	if response := request(t, handler, http.MethodDelete, path, "", ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d", response.Code)
	}
	if response := request(t, handler, http.MethodDelete, path, "key-read", ""); response.Code != http.StatusForbidden {
		t.Fatalf("read-only key status = %d", response.Code)
	}
	if response := request(t, handler, http.MethodDelete, path, "key-cashier", ""); response.Code != http.StatusForbidden {
		t.Fatalf("cashier status = %d", response.Code)
	}
	response := request(t, handler, http.MethodDelete, path, "key-owner", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"deleted_messages":2`) {
		t.Fatalf("owner deletion status = %d, body=%s", response.Code, response.Body.String())
	}
	if fake.lastDeleteTenant != "11111111-1111-4111-8111-111111111111" || fake.lastDeletePayer != payerID {
		t.Fatalf("deletion scope = tenant %q, payer %q", fake.lastDeleteTenant, fake.lastDeletePayer)
	}
}

func TestDeletePayerValidatesIdentifierAndStoreErrors(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if response := request(t, handler, http.MethodDelete, "/v1/payers/not-a-payer", "key-owner", ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid payer status = %d", response.Code)
	}
	fake.deleteErr = store.ErrInvalidInput
	if response := request(t, handler, http.MethodDelete, "/v1/payers/"+strings.Repeat("b", 64), "key-owner", ""); response.Code != http.StatusBadRequest {
		t.Fatalf("invalid store input status = %d", response.Code)
	}
	fake.deleteErr = errors.New("database unavailable")
	if response := request(t, handler, http.MethodDelete, "/v1/payers/"+strings.Repeat("b", 64), "key-owner", ""); response.Code != http.StatusInternalServerError {
		t.Fatalf("store failure status = %d", response.Code)
	}
}
