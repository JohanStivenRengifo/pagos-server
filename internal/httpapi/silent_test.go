package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func TestSilentTenantMetricsEndpointRequiresAdminAndReturnsPersistedCounters(t *testing.T) {
	fake := newFakeStore()
	lastEvaluatedAt := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	source := &stubSilentMetricsStore{metrics: domain.SilentTenantMetrics{
		Evaluations: 8, IncidentsOpened: 3, Recoveries: 1, SilentTenants: 2,
		LastEvaluatedAt: &lastEvaluatedAt,
	}}
	admin := "admin-token-1234567890123456789012"
	policy := domain.DefaultSilentTenantPolicy()
	handler := NewWithOperationalMetrics(fake, admin, 100, 9999, fake.metrics, source, policy, nil)

	for _, token := range []string{"", "wrong", "key-a"} {
		response := request(t, handler, http.MethodGet, "/v1/admin/silent-tenants", token, "")
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("token=%q status=%d", token, response.Code)
		}
	}
	response := request(t, handler, http.MethodGet, "/v1/admin/silent-tenants", admin, "")
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("metrics status=%d cache=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	var payload struct {
		Thresholds domain.SilentTenantPolicy  `json:"thresholds"`
		Metrics    domain.SilentTenantMetrics `json:"metrics"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Thresholds != policy || payload.Metrics.Evaluations != 8 ||
		payload.Metrics.IncidentsOpened != 3 || payload.Metrics.Recoveries != 1 || payload.Metrics.SilentTenants != 2 ||
		payload.Metrics.LastEvaluatedAt == nil {
		t.Fatalf("metrics payload = %+v", payload)
	}
}

func TestSilentTenantMetricsEndpointHandlesUnavailableAndFailedStore(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	policy := domain.DefaultSilentTenantPolicy()
	handler := NewWithOperationalMetrics(fake, admin, 100, 9999, fake.metrics, nil, policy, nil)
	if response := request(t, handler, http.MethodGet, "/v1/admin/silent-tenants", admin, ""); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil source status = %d", response.Code)
	}

	source := &stubSilentMetricsStore{err: errors.New("database credentials must not leak")}
	handler = NewWithOperationalMetrics(fake, admin, 100, 9999, fake.metrics, source, policy, nil)
	response := request(t, handler, http.MethodGet, "/v1/admin/silent-tenants", admin, "")
	if response.Code != http.StatusInternalServerError || response.Body.String() != "{\"error\":\"could not read silent tenant metrics\"}\n" {
		t.Fatalf("failed source status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestInboundMessagesCanBeFilteredByParseFailureStatus(t *testing.T) {
	fake := newFakeStore()
	fake.inbound["55555555-5555-4555-8555-555555555555"] = store.InboundMessage{
		ID: "55555555-5555-4555-8555-555555555555", TenantID: "11111111-1111-4111-8111-111111111111",
		Source: "bancolombia", Status: "PARSE_FAILED",
	}
	handler := New(fake, "admin-token-1234567890123456789012")
	response := request(t, handler, http.MethodGet, "/v1/inbound-messages?status=PARSE_FAILED", "key-a", "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "PARSE_FAILED") {
		t.Fatalf("parse failure filter status=%d body=%s", response.Code, response.Body.String())
	}
}

type stubSilentMetricsStore struct {
	metrics domain.SilentTenantMetrics
	err     error
}

func (s *stubSilentMetricsStore) SilentTenantMetrics(context.Context) (domain.SilentTenantMetrics, error) {
	return s.metrics, s.err
}
