package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"pagos/internal/domain"
)

type fakeRateWindow struct {
	startedAt time.Time
	used      int64
}

func (f *fakeStore) ConsumeAPIRateLimit(_ context.Context, tenantID string, limit int, window time.Duration, now time.Time) (domain.APIRateLimitDecision, error) {
	f.rateLimitCalls++
	if f.rateLimitErr != nil {
		return domain.APIRateLimitDecision{}, f.rateLimitErr
	}
	if limit < 1 {
		limit = 60
	}
	if window < time.Second {
		window = 60 * time.Second
	}
	if f.rateWindows == nil {
		f.rateWindows = make(map[string]fakeRateWindow)
	}
	state := f.rateWindows[tenantID]
	if state.startedAt.IsZero() || !now.Before(state.startedAt.Add(window)) {
		state = fakeRateWindow{startedAt: now}
	}
	allowed := state.used < int64(limit)
	if allowed {
		state.used++
	}
	f.rateWindows[tenantID] = state
	remaining := limit - int(state.used)
	if remaining < 0 {
		remaining = 0
	}
	return domain.APIRateLimitDecision{
		Limit: limit, Remaining: remaining, ResetAt: state.startedAt.Add(window), Allowed: allowed,
	}, nil
}

func rateLimitHandler(fake *fakeStore, now *time.Time) http.Handler {
	server := newServer(fake, "admin-token-1234567890123456789012", 100, 9999, nil)
	server.now = func() time.Time { return *now }
	return server.routes()
}

func setTenantRateLimit(t *testing.T, fake *fakeStore, key string, limit int, window time.Duration) {
	t.Helper()
	resolution := fake.resolutions[key]
	resolution.Tenant.APIRateLimit = limit
	resolution.Tenant.APIRateWindowSeconds = int64(window / time.Second)
	fake.resolutions[key] = resolution
}

func assertRateLimitHeaders(t *testing.T, response *httptest.ResponseRecorder, limit, remaining, reset string) {
	t.Helper()
	for name, want := range map[string]string{
		"RateLimit-Limit": limit, "RateLimit-Remaining": remaining, "RateLimit-Reset": reset,
	} {
		if got := response.Header().Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestTenantRateLimitHeadersAndExhaustion(t *testing.T) {
	fake := newFakeStore()
	setTenantRateLimit(t, fake, "key-a", 2, time.Minute)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler := rateLimitHandler(fake, &now)

	first := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", "")
	if first.Code != http.StatusOK {
		t.Fatalf("first status = %d, body = %s", first.Code, first.Body.String())
	}
	assertRateLimitHeaders(t, first, "2", "1", "60")

	second := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", "")
	if second.Code != http.StatusOK {
		t.Fatalf("second status = %d, body = %s", second.Code, second.Body.String())
	}
	assertRateLimitHeaders(t, second, "2", "0", "60")

	third := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", "")
	if third.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted status = %d, body = %s", third.Code, third.Body.String())
	}
	assertRateLimitHeaders(t, third, "2", "0", "60")
	if fake.listIntentCalls != 2 {
		t.Fatalf("handler calls = %d, want 2", fake.listIntentCalls)
	}
}

func TestTenantRateLimitsAreIsolated(t *testing.T) {
	fake := newFakeStore()
	setTenantRateLimit(t, fake, "key-a", 1, time.Minute)
	setTenantRateLimit(t, fake, "key-b", 1, time.Minute)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler := rateLimitHandler(fake, &now)

	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusOK {
		t.Fatalf("tenant A first status = %d", response.Code)
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusTooManyRequests {
		t.Fatalf("tenant A exhausted status = %d", response.Code)
	}
	response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-b", "")
	if response.Code != http.StatusOK {
		t.Fatalf("tenant B first status = %d, body = %s", response.Code, response.Body.String())
	}
	assertRateLimitHeaders(t, response, "1", "0", "60")
}

func TestTenantRateLimitResetsDeterministically(t *testing.T) {
	fake := newFakeStore()
	setTenantRateLimit(t, fake, "key-a", 1, time.Minute)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler := rateLimitHandler(fake, &now)

	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusOK {
		t.Fatalf("first status = %d", response.Code)
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusTooManyRequests {
		t.Fatalf("exhausted status = %d", response.Code)
	}

	now = now.Add(time.Minute)
	response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", "")
	if response.Code != http.StatusOK {
		t.Fatalf("post-reset status = %d, body = %s", response.Code, response.Body.String())
	}
	assertRateLimitHeaders(t, response, "1", "0", "60")
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusTooManyRequests {
		t.Fatalf("new-window exhausted status = %d", response.Code)
	}
}

func TestTenantRateLimitPreservesAuthenticationAndAuthorization(t *testing.T) {
	fake := newFakeStore()
	setTenantRateLimit(t, fake, "key-a", 1, time.Minute)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler := rateLimitHandler(fake, &now)

	denied := []struct {
		name   string
		method string
		token  string
		path   string
		want   int
	}{
		{name: "invalid key", method: http.MethodGet, token: "wrong", path: "/v1/payment-intents", want: http.StatusUnauthorized},
		{name: "missing scope", method: http.MethodPost, token: "key-read", path: "/v1/payment-intents", want: http.StatusForbidden},
		{name: "missing role", method: http.MethodGet, token: "key-cashier", path: "/v1/api-keys", want: http.StatusForbidden},
		{name: "suspended tenant", method: http.MethodGet, token: "key-suspended", path: "/v1/payment-intents", want: http.StatusForbidden},
	}
	for _, tc := range denied {
		response := request(t, handler, tc.method, tc.path, tc.token, "")
		if response.Code != tc.want {
			t.Errorf("%s status = %d, want %d", tc.name, response.Code, tc.want)
		}
		if response.Header().Get("RateLimit-Limit") != "" {
			t.Errorf("%s unexpectedly consumed quota", tc.name)
		}
	}
	if fake.rateLimitCalls != 0 {
		t.Fatalf("denied requests consumed quota %d times", fake.rateLimitCalls)
	}

	if response := request(t, handler, http.MethodPatch, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111", "admin-token-1234567890123456789012", `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("admin route status = %d, want 400", response.Code)
	}
	if fake.rateLimitCalls != 0 {
		t.Fatalf("admin request consumed tenant quota %d times", fake.rateLimitCalls)
	}

	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusOK {
		t.Fatalf("authorized status = %d", response.Code)
	}
	for _, tc := range denied[1:3] {
		response := request(t, handler, tc.method, tc.path, tc.token, "")
		if response.Code != http.StatusForbidden {
			t.Errorf("%s after exhaustion status = %d, want 403", tc.name, response.Code)
		}
	}
	if fake.rateLimitCalls != 1 {
		t.Fatalf("authorization failures after exhaustion consumed quota: calls = %d", fake.rateLimitCalls)
	}
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusTooManyRequests {
		t.Fatalf("authorized exhausted status = %d", response.Code)
	}
}

func TestTenantRateLimitStoreFailureReturns503(t *testing.T) {
	fake := newFakeStore()
	fake.rateLimitErr = errors.New("database unavailable")
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler := rateLimitHandler(fake, &now)

	response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", "")
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if fake.listIntentCalls != 0 {
		t.Fatalf("handler calls = %d, want 0", fake.listIntentCalls)
	}
}

func TestEveryTenantRouteUsesRateLimit(t *testing.T) {
	fake := newFakeStore()
	setTenantRateLimit(t, fake, "key-a", 1, time.Minute)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	handler := rateLimitHandler(fake, &now)
	if response := request(t, handler, http.MethodGet, "/v1/payment-intents", "key-a", ""); response.Code != http.StatusOK {
		t.Fatalf("prime status = %d", response.Code)
	}

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/payment-intents"},
		{http.MethodGet, "/v1/payment-intents"},
		{http.MethodGet, "/v1/payment-intents/intent-id"},
		{http.MethodGet, "/v1/inbound-messages"},
		{http.MethodGet, "/v1/inbound-messages/message-id"},
		{http.MethodGet, "/v1/gmail-confirmation"},
		{http.MethodGet, "/v1/accounts"},
		{http.MethodPost, "/v1/accounts/account-id/verification-challenge"},
		{http.MethodGet, "/v1/api-keys"},
		{http.MethodPost, "/v1/api-keys"},
		{http.MethodDelete, "/v1/api-keys/key-id"},
		{http.MethodPost, "/v1/api-keys/key-id/rotate"},
		{http.MethodGet, "/v1/users"},
		{http.MethodPost, "/v1/users"},
		{http.MethodGet, "/v1/memberships"},
		{http.MethodPost, "/v1/memberships"},
		{http.MethodGet, "/v1/audit"},
		{http.MethodDelete, "/v1/payers/payer-id"},
		{http.MethodGet, "/v1/webhooks"},
		{http.MethodPost, "/v1/webhooks"},
		{http.MethodGet, "/v1/webhooks/endpoint-id"},
		{http.MethodGet, "/v1/webhook-events"},
		{http.MethodGet, "/v1/webhook-events/event-id"},
		{http.MethodPost, "/v1/webhook-events/event-id/replay"},
	}
	for _, route := range routes {
		response := request(t, handler, route.method, route.path, "key-a", "")
		if response.Code != http.StatusTooManyRequests {
			t.Errorf("%s %s status = %d, want 429", route.method, route.path, response.Code)
		}
		assertRateLimitHeaders(t, response, "1", "0", "60")
	}

	if response := request(t, handler, http.MethodPatch, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111", "admin-token-1234567890123456789012", `{}`); response.Code != http.StatusBadRequest {
		t.Fatalf("admin route status = %d, want 400", response.Code)
	}
	if response := request(t, handler, http.MethodGet, "/v1/health", "", ""); response.Code != http.StatusOK {
		t.Fatalf("health status = %d, want 200", response.Code)
	}
}
