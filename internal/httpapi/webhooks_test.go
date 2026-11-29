package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

func (f *fakeStore) CreateWebhookEndpoint(_ context.Context, input domain.NewWebhookEndpoint) (domain.CreatedWebhookEndpoint, error) {
	if len(input.Secret) < 32 || len(input.Secret) > 256 {
		return domain.CreatedWebhookEndpoint{}, store.ErrInvalidWebhook
	}
	parsed, err := url.Parse(input.URL)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return domain.CreatedWebhookEndpoint{}, store.ErrInvalidWebhook
	}
	for _, eventType := range input.EventTypes {
		if !eventType.Valid() {
			return domain.CreatedWebhookEndpoint{}, store.ErrInvalidWebhook
		}
	}
	endpoint := domain.WebhookEndpoint{
		ID:       fmt.Sprintf("77777777-7777-4777-8777-%012d", len(f.webhookEndpoints[input.TenantID])+1),
		TenantID: input.TenantID, URL: input.URL, EventTypes: input.EventTypes, CreatedAt: time.Now().UTC(),
	}
	f.webhookEndpoints[input.TenantID] = append(f.webhookEndpoints[input.TenantID], endpoint)
	return domain.CreatedWebhookEndpoint{WebhookEndpoint: endpoint, Secret: input.Secret}, nil
}

func (f *fakeStore) ListWebhookEndpoints(_ context.Context, tenantID string) ([]domain.WebhookEndpoint, error) {
	return append([]domain.WebhookEndpoint(nil), f.webhookEndpoints[tenantID]...), nil
}

func (f *fakeStore) GetWebhookEndpoint(_ context.Context, tenantID, endpointID string) (domain.WebhookEndpoint, bool, error) {
	for _, endpoint := range f.webhookEndpoints[tenantID] {
		if endpoint.ID == endpointID {
			return endpoint, true, nil
		}
	}
	return domain.WebhookEndpoint{}, false, nil
}

func (f *fakeStore) EmitWebhookEvent(_ context.Context, input domain.NewWebhookEvent) (domain.WebhookEvent, bool, error) {
	event := domain.WebhookEvent{
		EventID:  fmt.Sprintf("88888888-8888-4888-8888-%012d", len(f.webhookEvents[input.TenantID])+1),
		TenantID: input.TenantID, Type: input.Type, OccurredAt: time.Now().UTC(), Payload: input.Payload,
		Status: domain.WebhookEventPending,
	}
	f.webhookEvents[input.TenantID] = append(f.webhookEvents[input.TenantID], event)
	return event, true, nil
}

func (f *fakeStore) ListWebhookEvents(_ context.Context, tenantID, status string, limit int) ([]domain.WebhookEvent, error) {
	var events []domain.WebhookEvent
	for _, event := range f.webhookEvents[tenantID] {
		if status == "" || string(event.Status) == status {
			events = append(events, event)
		}
	}
	if len(events) > limit {
		events = events[:limit]
	}
	return events, nil
}

func (f *fakeStore) GetWebhookEvent(_ context.Context, tenantID, eventID string) (domain.WebhookEvent, bool, error) {
	for _, event := range f.webhookEvents[tenantID] {
		if event.EventID == eventID {
			return event, true, nil
		}
	}
	return domain.WebhookEvent{}, false, nil
}

func (f *fakeStore) ReplayWebhookEvent(_ context.Context, tenantID, eventID string) (int, error) {
	for i, event := range f.webhookEvents[tenantID] {
		if event.EventID != eventID {
			continue
		}
		if event.Status != domain.WebhookEventDeadLetter && event.Status != domain.WebhookEventFailed {
			return 0, store.ErrWebhookNotDeadLetter
		}
		f.replayGeneration++
		f.replayTenant = tenantID
		f.webhookEvents[tenantID][i].Status = domain.WebhookEventPending
		f.webhookEvents[tenantID][i].Attempts = 0
		f.webhookEvents[tenantID][i].LastError = ""
		return f.replayGeneration, nil
	}
	return 0, store.ErrWebhookNotFound
}

func TestWebhookManagementRequiresManageOrAdminScope(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	body := `{"url":"https://example.com/webhook","secret":"01234567890123456789012345678901"}`

	if got := request(t, handler, http.MethodPost, "/v1/webhooks", "", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("missing key status = %d, want 401", got)
	}
	for _, token := range []string{"key-read", "key-write"} {
		if got := request(t, handler, http.MethodPost, "/v1/webhooks", token, body).Code; got != http.StatusForbidden {
			t.Fatalf("token %s create webhook status = %d, want 403", token, got)
		}
	}
	response := request(t, handler, http.MethodPost, "/v1/webhooks", "key-webhooks", body)
	if response.Code != http.StatusCreated || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("manage scope create status=%d body=%s", response.Code, response.Body.String())
	}
	var created map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created["signing_secret"] != "01234567890123456789012345678901" || created["id"] == nil {
		t.Fatalf("created webhook = %+v", created)
	}
	if got := request(t, handler, http.MethodGet, "/v1/webhooks", "key-a", "").Code; got != http.StatusOK {
		t.Fatalf("admin scope list status = %d, want 200", got)
	}
	listed := request(t, handler, http.MethodGet, "/v1/webhooks", "key-webhooks", "")
	if listed.Code != http.StatusOK || strings.Contains(listed.Body.String(), "01234567890123456789012345678901") || strings.Contains(listed.Body.String(), "signing_secret") {
		t.Fatalf("webhook list status=%d body=%s", listed.Code, listed.Body.String())
	}
}

func TestWebhookManagementValidatesInputAndTenantOwnership(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	for _, body := range []string{
		`{"url":"ftp://example.com/webhook","secret":"01234567890123456789012345678901"}`,
		`{"url":"https://example.com/webhook","secret":"short"}`,
		`{"url":"https://example.com/webhook","secret":"01234567890123456789012345678901","event_types":["unknown.event"]}`,
	} {
		if got := request(t, handler, http.MethodPost, "/v1/webhooks", "key-webhooks", body).Code; got != http.StatusBadRequest {
			t.Fatalf("invalid body %s status = %d, want 400", body, got)
		}
	}
	response := request(t, handler, http.MethodPost, "/v1/webhooks", "key-webhooks", `{"url":"https://example.com/webhook","secret":"01234567890123456789012345678901"}`)
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if got := request(t, handler, http.MethodGet, "/v1/webhooks/"+created.ID, "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("cross-tenant endpoint status = %d, want 404", got)
	}

	event := domain.WebhookEvent{
		EventID: "88888888-8888-4888-8888-888888888888", TenantID: "11111111-1111-4111-8111-111111111111",
		Type: domain.WebhookEventTenantSilent, OccurredAt: time.Now().UTC(), Payload: json.RawMessage(`{}`),
		Status: domain.WebhookEventDeadLetter, Attempts: 3, LastError: "receiver returned HTTP 400",
	}
	fake.webhookEvents[event.TenantID] = append(fake.webhookEvents[event.TenantID], event)
	if got := request(t, handler, http.MethodPost, "/v1/webhook-events/"+event.EventID+"/replay", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("cross-tenant replay status = %d, want 404", got)
	}
	response = request(t, handler, http.MethodPost, "/v1/webhook-events/"+event.EventID+"/replay", "key-webhooks", "")
	if response.Code != http.StatusAccepted || fake.replayTenant != event.TenantID || !strings.Contains(response.Body.String(), `"generation":1`) {
		t.Fatalf("replay status=%d tenant=%q body=%s", response.Code, fake.replayTenant, response.Body.String())
	}
	if got := request(t, handler, http.MethodPost, "/v1/webhook-events/"+event.EventID+"/replay", "key-webhooks", "").Code; got != http.StatusConflict {
		t.Fatalf("non-dead replay status = %d, want 409", got)
	}
}

func TestWebhookEventResponsesExposeDeliveryStateWithoutSecrets(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	event := domain.WebhookEvent{
		EventID: "88888888-8888-4888-8888-888888888888", TenantID: "11111111-1111-4111-8111-111111111111",
		Type: domain.WebhookEventTenantSilent, OccurredAt: time.Now().UTC(), Payload: json.RawMessage(`{"silence_hours":24}`),
		Status: domain.WebhookEventDeadLetter, Attempts: 3, LastError: "receiver returned HTTP 400",
	}
	fake.webhookEvents[event.TenantID] = append(fake.webhookEvents[event.TenantID], event)
	response := request(t, handler, http.MethodGet, "/v1/webhook-events?status=DEAD_LETTER", "key-webhooks", "")
	if response.Code != http.StatusOK {
		t.Fatalf("list events status=%d body=%s", response.Code, response.Body.String())
	}
	var payload struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Items) != 1 || payload.Items[0]["status"] != "DEAD_LETTER" || payload.Items[0]["attempts"] != float64(3) || payload.Items[0]["last_error"] != "receiver returned HTTP 400" {
		t.Fatalf("event list = %+v", payload.Items)
	}
	if strings.Contains(response.Body.String(), "secret") {
		t.Fatalf("event response leaked a secret: %s", response.Body.String())
	}
}
