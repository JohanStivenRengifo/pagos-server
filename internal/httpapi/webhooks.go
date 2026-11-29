package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

type createWebhookRequest struct {
	URL        string                    `json:"url"`
	Secret     string                    `json:"secret"`
	EventTypes []domain.WebhookEventType `json:"event_types"`
}

type webhookEndpointResponse struct {
	ID         string                    `json:"id"`
	URL        string                    `json:"url"`
	EventTypes []domain.WebhookEventType `json:"event_types"`
	CreatedAt  time.Time                 `json:"created_at"`
	DisabledAt *time.Time                `json:"disabled_at,omitempty"`
	Secret     string                    `json:"signing_secret,omitempty"`
}

type webhookEventResponse struct {
	EventID       string                    `json:"event_id"`
	TenantID      string                    `json:"tenant_id"`
	Type          domain.WebhookEventType   `json:"type"`
	OccurredAt    time.Time                 `json:"occurred_at"`
	Payload       json.RawMessage           `json:"payload"`
	Status        domain.WebhookEventStatus `json:"status"`
	Attempts      int                       `json:"attempts"`
	LastAttemptAt *time.Time                `json:"last_attempt_at,omitempty"`
	LastError     string                    `json:"last_error,omitempty"`
}

func (s *Server) createWebhook(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	var input createWebhookRequest
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	created, err := s.store.CreateWebhookEndpoint(r.Context(), domain.NewWebhookEndpoint{
		TenantID: tenantID, URL: input.URL, Secret: input.Secret, EventTypes: input.EventTypes,
	})
	if err != nil {
		writeWebhookError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, webhookEndpointResponse{
		ID: created.ID, URL: created.URL, EventTypes: created.EventTypes,
		CreatedAt: created.CreatedAt, DisabledAt: created.DisabledAt, Secret: created.Secret,
	})
}

func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	endpoints, err := s.store.ListWebhookEndpoints(r.Context(), tenantID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list webhooks")
		return
	}
	items := make([]webhookEndpointResponse, 0, len(endpoints))
	for _, endpoint := range endpoints {
		items = append(items, webhookEndpointDTO(endpoint))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) getWebhook(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid webhook UUID")
		return
	}
	endpoint, found, err := s.store.GetWebhookEndpoint(r.Context(), tenantID, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read webhook")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "webhook not found")
		return
	}
	writeJSON(w, http.StatusOK, webhookEndpointDTO(endpoint))
}

func (s *Server) listWebhookEvents(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	limit, _, ok := pageParams(w, r)
	if !ok {
		return
	}
	events, err := s.store.ListWebhookEvents(r.Context(), tenantID, r.URL.Query().Get("status"), limit)
	if errors.Is(err, store.ErrInvalidWebhook) {
		writeError(w, http.StatusBadRequest, "invalid webhook event status")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not list webhook events")
		return
	}
	items := make([]webhookEventResponse, 0, len(events))
	for _, event := range events {
		items = append(items, webhookEventDTO(event))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) getWebhookEvent(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid webhook event UUID")
		return
	}
	event, found, err := s.store.GetWebhookEvent(r.Context(), tenantID, id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read webhook event")
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "webhook event not found")
		return
	}
	writeJSON(w, http.StatusOK, webhookEventDTO(event))
}

func (s *Server) replayWebhookEvent(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := requireTenant(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if !validUUID(id) {
		writeError(w, http.StatusBadRequest, "invalid webhook event UUID")
		return
	}
	generation, err := s.store.ReplayWebhookEvent(r.Context(), tenantID, id)
	if err != nil {
		writeWebhookError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"event_id": id, "generation": generation, "status": domain.WebhookEventPending,
	})
}

func webhookEndpointDTO(endpoint domain.WebhookEndpoint) webhookEndpointResponse {
	return webhookEndpointResponse{
		ID: endpoint.ID, URL: endpoint.URL, EventTypes: endpoint.EventTypes,
		CreatedAt: endpoint.CreatedAt, DisabledAt: endpoint.DisabledAt,
	}
}

func webhookEventDTO(event domain.WebhookEvent) webhookEventResponse {
	return webhookEventResponse{
		EventID: event.EventID, TenantID: event.TenantID, Type: event.Type,
		OccurredAt: event.OccurredAt.UTC(), Payload: event.Payload, Status: event.Status,
		Attempts: event.Attempts, LastAttemptAt: event.LastAttemptAt, LastError: event.LastError,
	}
}

func writeWebhookError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrInvalidWebhook):
		writeError(w, http.StatusBadRequest, "invalid webhook")
	case errors.Is(err, store.ErrWebhookNotFound):
		writeError(w, http.StatusNotFound, "webhook event not found")
	case errors.Is(err, store.ErrWebhookNotDeadLetter):
		writeError(w, http.StatusConflict, "webhook event is not dead-lettered")
	case errors.Is(err, store.ErrTenantSuspended):
		writeError(w, http.StatusForbidden, "tenant is suspended")
	default:
		writeError(w, http.StatusInternalServerError, "could not manage webhook")
	}
}
