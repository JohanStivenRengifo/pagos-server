package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/store"
	"pagos/internal/testutil"
	webhookworker "pagos/internal/webhook"
)

func TestWebhookReplayEndpointUsesTenantScopeAndWritesAuditWithRealStore(t *testing.T) {
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	adminPool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer adminPool.Close()
	schema := fmt.Sprintf("httpapi_webhooks_%d", time.Now().UnixNano())
	if _, err := adminPool.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer adminPool.Exec(ctx, `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	repo, err := store.New(ctx, databaseURL+separator+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	tenant, err := repo.CreateTenant(ctx, store.NewTenant{
		RegisteredEmail: "webhooks@example.com", AccountSuffix: "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := repo.CreateAPIKey(ctx, store.NewAPIKey{
		TenantID: tenant.ID, Name: "webhook-manager", Scopes: []domain.Scope{domain.ScopeWebhooksManage},
	})
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer receiver.Close()
	handler := New(repo, "admin-token-1234567890123456789012")
	body := fmt.Sprintf(`{"url":%q,"secret":"01234567890123456789012345678901"}`, receiver.URL)
	response := request(t, handler, http.MethodPost, "/v1/webhooks", key.Secret, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create webhook status=%d body=%s", response.Code, response.Body.String())
	}
	event, _, err := repo.EmitWebhookEvent(ctx, domain.NewWebhookEvent{
		TenantID: tenant.ID, Type: domain.WebhookEventTenantSilent, DedupeKey: "incident-1", Payload: json.RawMessage(`{}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := webhookworker.DefaultConfig()
	cfg.RetryPolicy = domain.RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond}
	worker, err := webhookworker.New(repo, webhookworker.NewHTTPSenderWithOptions(receiver.Client(), webhookworker.SenderOptions{AllowLoopbackForTest: true}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("receiver requests = %d, want 1", requests.Load())
	}
	response = request(t, handler, http.MethodGet, "/v1/webhook-events?status=DEAD_LETTER", key.Secret, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), event.EventID) {
		t.Fatalf("dead-letter list status=%d body=%s", response.Code, response.Body.String())
	}
	response = request(t, handler, http.MethodPost, "/v1/webhook-events/"+event.EventID+"/replay", key.Secret, "")
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"generation":2`) {
		t.Fatalf("replay status=%d body=%s", response.Code, response.Body.String())
	}
	audit, err := repo.ListAudit(ctx, tenant.ID, 20, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range audit {
		if entry.Action != "webhook.replay" {
			continue
		}
		found = true
		if entry.ActorType != "api_key" || entry.ActorKeyID != key.ID || entry.TargetID != event.EventID || entry.Diff["generation"] != float64(2) {
			t.Fatalf("replay audit = %+v", entry)
		}
		raw, _ := json.Marshal(entry.Diff)
		if strings.Contains(string(raw), "01234567890123456789012345678901") {
			t.Fatalf("audit leaked webhook secret: %s", raw)
		}
	}
	if !found {
		t.Fatal("webhook.replay audit entry not found")
	}
	response = request(t, handler, http.MethodGet, "/v1/webhooks", key.Secret, "")
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "01234567890123456789012345678901") {
		t.Fatalf("webhook list status=%d body=%s", response.Code, response.Body.String())
	}
}
