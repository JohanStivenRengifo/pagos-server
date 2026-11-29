package httpapi

import (
	"context"
	"net/http"
	"time"

	"pagos/internal/domain"
	"pagos/internal/observability"
)

type APIStore interface {
	Ping(ctx context.Context) error
	TenantByAPIKey(ctx context.Context, key string) (domain.Tenant, bool, error)
	ResolveAPIKey(ctx context.Context, key string) (domain.APIKeyResolution, bool, error)
	CreateTenant(ctx context.Context, input domain.NewTenant) (domain.CreatedTenant, error)
	UpdateMailPolicy(ctx context.Context, tenantID string, policies []domain.MailSenderPolicy) error
	UpsertTenantAccount(ctx context.Context, tenantID, bank, last4, key string) error
	ListTenantAccounts(ctx context.Context, tenantID string) ([]domain.TenantAccount, error)
	UpdateTenantLifecycle(ctx context.Context, tenantID string, input domain.TenantLifecycleUpdate) (domain.Tenant, error)
	RotateInboundAddress(ctx context.Context, tenantID string, overlapSeconds int64) (string, error)
	CreateAccountVerificationChallenge(ctx context.Context, tenantID, accountID string, minAmountCents, maxAmountCents int64) (domain.VerificationChallenge, error)
	CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (domain.PaymentIntent, error)
	GetPaymentIntent(ctx context.Context, tenantID, id string) (domain.PaymentIntent, bool, error)
	ListPaymentIntents(ctx context.Context, tenantID string, limit, offset int) ([]domain.PaymentIntent, error)
	GetInboundMessage(ctx context.Context, tenantID, id string) (domain.InboundMessage, bool, error)
	ListInboundMessages(ctx context.Context, tenantID, status string, limit, offset int) ([]domain.InboundMessage, error)
	LatestGmailConfirmation(ctx context.Context, tenantID string, now time.Time) (string, bool, error)
	CreateUser(ctx context.Context, input domain.NewUser) (domain.User, error)
	ListUsers(ctx context.Context, tenantID string) ([]domain.User, error)
	CreateMembership(ctx context.Context, input domain.NewMembership) (domain.Membership, error)
	ListMemberships(ctx context.Context, tenantID string) ([]domain.Membership, error)
	CreateAPIKey(ctx context.Context, input domain.NewAPIKey) (domain.CreatedAPIKey, error)
	ListAPIKeys(ctx context.Context, tenantID string) ([]domain.APIKey, error)
	RotateAPIKey(ctx context.Context, tenantID, keyID string) (domain.CreatedAPIKey, error)
	RevokeAPIKey(ctx context.Context, tenantID, keyID string) error
	ListAudit(ctx context.Context, tenantID string, limit, offset int) ([]domain.AuditEntry, error)
	CreateWebhookEndpoint(ctx context.Context, input domain.NewWebhookEndpoint) (domain.CreatedWebhookEndpoint, error)
	ListWebhookEndpoints(ctx context.Context, tenantID string) ([]domain.WebhookEndpoint, error)
	GetWebhookEndpoint(ctx context.Context, tenantID, endpointID string) (domain.WebhookEndpoint, bool, error)
	ListWebhookEvents(ctx context.Context, tenantID, status string, limit int) ([]domain.WebhookEvent, error)
	GetWebhookEvent(ctx context.Context, tenantID, eventID string) (domain.WebhookEvent, bool, error)
	ReplayWebhookEvent(ctx context.Context, tenantID, eventID string) (int, error)
}

type Server struct {
	store                APIStore
	adminToken           string
	verificationMinCents int64
	verificationMaxCents int64
	metrics              *observability.MailMetrics
}

func New(store APIStore, adminToken string, metrics ...*observability.MailMetrics) http.Handler {
	return NewWithVerificationRange(store, adminToken, 100, 9999, metrics...)
}

func NewWithVerificationRange(store APIStore, adminToken string, minAmountCents, maxAmountCents int64, metrics ...*observability.MailMetrics) http.Handler {
	server := &Server{store: store, adminToken: adminToken, verificationMinCents: minAmountCents, verificationMaxCents: maxAmountCents}
	if len(metrics) > 0 {
		server.metrics = metrics[0]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", server.health)
	mux.HandleFunc("POST /v1/admin/tenants", server.adminOnly(server.createTenant))
	mux.HandleFunc("PUT /v1/admin/tenants/{id}/mail-policy", server.adminOnly(server.updateMailPolicy))
	mux.HandleFunc("PUT /v1/admin/tenants/{id}/account", server.adminOnly(server.updateTenantAccount))
	mux.HandleFunc("PATCH /v1/admin/tenants/{id}", server.adminOnly(server.updateTenantLifecycle))
	mux.HandleFunc("POST /v1/admin/tenants/{id}/inbound-address/rotate", server.adminOnly(server.rotateInboundAddress))
	mux.HandleFunc("GET /v1/admin/mail-metrics", server.adminOnly(server.mailMetrics))
	mux.HandleFunc("POST /v1/payment-intents", server.tenantScope(domain.ScopeIntentsWrite, server.createPaymentIntent))
	mux.HandleFunc("GET /v1/payment-intents", server.tenantScope(domain.ScopeIntentsRead, server.listPaymentIntents))
	mux.HandleFunc("GET /v1/payment-intents/{id}", server.tenantScope(domain.ScopeIntentsRead, server.getPaymentIntent))
	mux.HandleFunc("GET /v1/inbound-messages", server.tenantScope(domain.ScopeIntentsRead, server.listInboundMessages))
	mux.HandleFunc("GET /v1/inbound-messages/{id}", server.tenantScope(domain.ScopeIntentsRead, server.getInboundMessage))
	mux.HandleFunc("GET /v1/gmail-confirmation", server.tenantScope(domain.ScopeIntentsRead, server.gmailConfirmation))
	mux.HandleFunc("GET /v1/accounts", server.tenantScope(domain.ScopeIntentsRead, server.listTenantAccounts))
	mux.HandleFunc("POST /v1/accounts/{id}/verification-challenge", server.tenantAdminOnly(server.createVerificationChallenge))
	mux.HandleFunc("GET /v1/api-keys", server.tenantAdminOnly(server.listAPIKeys))
	mux.HandleFunc("POST /v1/api-keys", server.tenantAdminOnly(server.createAPIKey))
	mux.HandleFunc("DELETE /v1/api-keys/{id}", server.tenantAdminOnly(server.revokeAPIKey))
	mux.HandleFunc("POST /v1/api-keys/{id}/rotate", server.tenantAdminOnly(server.rotateAPIKey))
	mux.HandleFunc("POST /v1/users", server.tenantAdminOnly(server.createUser))
	mux.HandleFunc("GET /v1/users", server.tenantAdminOnly(server.listUsers))
	mux.HandleFunc("POST /v1/memberships", server.tenantAdminOnly(server.createMembership))
	mux.HandleFunc("GET /v1/memberships", server.tenantAdminOnly(server.listMemberships))
	mux.HandleFunc("GET /v1/audit", server.tenantAdminOnly(server.listAudit))
	mux.HandleFunc("POST /v1/webhooks", server.tenantScope(domain.ScopeWebhooksManage, server.createWebhook))
	mux.HandleFunc("GET /v1/webhooks", server.tenantScope(domain.ScopeWebhooksManage, server.listWebhooks))
	mux.HandleFunc("GET /v1/webhooks/{id}", server.tenantScope(domain.ScopeWebhooksManage, server.getWebhook))
	mux.HandleFunc("GET /v1/webhook-events", server.tenantScope(domain.ScopeWebhooksManage, server.listWebhookEvents))
	mux.HandleFunc("GET /v1/webhook-events/{id}", server.tenantScope(domain.ScopeWebhooksManage, server.getWebhookEvent))
	mux.HandleFunc("POST /v1/webhook-events/{id}/replay", server.tenantScope(domain.ScopeWebhooksManage, server.replayWebhookEvent))
	return mux
}
