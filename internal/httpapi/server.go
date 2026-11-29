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
	CreateTenant(ctx context.Context, input domain.NewTenant) (domain.CreatedTenant, error)
	UpdateMailPolicy(ctx context.Context, tenantID string, policies []domain.MailSenderPolicy) error
	UpsertTenantAccount(ctx context.Context, tenantID, bank, last4, key string) error
	CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (domain.PaymentIntent, error)
	GetPaymentIntent(ctx context.Context, tenantID, id string) (domain.PaymentIntent, bool, error)
	ListPaymentIntents(ctx context.Context, tenantID string, limit, offset int) ([]domain.PaymentIntent, error)
	GetInboundMessage(ctx context.Context, tenantID, id string) (domain.InboundMessage, bool, error)
	ListInboundMessages(ctx context.Context, tenantID, status string, limit, offset int) ([]domain.InboundMessage, error)
	LatestGmailConfirmation(ctx context.Context, tenantID string, now time.Time) (string, bool, error)
}

type Server struct {
	store      APIStore
	adminToken string
	metrics    *observability.MailMetrics
}

func New(store APIStore, adminToken string, metrics ...*observability.MailMetrics) http.Handler {
	server := &Server{store: store, adminToken: adminToken}
	if len(metrics) > 0 {
		server.metrics = metrics[0]
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", server.health)
	mux.HandleFunc("POST /v1/admin/tenants", server.adminOnly(server.createTenant))
	mux.HandleFunc("PUT /v1/admin/tenants/{id}/mail-policy", server.adminOnly(server.updateMailPolicy))
	mux.HandleFunc("PUT /v1/admin/tenants/{id}/account", server.adminOnly(server.updateTenantAccount))
	mux.HandleFunc("GET /v1/admin/mail-metrics", server.adminOnly(server.mailMetrics))
	mux.HandleFunc("POST /v1/payment-intents", server.tenantOnly(server.createPaymentIntent))
	mux.HandleFunc("GET /v1/payment-intents", server.tenantOnly(server.listPaymentIntents))
	mux.HandleFunc("GET /v1/payment-intents/{id}", server.tenantOnly(server.getPaymentIntent))
	mux.HandleFunc("GET /v1/inbound-messages", server.tenantOnly(server.listInboundMessages))
	mux.HandleFunc("GET /v1/inbound-messages/{id}", server.tenantOnly(server.getInboundMessage))
	mux.HandleFunc("GET /v1/gmail-confirmation", server.tenantOnly(server.gmailConfirmation))
	return mux
}
