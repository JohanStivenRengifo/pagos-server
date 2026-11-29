package httpapi

import (
	"context"
	"net/http"
	"time"

	"pagos/internal/store"
)

type APIStore interface {
	Ping(ctx context.Context) error
	TenantByAPIKey(ctx context.Context, key string) (store.Tenant, bool, error)
	CreateTenant(ctx context.Context, input store.NewTenant) (store.CreatedTenant, error)
	CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (store.PaymentIntent, error)
	GetPaymentIntent(ctx context.Context, tenantID, id string) (store.PaymentIntent, bool, error)
	ListPaymentIntents(ctx context.Context, tenantID string, limit, offset int) ([]store.PaymentIntent, error)
	GetInboundMessage(ctx context.Context, tenantID, id string) (store.InboundMessage, bool, error)
	ListInboundMessages(ctx context.Context, tenantID, status string, limit, offset int) ([]store.InboundMessage, error)
	LatestGmailConfirmation(ctx context.Context, tenantID string, now time.Time) (string, bool, error)
}

type Server struct {
	store      APIStore
	adminToken string
}

func New(store APIStore, adminToken string) http.Handler {
	server := &Server{store: store, adminToken: adminToken}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", server.health)
	mux.HandleFunc("POST /v1/admin/tenants", server.adminOnly(server.createTenant))
	mux.HandleFunc("POST /v1/payment-intents", server.tenantOnly(server.createPaymentIntent))
	mux.HandleFunc("GET /v1/payment-intents", server.tenantOnly(server.listPaymentIntents))
	mux.HandleFunc("GET /v1/payment-intents/{id}", server.tenantOnly(server.getPaymentIntent))
	mux.HandleFunc("GET /v1/inbound-messages", server.tenantOnly(server.listInboundMessages))
	mux.HandleFunc("GET /v1/inbound-messages/{id}", server.tenantOnly(server.getInboundMessage))
	mux.HandleFunc("GET /v1/gmail-confirmation", server.tenantOnly(server.gmailConfirmation))
	return mux
}
