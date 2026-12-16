package httpapi

import (
	"context"
	"net/http"
	"time"

	personauth "pagos/internal/auth"
	"pagos/internal/domain"
	"pagos/internal/notify"
	"pagos/internal/observability"
	"pagos/internal/ui"
)

type APIStore interface {
	Ping(ctx context.Context) error
	TenantByAPIKey(ctx context.Context, key string) (domain.Tenant, bool, error)
	TenantByID(ctx context.Context, id string) (domain.Tenant, bool, error)
	TenantBranding(ctx context.Context, tenantID string) (domain.TenantBranding, bool, error)
	ResolveAPIKey(ctx context.Context, key string) (domain.APIKeyResolution, bool, error)
	ConsumeAPIRateLimit(ctx context.Context, tenantID string, limit int, window time.Duration, now time.Time) (domain.APIRateLimitDecision, error)
	CreateTenant(ctx context.Context, input domain.NewTenant) (domain.CreatedTenant, error)
	UpdateMailPolicy(ctx context.Context, tenantID string, policies []domain.MailSenderPolicy) error
	UpsertTenantAccount(ctx context.Context, tenantID, bank, last4, key string) error
	ListTenantAccounts(ctx context.Context, tenantID string) ([]domain.TenantAccount, error)
	UpdateTenantLifecycle(ctx context.Context, tenantID string, input domain.TenantLifecycleUpdate) (domain.Tenant, error)
	RotateInboundAddress(ctx context.Context, tenantID string, overlapSeconds int64) (string, error)
	CurrentInboundAddress(ctx context.Context, tenantID string) (string, bool, error)
	CreateAccountVerificationChallenge(ctx context.Context, tenantID, accountID string, minAmountCents, maxAmountCents int64) (domain.VerificationChallenge, error)
	LatestActiveVerificationChallenge(ctx context.Context, tenantID, accountID string) (domain.VerificationChallenge, bool, error)
	GetOnboardingWizard(ctx context.Context, tenantID string) (domain.OnboardingWizard, bool, error)
	UpsertOnboardingWizard(ctx context.Context, wizard domain.OnboardingWizard) (domain.OnboardingWizard, error)
	SaveOnboardingBusiness(ctx context.Context, tenantID string, name string, documentType domain.DocumentType, documentNumber string, logoContentType string, logoData []byte) (domain.Tenant, error)
	SaveOnboardingAccount(ctx context.Context, tenantID, bank, last4, key string, keyType domain.BrebKeyType) (domain.TenantAccount, error)
	SaveOnboardingProvider(ctx context.Context, tenantID string, provider domain.ProviderChoice, acknowledgeRisk bool) (domain.Tenant, error)
	CompleteOnboarding(ctx context.Context, tenantID string) (domain.OnboardingWizard, error)
	CreatePaymentIntent(ctx context.Context, tenantID, idempotencyKey string, baseAmountCents int64, ttl time.Duration) (domain.PaymentIntent, error)
	CreatePaymentIntentDetailed(ctx context.Context, input domain.NewPaymentIntent) (domain.PaymentIntent, error)
	GetPaymentIntent(ctx context.Context, tenantID, id string) (domain.PaymentIntent, bool, error)
	GetPublicPayment(ctx context.Context, token string) (domain.PublicPayment, bool, error)
	RevokePublicPaymentLink(ctx context.Context, tenantID, intentID string) (string, error)
	ListPaymentIntents(ctx context.Context, tenantID string, limit, offset int) ([]domain.PaymentIntent, error)
	ListPaymentIntentsByState(ctx context.Context, tenantID string, state domain.IntentState, limit, offset int) ([]domain.PaymentIntent, error)
	ReviewRiskRulesForIntent(ctx context.Context, tenantID, intentID string) ([]domain.TriggeredRiskRule, error)
	PaymentIntentConcept(ctx context.Context, tenantID, intentID string) (string, error)
	GetInboundMessage(ctx context.Context, tenantID, id string) (domain.InboundMessage, bool, error)
	ListInboundMessages(ctx context.Context, tenantID, status string, limit, offset int) ([]domain.InboundMessage, error)
	CreateVerification(ctx context.Context, tenantID string, request domain.VerificationRequest, policy domain.VerificationPolicy) (domain.VerificationResult, error)
	GetRiskPolicy(ctx context.Context, tenantID string) (domain.RiskPolicy, error)
	UpdateRiskPolicy(ctx context.Context, tenantID string, policy domain.RiskPolicy) (domain.RiskPolicy, error)
	ReconcilePaymentIntent(ctx context.Context, tenantID, intentID, inboundMessageID, reason string) (domain.ReconciliationResult, error)
	GetFraudSignalStatus(ctx context.Context, tenantID string) (domain.FraudSignalNetworkStatus, error)
	AcceptFraudSignalTerms(ctx context.Context, tenantID, termsVersion string) (domain.FraudSignalConsent, error)
	WithdrawFraudSignalConsent(ctx context.Context, tenantID, reason string) error
	ReportFraudSignal(ctx context.Context, tenantID string, input domain.FraudSignalReport) (domain.FraudSignal, error)
	LookupFraudSignal(ctx context.Context, tenantID string, kind domain.FraudSignalKind, identifier string, now time.Time) (*domain.FraudSignalSummary, error)
	DisputeFraudSignal(ctx context.Context, tenantID, signalID, reason string) (domain.FraudSignal, error)
	WithdrawFraudSignal(ctx context.Context, tenantID, signalID, reason string) (domain.FraudSignal, error)
	LatestGmailConfirmation(ctx context.Context, tenantID string, now time.Time) (string, bool, error)
	CreateUser(ctx context.Context, input domain.NewUser) (domain.User, error)
	ListUsers(ctx context.Context, tenantID string) ([]domain.User, error)
	CreateMembership(ctx context.Context, input domain.NewMembership) (domain.Membership, error)
	ListMemberships(ctx context.Context, tenantID string) ([]domain.Membership, error)
	ListTeamMembers(ctx context.Context, tenantID string) ([]domain.TeamMember, error)
	UpdateMembershipRole(ctx context.Context, tenantID, membershipID string, newRole, actorRole domain.Role, actorUserID string) (domain.Membership, error)
	RevokeMembership(ctx context.Context, tenantID, membershipID string, actorRole domain.Role, actorUserID string) error
	CreateTeamInvitation(ctx context.Context, input domain.NewTeamInvitation) (domain.CreatedTeamInvitation, error)
	ListTeamInvitations(ctx context.Context, tenantID string) ([]domain.TeamInvitation, error)
	RevokeTeamInvitation(ctx context.Context, tenantID, invitationID string) error
	ResolveTeamInvitation(ctx context.Context, tokenHash [32]byte) (domain.TeamInvitationContext, bool, error)
	AcceptTeamInvitation(ctx context.Context, tokenHash [32]byte, email string, now time.Time) (domain.TeamInvitationAcceptance, error)
	EnqueueMail(ctx context.Context, msg domain.MailOutboxMessage) (domain.MailOutboxMessage, error)
	CreateAPIKey(ctx context.Context, input domain.NewAPIKey) (domain.CreatedAPIKey, error)
	ListAPIKeys(ctx context.Context, tenantID string) ([]domain.APIKey, error)
	RotateAPIKey(ctx context.Context, tenantID, keyID string) (domain.CreatedAPIKey, error)
	RevokeAPIKey(ctx context.Context, tenantID, keyID string) error
	ListAudit(ctx context.Context, tenantID string, limit, offset int) ([]domain.AuditEntry, error)
	AppendAudit(ctx context.Context, entry domain.AuditEntry) error
	CreateWebhookEndpoint(ctx context.Context, input domain.NewWebhookEndpoint) (domain.CreatedWebhookEndpoint, error)
	ListWebhookEndpoints(ctx context.Context, tenantID string) ([]domain.WebhookEndpoint, error)
	GetWebhookEndpoint(ctx context.Context, tenantID, endpointID string) (domain.WebhookEndpoint, bool, error)
	ListWebhookEvents(ctx context.Context, tenantID, status string, limit int) ([]domain.WebhookEvent, error)
	GetWebhookEvent(ctx context.Context, tenantID, eventID string) (domain.WebhookEvent, bool, error)
	ReplayWebhookEvent(ctx context.Context, tenantID, eventID string) (int, error)
	DeletePayerData(ctx context.Context, tenantID, payerID string) (domain.PayerDeletionResult, error)
	// Auth (person OTP + persistent sessions)
	CreateOTPChallenge(ctx context.Context, email, codeHashHex string, expiresAt, now time.Time, requestIP string, maxAttempts int) (domain.OTPChallenge, error)
	GetLatestActiveOTPChallenge(ctx context.Context, email string, now time.Time) (domain.OTPChallenge, bool, error)
	RegisterFailedOTPAttempt(ctx context.Context, challengeID string, now time.Time) (domain.OTPChallenge, bool, error)
	ConsumeOTPChallenge(ctx context.Context, challengeID string, now time.Time) error
	InvalidateOTPChallenges(ctx context.Context, email string, now time.Time) error
	CountRecentOTPChallenges(ctx context.Context, kind, value string, since time.Time) (int, error)
	CreatePersonSession(ctx context.Context, session domain.PersonSession, rawTokenHash [32]byte) (domain.PersonSession, error)
	GetPersonSessionByTokenHash(ctx context.Context, tokenHash [32]byte, now time.Time) (domain.PersonSession, bool, error)
	TouchPersonSession(ctx context.Context, sessionID string, now time.Time, inactivityExpiresAt time.Time) error
	RotatePersonSessionToken(ctx context.Context, sessionID string, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time, activeTenantID, activeUserID string, activeRole domain.Role, activeScopes []domain.Scope) (domain.PersonSession, error)
	UpdatePersonSessionActiveTenant(ctx context.Context, sessionID string, tenantID, userID string, role domain.Role, scopes []domain.Scope, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time) (domain.PersonSession, error)
	RevokePersonSession(ctx context.Context, sessionID string, reason string, now time.Time) error
	RevokeAllPersonSessions(ctx context.Context, email string, reason string, now time.Time) (int, error)
	ListPersonSessions(ctx context.Context, email string, now time.Time) ([]domain.PersonSession, error)
	FindUserMembershipsByEmail(ctx context.Context, email string) ([]domain.PersonMembership, error)
	EnsurePersonForEmail(ctx context.Context, email string) (domain.PersonIdentity, error)
}

type SilentTenantMetricsSource interface {
	SilentTenantMetrics(ctx context.Context) (domain.SilentTenantMetrics, error)
}

const (
	defaultVerificationWindow       = 15 * time.Minute
	defaultReceiptDistanceThreshold = 6
)

type Server struct {
	store                 APIStore
	adminToken            string
	verificationMinCents  int64
	verificationMaxCents  int64
	verificationWindow    time.Duration
	metrics               *observability.MailMetrics
	silentMetrics         SilentTenantMetricsSource
	silentPolicy          domain.SilentTenantPolicy
	now                   func() time.Time
	mailer                domain.Mailer
	auth                  *personauth.Service
	notifications         *notify.Service
	telegramWebhookSecret string
}

func New(store APIStore, adminToken string, metrics ...*observability.MailMetrics) http.Handler {
	return NewWithVerificationRange(store, adminToken, 100, 9999, metrics...)
}

func NewWithVerificationRange(store APIStore, adminToken string, minAmountCents, maxAmountCents int64, metrics ...*observability.MailMetrics) http.Handler {
	return newServer(store, adminToken, minAmountCents, maxAmountCents, nil, metrics...).routes()
}

func NewWithVerificationWindow(store APIStore, adminToken string, minAmountCents, maxAmountCents int64,
	verificationWindow time.Duration, metrics ...*observability.MailMetrics,
) http.Handler {
	server := newServer(store, adminToken, minAmountCents, maxAmountCents, nil, metrics...)
	if verificationWindow > 0 {
		server.verificationWindow = verificationWindow
	}
	return server.routes()
}

func NewWithOperationalMetrics(store APIStore, adminToken string, minAmountCents, maxAmountCents int64,
	mailMetrics *observability.MailMetrics, silentMetrics SilentTenantMetricsSource, silentPolicy domain.SilentTenantPolicy,
	mailer domain.Mailer, verificationWindow ...time.Duration,
) http.Handler {
	server := newServer(store, adminToken, minAmountCents, maxAmountCents, mailer, mailMetrics)
	server.silentMetrics = silentMetrics
	server.silentPolicy = silentPolicy
	if len(verificationWindow) > 0 && verificationWindow[0] > 0 {
		server.verificationWindow = verificationWindow[0]
	}
	return server.routes()
}

func NewWithPersonAuth(store APIStore, adminToken string, mailer domain.Mailer, metrics ...*observability.MailMetrics) http.Handler {
	return newServer(store, adminToken, 100, 9999, mailer, metrics...).routes()
}

// NewWithNotificationCenter wires the notification center, Telegram webhook
// and daily-summary settings on top of the operational metrics server.
func NewWithNotificationCenter(store APIStore, adminToken string, minAmountCents, maxAmountCents int64,
	mailMetrics *observability.MailMetrics, silentMetrics SilentTenantMetricsSource, silentPolicy domain.SilentTenantPolicy,
	mailer domain.Mailer, notifications *notify.Service, telegramWebhookSecret string, verificationWindow ...time.Duration,
) http.Handler {
	server := newServer(store, adminToken, minAmountCents, maxAmountCents, mailer, mailMetrics)
	server.silentMetrics = silentMetrics
	server.silentPolicy = silentPolicy
	server.notifications = notifications
	server.telegramWebhookSecret = telegramWebhookSecret
	if len(verificationWindow) > 0 && verificationWindow[0] > 0 {
		server.verificationWindow = verificationWindow[0]
	}
	return server.routes()
}

func newServer(store APIStore, adminToken string, minAmountCents, maxAmountCents int64, mailer domain.Mailer, metrics ...*observability.MailMetrics) *Server {
	server := &Server{
		store: store, adminToken: adminToken, verificationMinCents: minAmountCents,
		verificationMaxCents: maxAmountCents, verificationWindow: defaultVerificationWindow, now: time.Now,
		mailer: mailer,
	}
	if len(metrics) > 0 {
		server.metrics = metrics[0]
	}
	server.auth = personauth.NewService(store, mailer, server.now)
	return server
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.FS(ui.StaticFS()))))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginRequestOTP)
	mux.HandleFunc("POST /login/verify", s.loginVerifyOTP)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("POST /logout/all", s.logoutAll)
	mux.HandleFunc("GET /sessions", s.sessionsPage)
	mux.HandleFunc("POST /sessions/select-business", s.selectBusiness)
	mux.HandleFunc("GET /{$}", s.homePage)
	mux.HandleFunc("GET /dashboard", s.homePage)
	mux.HandleFunc("GET /home", s.homePage)
	// UI dashboard pages and actions (aliases for compatibility)
	for _, p := range []string{"/intents", "/dashboard/intents", "/ui/intents", "/panel/intents"} {
		mux.HandleFunc("GET "+p, s.intentsPage)
		mux.HandleFunc("POST "+p, s.intentsAction)
	}
	for _, p := range []string{"/intents/events", "/intents/stream", "/intents/sse", "/events/intents", "/sse/intents", "/stream/intents", "/live/intents", "/dashboard/intents/events", "/dashboard/intents/stream", "/events", "/sse", "/stream", "/live"} {
		mux.HandleFunc("GET "+p, s.intentsEvents)
	}
	for _, p := range []string{"/review", "/reviews", "/unmatched", "/dashboard/review", "/ui/review"} {
		mux.HandleFunc("GET "+p, s.reviewPage)
		mux.HandleFunc("POST "+p, s.reviewAction)
	}
	for _, p := range []string{"/review/reconcile", "/reconcile", "/reviews/reconcile"} {
		mux.HandleFunc("POST "+p, s.reviewAction)
	}
	for _, p := range []string{"/verifier", "/verify", "/verification", "/receipts", "/dashboard/verifier", "/ui/verifier"} {
		mux.HandleFunc("GET "+p, s.verifierPage)
		mux.HandleFunc("POST "+p, s.verifierAction)
	}
	for _, p := range []string{"/onboarding", "/setup", "/dashboard/onboarding", "/ui/onboarding"} {
		mux.HandleFunc("GET "+p, s.onboardingPage)
		mux.HandleFunc("POST "+p, s.onboardingAction)
	}
	for _, p := range []string{"/onboarding/events", "/onboarding/stream", "/onboarding/sse"} {
		mux.HandleFunc("GET "+p, s.onboardingEvents)
	}
	for _, p := range []string{"/keys", "/api-keys", "/apikeys", "/dashboard/keys", "/ui/keys"} {
		mux.HandleFunc("GET "+p, s.keysPage)
		mux.HandleFunc("POST "+p, s.keysAction)
	}
	for _, p := range []string{"/webhooks", "/dashboard/webhooks", "/ui/webhooks"} {
		mux.HandleFunc("GET "+p, s.webhooksPage)
		mux.HandleFunc("POST "+p, s.webhooksAction)
	}
	for _, p := range []string{"/audit", "/audits", "/dashboard/audit", "/ui/audit"} {
		mux.HandleFunc("GET "+p, s.auditPage)
	}
	for _, p := range []string{"/team", "/dashboard/team", "/ui/team"} {
		mux.HandleFunc("GET "+p, s.teamPage)
		mux.HandleFunc("POST "+p, s.teamAction)
	}
	mux.HandleFunc("GET /team/accept", s.teamAcceptPage)
	mux.HandleFunc("POST /team/accept", s.teamAcceptAction)
	// Notification center, channel preferences and Telegram linking.
	mux.HandleFunc("GET /notifications", s.notificationsPage)
	mux.HandleFunc("GET /notifications/events", s.notificationsEvents)
	mux.HandleFunc("POST /notifications/read", s.notificationsRead)
	mux.HandleFunc("POST /notifications/preferences", s.notificationsPreferences)
	mux.HandleFunc("POST /notifications/telegram/connect", s.telegramConnect)
	mux.HandleFunc("POST /notifications/telegram/disconnect", s.telegramDisconnect)
	mux.HandleFunc("POST /notifications/settings", s.notificationSettings)
	mux.HandleFunc("POST /webhooks/telegram", s.telegramWebhook)
	// Public payment pages (unauthenticated)
	for _, base := range []string{"/p", "/pay", "/payment", "/public"} {
		mux.HandleFunc("GET "+base+"/{token}", s.publicPaymentPage)
		for _, suffix := range []string{"/events", "/stream", "/sse", "/live"} {
			mux.HandleFunc("GET "+base+"/{token}"+suffix, s.publicPaymentEvents)
		}
	}
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("POST /v1/admin/tenants", s.adminOnly(s.createTenant))
	mux.HandleFunc("PUT /v1/admin/tenants/{id}/mail-policy", s.adminOnly(s.updateMailPolicy))
	mux.HandleFunc("PUT /v1/admin/tenants/{id}/account", s.adminOnly(s.updateTenantAccount))
	mux.HandleFunc("PATCH /v1/admin/tenants/{id}", s.adminOnly(s.updateTenantLifecycle))
	mux.HandleFunc("POST /v1/admin/tenants/{id}/inbound-address/rotate", s.adminOnly(s.rotateInboundAddress))
	mux.HandleFunc("GET /v1/admin/mail-metrics", s.adminOnly(s.mailMetrics))
	mux.HandleFunc("GET /v1/admin/silent-tenants", s.adminOnly(s.silentTenantMetrics))
	mux.HandleFunc("POST /v1/payment-intents", s.tenantScope(domain.ScopeIntentsWrite, s.createPaymentIntent))
	mux.HandleFunc("GET /v1/payment-intents", s.tenantScope(domain.ScopeIntentsRead, s.listPaymentIntents))
	mux.HandleFunc("GET /v1/payment-intents/{id}", s.tenantScope(domain.ScopeIntentsRead, s.getPaymentIntent))
	mux.HandleFunc("POST /v1/payment-intents/{id}/public-link/revoke", s.tenantScope(domain.ScopeIntentsWrite, s.revokePublicPaymentLink))
	mux.HandleFunc("GET /v1/inbound-messages", s.tenantScope(domain.ScopeIntentsRead, s.listInboundMessages))
	mux.HandleFunc("GET /v1/inbound-messages/{id}", s.tenantScope(domain.ScopeIntentsRead, s.getInboundMessage))
	mux.HandleFunc("POST /v1/verifications", s.tenantScope(domain.ScopeIntentsWrite, s.createVerification))
	mux.HandleFunc("GET /v1/risk-policy", s.tenantAdminOnly(s.getRiskPolicy))
	mux.HandleFunc("PUT /v1/risk-policy", s.tenantAdminOnly(s.updateRiskPolicy))
	mux.HandleFunc("POST /v1/payment-intents/{id}/reconciliations", s.tenantAdminOnly(s.reconcilePaymentIntent))
	mux.HandleFunc("GET /v1/fraud-signals/status", s.tenantAdminOnly(s.getFraudSignalStatus))
	mux.HandleFunc("PUT /v1/fraud-signals/consent", s.tenantAdminOnly(s.acceptFraudSignalTerms))
	mux.HandleFunc("DELETE /v1/fraud-signals/consent", s.tenantAdminOnly(s.withdrawFraudSignalConsent))
	mux.HandleFunc("POST /v1/fraud-signals", s.tenantAdminOnly(s.reportFraudSignal))
	mux.HandleFunc("POST /v1/fraud-signals/lookup", s.tenantAdminOnly(s.lookupFraudSignal))
	mux.HandleFunc("POST /v1/fraud-signals/{id}/dispute", s.tenantAdminOnly(s.disputeFraudSignal))
	mux.HandleFunc("DELETE /v1/fraud-signals/{id}", s.tenantAdminOnly(s.withdrawFraudSignal))
	mux.HandleFunc("GET /v1/gmail-confirmation", s.tenantScope(domain.ScopeIntentsRead, s.gmailConfirmation))
	mux.HandleFunc("GET /v1/accounts", s.tenantScope(domain.ScopeIntentsRead, s.listTenantAccounts))
	mux.HandleFunc("POST /v1/accounts/{id}/verification-challenge", s.tenantAdminOnly(s.createVerificationChallenge))
	mux.HandleFunc("GET /v1/api-keys", s.tenantAdminOnly(s.listAPIKeys))
	mux.HandleFunc("POST /v1/api-keys", s.tenantAdminOnly(s.createAPIKey))
	mux.HandleFunc("DELETE /v1/api-keys/{id}", s.tenantAdminOnly(s.revokeAPIKey))
	mux.HandleFunc("POST /v1/api-keys/{id}/rotate", s.tenantAdminOnly(s.rotateAPIKey))
	mux.HandleFunc("POST /v1/users", s.tenantAdminOnly(s.createUser))
	mux.HandleFunc("GET /v1/users", s.tenantAdminOnly(s.listUsers))
	mux.HandleFunc("POST /v1/memberships", s.tenantAdminOnly(s.createMembership))
	mux.HandleFunc("GET /v1/memberships", s.tenantAdminOnly(s.listMemberships))
	mux.HandleFunc("PATCH /v1/memberships/{id}", s.tenantAdminOnly(s.updateMembership))
	mux.HandleFunc("DELETE /v1/memberships/{id}", s.tenantAdminOnly(s.revokeMembership))
	mux.HandleFunc("POST /v1/invitations", s.tenantAdminOnly(s.createInvitation))
	mux.HandleFunc("GET /v1/invitations", s.tenantAdminOnly(s.listInvitations))
	mux.HandleFunc("DELETE /v1/invitations/{id}", s.tenantAdminOnly(s.revokeInvitation))
	mux.HandleFunc("GET /v1/audit", s.tenantAdminOnly(s.listAudit))
	mux.HandleFunc("DELETE /v1/payers/{payer_id}", s.tenantAdminOnly(s.deletePayer))
	mux.HandleFunc("POST /v1/webhooks", s.tenantScope(domain.ScopeWebhooksManage, s.createWebhook))
	mux.HandleFunc("GET /v1/webhooks", s.tenantScope(domain.ScopeWebhooksManage, s.listWebhooks))
	mux.HandleFunc("GET /v1/webhooks/{id}", s.tenantScope(domain.ScopeWebhooksManage, s.getWebhook))
	mux.HandleFunc("GET /v1/webhook-events", s.tenantScope(domain.ScopeWebhooksManage, s.listWebhookEvents))
	mux.HandleFunc("GET /v1/webhook-events/{id}", s.tenantScope(domain.ScopeWebhooksManage, s.getWebhookEvent))
	mux.HandleFunc("POST /v1/webhook-events/{id}/replay", s.tenantScope(domain.ScopeWebhooksManage, s.replayWebhookEvent))
	return s.withSecurityHeaders(mux)
}
