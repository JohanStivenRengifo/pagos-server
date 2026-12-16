package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
	"pagos/internal/observability"
	"pagos/internal/store"
)

type fakeStore struct {
	pingErr                      error
	tenants                      map[string]store.Tenant
	created                      store.CreatedTenant
	createErr                    error
	intents                      map[string]store.PaymentIntent
	createIntentErr              error
	lastIntentTenant             string
	lastIntentInput              domain.NewPaymentIntent
	intentListSequence           [][]domain.PaymentIntent
	lastIntentState              domain.IntentState
	riskRulesByIntent            map[string][]domain.TriggeredRiskRule
	listIntentCalls              int
	inbound                      map[string]store.InboundMessage
	gmailCode                    string
	gmailOK                      bool
	mailPolicies                 map[string][]store.MailSenderPolicy
	accountKeys                  map[string]string
	resolutions                  map[string]domain.APIKeyResolution
	users                        map[string][]domain.User
	memberships                  map[string][]domain.Membership
	apiKeys                      map[string][]domain.APIKey
	audit                        map[string][]domain.AuditEntry
	accounts                     map[string][]domain.TenantAccount
	lifecycleTenant              domain.Tenant
	lifecycleInput               domain.TenantLifecycleUpdate
	rotatedAddress               string
	rotationOverlap              int64
	challenge                    domain.VerificationChallenge
	challengeTenant              string
	challengeAccount             string
	onboardingWizards            map[string]domain.OnboardingWizard
	branding                     map[string]domain.TenantBranding
	revoked                      map[string]bool
	metrics                      *observability.MailMetrics
	webhookEndpoints             map[string][]domain.WebhookEndpoint
	webhookEvents                map[string][]domain.WebhookEvent
	replayGeneration             int
	replayTenant                 string
	deleteResult                 domain.PayerDeletionResult
	deleteErr                    error
	lastDeleteTenant             string
	lastDeletePayer              string
	verificationResult           domain.VerificationResult
	verificationErr              error
	lastVerificationTenant       string
	lastVerificationRequest      domain.VerificationRequest
	lastVerificationPolicy       domain.VerificationPolicy
	publicPayments               map[string]domain.PublicPayment
	publicPaymentGetCalls        int
	publicPaymentErrAt           int
	publicPaymentErr             error
	riskPolicy                   domain.RiskPolicy
	riskPolicyErr                error
	lastRiskPolicyTenant         string
	reconciliationResult         domain.ReconciliationResult
	reconciliationErr            error
	lastReconciliationTenant     string
	lastReconciliationIntentID   string
	lastReconciliationTransferID string
	lastReconciliationReason     string
	fraudStatus                  domain.FraudSignalNetworkStatus
	fraudStatusErr               error
	fraudConsent                 domain.FraudSignalConsent
	fraudConsentErr              error
	fraudReport                  domain.FraudSignal
	fraudReportErr               error
	fraudSummary                 *domain.FraudSignalSummary
	fraudLookupErr               error
	fraudChange                  domain.FraudSignal
	fraudChangeErr               error
	lastFraudTenant              string
	lastFraudTerms               string
	lastFraudReport              domain.FraudSignalReport
	lastFraudKind                domain.FraudSignalKind
	lastFraudIdentifier          string
	lastFraudSignalID            string
	lastFraudReason              string
	lastFraudAction              string
	rateWindows                  map[string]fakeRateWindow
	rateLimitCalls               int
	rateLimitErr                 error
	// auth
	otpChallenges  []domain.OTPChallenge
	personSessions map[[32]byte]domain.PersonSession
	sessionsByID   map[string]domain.PersonSession
	authRateCounts map[string]int
	// team
	teamInvitations   map[string][]domain.TeamInvitation
	invitationsByHash map[string]domain.TeamInvitation
	mailOutbox        []domain.MailOutboxMessage
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		tenants: map[string]store.Tenant{
			"key-a": {ID: "11111111-1111-4111-8111-111111111111", Status: domain.TenantActive, RegisteredEmail: "a@example.com", AccountSuffix: "4321"},
			"key-b": {ID: "22222222-2222-4222-8222-222222222222", Status: domain.TenantActive, RegisteredEmail: "b@example.com", AccountSuffix: "9876"},
		},
		intents: map[string]store.PaymentIntent{
			"33333333-3333-4333-8333-333333333333": {ID: "33333333-3333-4333-8333-333333333333", TenantID: "11111111-1111-4111-8111-111111111111", ExpectedAmountCents: 100001, Status: "PENDING", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)},
		},
		inbound: map[string]store.InboundMessage{
			"44444444-4444-4444-8444-444444444444": {ID: "44444444-4444-4444-8444-444444444444", TenantID: "11111111-1111-4111-8111-111111111111", Source: "bancolombia", Status: "REVIEW", RawMessage: []byte("raw-a"), ReceivedAt: time.Now()},
		},
		gmailCode:    "12345678",
		gmailOK:      true,
		mailPolicies: make(map[string][]store.MailSenderPolicy),
		accountKeys:  make(map[string]string),
		accounts: map[string][]domain.TenantAccount{
			"11111111-1111-4111-8111-111111111111": {{ID: "15151515-1515-4151-8151-151515151515", TenantID: "11111111-1111-4111-8111-111111111111", Bank: "BANCOLOMBIA", Last4: "4321", Key: "3000000000", Verified: true}},
		},
		resolutions: map[string]domain.APIKeyResolution{
			"key-a":         {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Scopes: []domain.Scope{domain.ScopeAdmin, domain.ScopeIntentsRead, domain.ScopeIntentsWrite}},
			"key-b":         {Tenant: store.Tenant{Status: domain.TenantActive, ID: "22222222-2222-4222-8222-222222222222"}, KeyID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Scopes: []domain.Scope{domain.ScopeAdmin, domain.ScopeIntentsRead, domain.ScopeIntentsWrite}},
			"key-read":      {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Scopes: []domain.Scope{domain.ScopeIntentsRead}},
			"key-write":     {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Scopes: []domain.Scope{domain.ScopeIntentsWrite}},
			"key-webhooks":  {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "56565656-5656-4565-8565-565656565656", Scopes: []domain.Scope{domain.ScopeWebhooksManage}},
			"key-cashier":   {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", Scopes: []domain.Scope{domain.ScopeAdmin}, UserID: "99999999-9999-4999-8999-999999999999", Role: domain.RoleCashier},
			"key-owner":     {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "ffffffff-ffff-4fff-8fff-ffffffffffff", Scopes: []domain.Scope{domain.ScopeAdmin}, UserID: "11111111-1111-4111-8111-111111111112", Role: domain.RoleOwner},
			"key-admin":     {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "abababab-abab-4bab-8bab-abababababab", Scopes: []domain.Scope{domain.ScopeAdmin}, UserID: "acacacac-acac-4cac-8cac-acacacacacac", Role: domain.RoleAdmin},
			"key-orphan":    {Tenant: store.Tenant{Status: domain.TenantActive, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "12121212-1212-4212-8212-121212121212", Scopes: []domain.Scope{domain.ScopeAdmin}, UserID: "13131313-1313-4313-8313-131313131313"},
			"key-suspended": {Tenant: store.Tenant{Status: domain.TenantSuspended, ID: "11111111-1111-4111-8111-111111111111"}, KeyID: "14141414-1414-4414-8414-141414141414", Scopes: []domain.Scope{domain.ScopeAdmin}},
		},
		users:             make(map[string][]domain.User),
		memberships:       make(map[string][]domain.Membership),
		apiKeys:           make(map[string][]domain.APIKey),
		audit:             make(map[string][]domain.AuditEntry),
		revoked:           make(map[string]bool),
		metrics:           observability.NewMailMetrics(),
		webhookEndpoints:  make(map[string][]domain.WebhookEndpoint),
		webhookEvents:     make(map[string][]domain.WebhookEvent),
		publicPayments:    make(map[string]domain.PublicPayment),
		rateWindows:       make(map[string]fakeRateWindow),
		personSessions:    make(map[[32]byte]domain.PersonSession),
		sessionsByID:      make(map[string]domain.PersonSession),
		authRateCounts:    make(map[string]int),
		onboardingWizards: make(map[string]domain.OnboardingWizard),
		branding:          make(map[string]domain.TenantBranding),
		teamInvitations:   make(map[string][]domain.TeamInvitation),
		invitationsByHash: make(map[string]domain.TeamInvitation),
		riskRulesByIntent: make(map[string][]domain.TriggeredRiskRule),
	}
}

func (f *fakeStore) Ping(context.Context) error { return f.pingErr }

func (f *fakeStore) TenantByAPIKey(_ context.Context, key string) (store.Tenant, bool, error) {
	tenant, ok := f.tenants[key]
	return tenant, ok, nil
}

func (f *fakeStore) CreateTenant(_ context.Context, input store.NewTenant) (store.CreatedTenant, error) {
	if input.InboundDomain == "bad_domain" {
		return store.CreatedTenant{}, store.ErrInvalidInput
	}
	f.created = store.CreatedTenant{Tenant: store.Tenant{Status: domain.TenantActive, ID: "tenant-new", RegisteredEmail: input.RegisteredEmail, AccountSuffix: input.AccountSuffix, EmailProvider: input.EmailProvider}, InboundAddress: "t_secret@in.example.com", APIKey: "new-key"}
	return f.created, f.createErr
}

func (f *fakeStore) UpdateMailPolicy(_ context.Context, tenantID string, policies []store.MailSenderPolicy) error {
	f.mailPolicies[tenantID] = policies
	return nil
}

func (f *fakeStore) UpsertTenantAccount(_ context.Context, tenantID, bank, last4, key string) error {
	f.accountKeys[tenantID] = key
	return nil
}

func (f *fakeStore) CreatePaymentIntent(ctx context.Context, tenantID, _ string, baseAmountCents int64, _ time.Duration) (store.PaymentIntent, error) {
	f.lastIntentTenant = tenantID
	if f.createIntentErr != nil {
		return store.PaymentIntent{}, f.createIntentErr
	}
	amount := int64(100001)
	if baseAmountCents > 0 {
		amount = baseAmountCents + 1
	}
	token := "public-token-intent-new"
	intent := store.PaymentIntent{ID: "intent-new", TenantID: tenantID, ExpectedAmountCents: amount, Status: "PENDING", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), PublicToken: token}
	if f.publicPayments == nil {
		f.publicPayments = make(map[string]domain.PublicPayment)
	}
	if f.accounts == nil {
	} else if accs, ok := f.accounts[tenantID]; ok && len(accs) > 0 {
		f.publicPayments[token] = domain.PublicPayment{Intent: intent, Bank: accs[0].Bank, AccountLast4: accs[0].Last4, BankKey: accs[0].Key}
	} else {
		f.publicPayments[token] = domain.PublicPayment{Intent: intent}
	}
	return intent, nil
}

func (f *fakeStore) CreatePaymentIntentDetailed(ctx context.Context, input domain.NewPaymentIntent) (store.PaymentIntent, error) {
	f.lastIntentInput = input
	intent, err := f.CreatePaymentIntent(ctx, input.TenantID, input.IdempotencyKey, input.BaseAmountCents, input.TTL)
	if err != nil {
		return store.PaymentIntent{}, err
	}
	intent.Concept = input.Concept
	intent.CustomerName = input.CustomerName
	intent.CustomerPhone = input.CustomerPhone
	return intent, nil
}

func (f *fakeStore) GetPaymentIntent(_ context.Context, tenantID, id string) (store.PaymentIntent, bool, error) {
	intent, ok := f.intents[id]
	if !ok || intent.TenantID != tenantID {
		return store.PaymentIntent{}, false, nil
	}
	return intent, true, nil
}

func (f *fakeStore) GetPublicPayment(_ context.Context, token string) (domain.PublicPayment, bool, error) {
	f.publicPaymentGetCalls++
	if f.publicPaymentErr != nil && f.publicPaymentErrAt > 0 && f.publicPaymentGetCalls == f.publicPaymentErrAt {
		return domain.PublicPayment{}, false, f.publicPaymentErr
	}
	if f.publicPayments == nil {
		f.publicPayments = make(map[string]domain.PublicPayment)
	}
	if pp, ok := f.publicPayments[token]; ok {
		return pp, true, nil
	}
	for _, intent := range f.intents {
		if intent.PublicToken != "" && intent.PublicToken == token {
			pp := domain.PublicPayment{Intent: intent}
			if accs, ok := f.accounts[intent.TenantID]; ok && len(accs) > 0 {
				pp.Bank = accs[0].Bank
				pp.AccountLast4 = accs[0].Last4
				pp.BankKey = accs[0].Key
			}
			return pp, true, nil
		}
	}
	return domain.PublicPayment{}, false, nil
}

func (f *fakeStore) RevokePublicPaymentLink(_ context.Context, tenantID, intentID string) (string, error) {
	if f.publicPayments == nil {
		f.publicPayments = make(map[string]domain.PublicPayment)
	}
	newToken := "revoked-token-" + intentID
	for tok, pp := range f.publicPayments {
		if pp.Intent.ID == intentID && pp.Intent.TenantID == tenantID {
			delete(f.publicPayments, tok)
			pp.Intent.PublicToken = newToken
			f.publicPayments[newToken] = pp
			if intent, ok := f.intents[intentID]; ok {
				intent.PublicToken = newToken
				f.intents[intentID] = intent
			}
			return newToken, nil
		}
	}
	if intent, ok := f.intents[intentID]; ok && intent.TenantID == tenantID {
		intent.PublicToken = newToken
		f.intents[intentID] = intent
		return newToken, nil
	}
	return "", fmt.Errorf("not found")
}

func (f *fakeStore) ListPaymentIntents(_ context.Context, tenantID string, _, _ int) ([]store.PaymentIntent, error) {
	f.listIntentCalls++
	var result []store.PaymentIntent
	for _, intent := range f.intents {
		if intent.TenantID == tenantID {
			result = append(result, intent)
		}
	}
	return result, nil
}

func (f *fakeStore) ListPaymentIntentsByState(_ context.Context, tenantID string, state domain.IntentState, _, _ int) ([]store.PaymentIntent, error) {
	f.lastIntentState = state
	if len(f.intentListSequence) > 0 {
		next := f.intentListSequence[0]
		f.intentListSequence = f.intentListSequence[1:]
		return next, nil
	}
	now := time.Now()
	var result []store.PaymentIntent
	for _, intent := range f.intents {
		if intent.TenantID != tenantID {
			continue
		}
		if state != "" && domain.PaymentIntentState(intent, now) != state {
			continue
		}
		result = append(result, intent)
	}
	return result, nil
}

func (f *fakeStore) LatestRiskRulesForIntent(_ context.Context, tenantID, intentID string) ([]domain.TriggeredRiskRule, error) {
	return f.riskRulesByIntent[intentID], nil
}

func (f *fakeStore) PaymentIntentConcept(_ context.Context, tenantID, intentID string) (string, error) {
	if intent, ok := f.intents[intentID]; ok && intent.TenantID == tenantID {
		return intent.Concept, nil
	}
	return "", nil
}

func (f *fakeStore) GetInboundMessage(_ context.Context, tenantID, id string) (store.InboundMessage, bool, error) {
	message, ok := f.inbound[id]
	if !ok || message.TenantID != tenantID {
		return store.InboundMessage{}, false, nil
	}
	return message, true, nil
}

func (f *fakeStore) ListInboundMessages(_ context.Context, tenantID, _ string, _, _ int) ([]store.InboundMessage, error) {
	var result []store.InboundMessage
	for _, message := range f.inbound {
		if message.TenantID == tenantID {
			result = append(result, message)
		}
	}
	return result, nil
}

func (f *fakeStore) DeletePayerData(_ context.Context, tenantID, payerID string) (domain.PayerDeletionResult, error) {
	f.lastDeleteTenant = tenantID
	f.lastDeletePayer = payerID
	return f.deleteResult, f.deleteErr
}

func (f *fakeStore) CreateVerification(_ context.Context, tenantID string, request domain.VerificationRequest, policy domain.VerificationPolicy) (domain.VerificationResult, error) {
	f.lastVerificationTenant = tenantID
	f.lastVerificationRequest = request
	f.lastVerificationPolicy = policy
	if f.verificationErr != nil {
		return domain.VerificationResult{}, f.verificationErr
	}
	result := f.verificationResult
	if result.ID == "" {
		result.ID = "55555555-5555-4555-8555-555555555555"
	}
	if result.Status == "" {
		result.Status = domain.VerificationVerified
	}
	if result.CreatedAt.IsZero() {
		result.CreatedAt = time.Now().UTC()
	}
	return result, nil
}

func (f *fakeStore) GetRiskPolicy(_ context.Context, tenantID string) (domain.RiskPolicy, error) {
	f.lastRiskPolicyTenant = tenantID
	if f.riskPolicyErr != nil {
		return domain.RiskPolicy{}, f.riskPolicyErr
	}
	if !f.riskPolicy.Valid() {
		return domain.DefaultRiskPolicy(), nil
	}
	return f.riskPolicy, nil
}

func (f *fakeStore) UpdateRiskPolicy(_ context.Context, tenantID string, policy domain.RiskPolicy) (domain.RiskPolicy, error) {
	f.lastRiskPolicyTenant = tenantID
	if f.riskPolicyErr != nil {
		return domain.RiskPolicy{}, f.riskPolicyErr
	}
	f.riskPolicy = policy
	return policy, nil
}

func (f *fakeStore) ReconcilePaymentIntent(_ context.Context, tenantID, intentID, transferID, reason string) (domain.ReconciliationResult, error) {
	f.lastReconciliationTenant = tenantID
	f.lastReconciliationIntentID = intentID
	f.lastReconciliationTransferID = transferID
	f.lastReconciliationReason = reason
	if f.reconciliationErr != nil {
		return domain.ReconciliationResult{}, f.reconciliationErr
	}
	result := f.reconciliationResult
	if result.ID == "" {
		result.ID = "77777777-7777-4777-8777-777777777777"
	}
	result.PaymentIntentID = intentID
	result.InboundMessageID = transferID
	result.Reason = reason
	if result.Status == "" {
		result.Status = "MATCHED"
	}
	if result.CreatedAt.IsZero() {
		result.CreatedAt = time.Now().UTC()
	}
	return result, nil
}

func (f *fakeStore) LatestGmailConfirmation(_ context.Context, tenantID string, _ time.Time) (string, bool, error) {
	return f.gmailCode, f.gmailOK && tenantID == "11111111-1111-4111-8111-111111111111", nil
}

func request(t *testing.T, handler http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func TestHealthChecksDatabase(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/health", "", "").Code; got != http.StatusOK {
		t.Fatalf("health status = %d", got)
	}
	fake.pingErr = errors.New("database down")
	if got := request(t, handler, http.MethodGet, "/v1/health", "", "").Code; got != http.StatusServiceUnavailable {
		t.Fatalf("unhealthy status = %d", got)
	}
}

func TestAdminCreationRequiresAdminToken(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin)
	body := `{"registered_email":"new@example.com","account_suffix":"4321","account_key":"3000000000","inbound_domain":"in.example.com"}`
	if got := request(t, handler, http.MethodPost, "/v1/admin/tenants", "", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("missing admin token status = %d", got)
	}
	if got := request(t, handler, http.MethodPost, "/v1/admin/tenants", "wrong", body).Code; got != http.StatusUnauthorized {
		t.Fatalf("wrong admin token status = %d", got)
	}
	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", admin, body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create tenant status = %d, body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["inbound_address"] != "t_secret@in.example.com" || payload["api_key"] != "new-key" {
		t.Fatalf("create tenant payload = %+v", payload)
	}
}

func TestTenantEndpointsRequireAPIKey(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", "", "").Code; got != http.StatusUnauthorized {
		t.Fatalf("missing API key status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents", "wrong", "").Code; got != http.StatusUnauthorized {
		t.Fatalf("wrong API key status = %d", got)
	}
}

func TestCreatePaymentIntentRequiresIdempotencyKey(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000,"expires_in_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("missing idempotency key status = %d", response.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000,"expires_in_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "order-1")
	req.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusCreated || fake.lastIntentTenant != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("create intent status=%d tenant=%q body=%s", response.Code, fake.lastIntentTenant, response.Body.String())
	}
}

func TestCreatePaymentIntentMapsExhaustionToConflict(t *testing.T) {
	fake := newFakeStore()
	fake.createIntentErr = store.ErrNoUniqueAmount
	handler := New(fake, "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000,"expires_in_seconds":3600}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "order-1")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusConflict {
		t.Fatalf("exhaustion status = %d", response.Code)
	}
}

func TestTenantCannotReadAnotherTenantsRecords(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents/33333333-3333-4333-8333-333333333333", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("cross-tenant intent status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/inbound-messages/44444444-4444-4444-8444-444444444444", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("cross-tenant message status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents/33333333-3333-4333-8333-333333333333", "key-a", "").Code; got != http.StatusOK {
		t.Fatalf("own intent status = %d", got)
	}
}

func TestInboundListOmitsRawEmailButDetailIncludesIt(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	list := request(t, handler, http.MethodGet, "/v1/inbound-messages", "key-a", "")
	if list.Code != http.StatusOK {
		t.Fatalf("list status = %d", list.Code)
	}
	if strings.Contains(list.Body.String(), "raw_message") || strings.Contains(list.Body.String(), "cmF3LWE") {
		t.Fatalf("list response contains raw email: %s", list.Body.String())
	}
	detail := request(t, handler, http.MethodGet, "/v1/inbound-messages/44444444-4444-4444-8444-444444444444", "key-a", "")
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "raw_message") || !strings.Contains(detail.Body.String(), "cmF3LWE") {
		t.Fatalf("detail response missing raw email: status=%d body=%s", detail.Code, detail.Body.String())
	}
}

func TestGmailConfirmationIsTenantScoped(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/gmail-confirmation", "key-a", "").Code; got != http.StatusOK {
		t.Fatalf("own Gmail code status = %d", got)
	}
	if got := request(t, handler, http.MethodGet, "/v1/gmail-confirmation", "key-b", "").Code; got != http.StatusNotFound {
		t.Fatalf("other tenant Gmail code status = %d", got)
	}
}

func TestSensitiveResponsesDisableCaching(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	response := request(t, handler, http.MethodGet, "/v1/payment-intents/33333333-3333-4333-8333-333333333333", "key-a", "")
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status=%d cache=%q", response.Code, response.Header().Get("Cache-Control"))
	}
}

func TestCreateTenantReturnsOutlookWarning(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	body := `{"registered_email":"outlook@example.com","account_suffix":"1111","account_key":"3000000000","inbound_domain":"in.example.com","email_provider":"OUTLOOK","intent_ttl_seconds":900,"grace_window_seconds":1200}`
	response := request(t, handler, http.MethodPost, "/v1/admin/tenants", "admin-token-1234567890123456789012", body)
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["outlook_warning"] != true {
		t.Fatalf("outlook_warning = %v", payload["outlook_warning"])
	}
}

func TestInvalidUUIDAndDomainReturnBadRequest(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	if got := request(t, handler, http.MethodGet, "/v1/payment-intents/not-a-uuid", "key-a", "").Code; got != http.StatusBadRequest {
		t.Fatalf("invalid UUID status = %d", got)
	}
	body := `{"registered_email":"bad@example.com","account_suffix":"1111","account_key":"3000000000","inbound_domain":"bad_domain"}`
	if got := request(t, handler, http.MethodPost, "/v1/admin/tenants", "admin-token-1234567890123456789012", body).Code; got != http.StatusBadRequest {
		t.Fatalf("invalid domain status = %d", got)
	}
}

func TestMailPolicyAndMetricsEndpoints(t *testing.T) {
	fake := newFakeStore()
	fake.metrics.Observe("notificacionesbancolombia.com", observability.OutcomeAccepted)
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin, fake.metrics)
	body := `{"policies":[{"from_domain":"ayn.notificacionesbancolombia.com","dkim_domain":"notificacionesbancolombia.com"}]}`
	response := request(t, handler, http.MethodPut, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111/mail-policy", admin, body)
	if response.Code != http.StatusOK || len(fake.mailPolicies["11111111-1111-4111-8111-111111111111"]) != 1 {
		t.Fatalf("policy status=%d policies=%+v", response.Code, fake.mailPolicies)
	}
	response = request(t, handler, http.MethodGet, "/v1/admin/mail-metrics", admin, "")
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "notificacionesbancolombia.com") {
		t.Fatalf("metrics status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestAdminOnlyEndpointsRejectNonAdminCredentials(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin, fake.metrics)
	for _, path := range []string{"/v1/admin/mail-metrics", "/v1/admin/tenants/11111111-1111-4111-8111-111111111111/mail-policy"} {
		for _, token := range []string{"", "wrong", "key-a"} {
			method := http.MethodGet
			body := ""
			if strings.HasSuffix(path, "/mail-policy") {
				method = http.MethodPut
				body = `{"policies":[{"from_domain":"ayn.notificacionesbancolombia.com","dkim_domain":"notificacionesbancolombia.com"}]}`
			}
			if response := request(t, handler, method, path, token, body); response.Code != http.StatusUnauthorized {
				t.Fatalf("path=%s token=%q status=%d", path, token, response.Code)
			}
		}
	}
}

func TestAdminAccountEndpointUpdatesRegisteredKey(t *testing.T) {
	fake := newFakeStore()
	admin := "admin-token-1234567890123456789012"
	handler := New(fake, admin)
	body := `{"bank":"BANCOLOMBIA","acct_last4":"1111","account_key":"3000000000"}`
	response := request(t, handler, http.MethodPut, "/v1/admin/tenants/11111111-1111-4111-8111-111111111111/account", admin, body)
	if response.Code != http.StatusOK || fake.accountKeys["11111111-1111-4111-8111-111111111111"] != "3000000000" {
		t.Fatalf("status=%d keys=%+v", response.Code, fake.accountKeys)
	}
}

func TestCreatePaymentIntentAllowsTenantDefaultExpiry(t *testing.T) {
	fake := newFakeStore()
	handler := New(fake, "admin-token-1234567890123456789012")
	req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(`{"base_amount_cents":100000}`))
	req.Header.Set("Authorization", "Bearer key-a")
	req.Header.Set("Idempotency-Key", "default-ttl")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusCreated {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestHandlersRejectMalformedOversizedAndUnknownJSON(t *testing.T) {
	handler := New(newFakeStore(), "admin-token-1234567890123456789012")
	for _, body := range []string{`{`, `{"base_amount_cents":1,"expires_in_seconds":3600,"unknown":true}`, strings.Repeat("x", 16<<10)} {
		req := httptest.NewRequest(http.MethodPost, "/v1/payment-intents", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer key-a")
		req.Header.Set("Idempotency-Key", "order-1")
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("invalid body status = %d, size=%d", response.Code, len(body))
		}
	}
}
