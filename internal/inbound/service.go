package inbound

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"pagos/internal/domain"
	pagosmail "pagos/internal/mail"
	"pagos/internal/observability"
	"pagos/internal/store"
)

const (
	bankSource     = "bancolombia"
	receivedParser = "bancolombia/recibida-llave/v1"
)

var ErrUnknownTenant = errors.New("unknown inbound tenant")

type Repository interface {
	TenantByID(ctx context.Context, id string) (store.Tenant, bool, error)
	IngestBankMessage(ctx context.Context, input store.BankMessage) (store.IngestResult, error)
	RecordReview(ctx context.Context, input store.ReviewMessage) error
	SaveGmailConfirmation(ctx context.Context, tenantID, code string, receivedAt time.Time) error
	AppendAudit(ctx context.Context, entry domain.AuditEntry) error
}

// PaymentNotifier is the optional hook that turns a matched transfer into a
// "pago confirmado" notification. The notification center implements it.
type PaymentNotifier interface {
	NotifyPaymentMatched(ctx context.Context, in domain.PaymentMatched) error
}

type Service struct {
	repo     Repository
	lookup   pagosmail.LookupTXT
	resolver func(context.Context, string) ([]string, error)
	parsers  []domain.Parser
	metrics  *observability.MailMetrics
	logger   *slog.Logger
	notifier PaymentNotifier
}

func NewService(repo Repository, lookup pagosmail.LookupTXT) *Service {
	if lookup == nil {
		lookup = net.LookupTXT
	}
	return &Service{
		repo:    repo,
		lookup:  lookup,
		parsers: []domain.Parser{pagosmail.NewBancolombiaRecibidaLlaveV1()},
		metrics: observability.NewMailMetrics(),
		logger:  slog.Default(),
	}
}

func NewServiceWithResolver(repo Repository) *Service {
	service := NewService(repo, nil)
	service.resolver = net.DefaultResolver.LookupTXT
	return service
}

func (s *Service) Metrics() *observability.MailMetrics { return s.metrics }

// SetPaymentNotifier wires the notification center after construction so the
// mail path keeps working without one.
func (s *Service) SetPaymentNotifier(notifier PaymentNotifier) { s.notifier = notifier }

func (s *Service) Ingest(ctx context.Context, tenantID string, raw []byte) error {
	if len(raw) == 0 || len(raw) > 1<<20 {
		return errors.New("invalid message size")
	}
	tenant, ok, err := s.repo.TenantByID(ctx, tenantID)
	if err != nil {
		return err
	}
	if !ok {
		return ErrUnknownTenant
	}
	if tenant.Status != domain.TenantActive {
		s.observe(pagosmail.ObservedDKIMDomains(raw), observability.OutcomeRejected, tenant.ID)
		return s.repo.RecordReview(ctx, untrustedReview(tenant.ID, raw, "TENANT_SUSPENDED", "tenant is suspended"))
	}

	lookup := s.lookup
	if s.resolver != nil {
		lookup = func(name string) ([]string, error) {
			return s.resolver(ctx, name)
		}
	}
	observed := pagosmail.ObservedDKIMDomains(raw)
	authenticated, authErr := pagosmail.AuthenticatePolicyContext(ctx, raw, lookup, effectivePolicies(tenant.MailPolicies))
	if errors.Is(authErr, pagosmail.ErrTemporaryAuthentication) {
		return authErr
	}
	if errors.Is(authErr, pagosmail.ErrDKIMBodyModified) {
		s.observe(observed, observability.OutcomeBodyModified, tenant.ID)
		return s.repo.RecordReview(ctx, untrustedReview(tenant.ID, raw, "DKIM_BODY_MODIFIED", "DKIM body hash mismatch; possible Outlook Safe Links modification"))
	}
	if authErr != nil {
		gmailMessage, gmailErr := pagosmail.AuthenticateGmailConfirmationContext(ctx, raw, lookup)
		if errors.Is(gmailErr, pagosmail.ErrTemporaryAuthentication) {
			return gmailErr
		}
		if gmailErr == nil {
			body, err := pagosmail.NormalizeBody(gmailMessage)
			if err == nil {
				if code, ok := singleGmailCode(string(body)); ok {
					s.observe(observed, observability.OutcomeAccepted, tenant.ID)
					err := s.repo.SaveGmailConfirmation(ctx, tenant.ID, code, time.Now().UTC())
					if errors.Is(err, domain.ErrTenantSuspended) {
						s.observe(observed, observability.OutcomeRejected, tenant.ID)
						return s.repo.RecordReview(ctx, untrustedReview(tenant.ID, raw, "TENANT_SUSPENDED", "tenant is suspended"))
					}
					return err
				}
			}
		}
		if looksLikeGmailConfirmation(raw) {
			s.observe(observed, observability.OutcomeRejected, tenant.ID)
			_ = s.repo.AppendAudit(ctx, domain.AuditEntry{
				TenantID: tenant.ID, ActorType: "system", Action: "onboarding.gmail_confirmation.rejected",
				TargetType: "gmail_confirmation", TargetID: tenant.ID,
				Diff: map[string]any{"reason": "invalid_dkim_or_sender", "error": gmailErr.Error()},
			})
			return s.repo.RecordReview(ctx, untrustedReview(tenant.ID, raw, "REJECTED_AUTH", "gmail forwarding confirmation without valid DKIM from Google"))
		}
		s.observe(observed, observability.OutcomeRejected, tenant.ID)
		return s.repo.RecordReview(ctx, untrustedReview(tenant.ID, raw, "REJECTED_AUTH", "message is not authenticated by an allowed From/DKIM domain pair"))
	}
	s.observe(observed, observability.OutcomeAccepted, tenant.ID)

	payment, parserVersion, parseErr := s.parse(authenticated.Raw)
	if parseErr != nil {
		return s.repo.RecordReview(ctx, bankReview(tenant.ID, authenticated, payment, parserVersion, "PARSE_FAILED", "parser rejected authenticated bank message"))
	}
	if payment.Classification == domain.IgnoredTransfer {
		return s.repo.RecordReview(ctx, bankReview(tenant.ID, authenticated, payment, parserVersion, "IGNORED", "template is not money received by transfer"))
	}
	if !originalToMatches(authenticated.Message.Header.Get("To"), tenant.RegisteredEmail) {
		return s.repo.RecordReview(ctx, bankReview(tenant.ID, authenticated, payment, parserVersion, "REVIEW", "signed To does not match registered tenant email"))
	}
	if !tenantAccountMatches(tenant, payment.AccountSuffix, payment.AccountKey) {
		return s.repo.RecordReview(ctx, bankReview(tenant.ID, authenticated, payment, parserVersion, "REJECTED_FOREIGN_ACCOUNT", "destination account number or key is not registered for tenant"))
	}
	bodyHash := sha256.Sum256(payment.NormalizedBody)
	result, err := s.repo.IngestBankMessage(ctx, store.BankMessage{
		TenantID:      tenant.ID,
		Source:        bankSource,
		ParserVersion: parserVersion,
		MessageID:     payment.MessageID,
		DKIMDomain:    authenticated.Domain,
		BodyHash:      bodyHash,
		SignedHeaders: authenticated.SignedHeaders,
		FromAddress:   authenticated.Message.Header.Get("From"),
		ToAddresses:   headerAddresses(authenticated.Message.Header.Get("To")),
		Payment:       payment,
		Raw:           authenticated.Raw,
	})
	if err != nil {
		return err
	}
	if s.notifier != nil && !result.Duplicate && result.PaymentIntentID != "" &&
		(result.Status == "MATCHED" || result.Status == "LATE_MATCHED") {
		paidAt := payment.Date
		if paidAt.IsZero() {
			paidAt = time.Now().UTC()
		}
		if notifyErr := s.notifier.NotifyPaymentMatched(ctx, domain.PaymentMatched{
			TenantID: tenant.ID, PaymentIntentID: result.PaymentIntentID,
			AmountCents: payment.AmountCents, PayerName: payment.PayerName,
			PaidAt: paidAt, Late: result.Status == "LATE_MATCHED",
		}); notifyErr != nil {
			s.logger.Warn("payment notification failed", "error", notifyErr, "tenant_id", tenant.ID)
		}
	}
	return nil
}

func (s *Service) parse(raw []byte) (domain.ParsedTransfer, string, error) {
	var lastErr error
	for _, parser := range s.parsers {
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			return domain.ParsedTransfer{}, "", err
		}
		payment, err := parser.Parse(msg)
		if err == nil {
			return payment, parser.Version(), nil
		}
		lastErr = err
	}
	return domain.ParsedTransfer{}, "", lastErr
}

func effectivePolicies(policies []domain.MailSenderPolicy) []domain.MailSenderPolicy {
	if len(policies) > 0 {
		return policies
	}
	return []domain.MailSenderPolicy{{FromDomain: "notificacionesbancolombia.com", DKIMDomain: "notificacionesbancolombia.com"}}
}

func tenantAccountMatches(tenant store.Tenant, last4, key string) bool {
	if key == "" {
		return false
	}
	for _, account := range tenant.Accounts {
		if account.Bank == "BANCOLOMBIA" && account.Last4 == last4 && strings.EqualFold(account.Key, key) {
			return true
		}
	}
	return false
}

func (s *Service) observe(domains []string, outcome observability.Outcome, tenantID string) {
	if len(domains) == 0 {
		domains = []string{"unknown"}
	}
	for _, domainName := range domains {
		s.metrics.Observe(domainName, outcome)
		s.logger.Info("mail authentication result",
			"tenant_id", tenantID,
			"outcome", string(outcome),
			"dkim_domain", domainName,
		)
	}
}

func bankReview(tenantID string, authenticated *pagosmail.AuthenticatedMessage, payment domain.ParsedTransfer, parserVersion, status, reason string) store.ReviewMessage {
	body := payment.NormalizedBody
	if len(body) == 0 {
		body, _ = pagosmail.NormalizeBody(authenticated.Message)
	}
	if len(body) == 0 {
		body = authenticated.Raw
	}
	return store.ReviewMessage{
		TenantID:       tenantID,
		Source:         bankSource,
		MessageID:      strings.TrimSpace(authenticated.Message.Header.Get("Message-ID")),
		DKIMDomain:     authenticated.Domain,
		BodyHash:       sha256.Sum256(body),
		SignedHeaders:  authenticated.SignedHeaders,
		FromAddress:    authenticated.Message.Header.Get("From"),
		ToAddresses:    headerAddresses(authenticated.Message.Header.Get("To")),
		PayerName:      payment.PayerName,
		AccountKey:     payment.AccountKey,
		Classification: string(payment.Classification),
		ParserVersion:  parserVersion,
		Status:         status,
		Reason:         reason,
		Raw:            authenticated.Raw,
	}
}

func untrustedReview(tenantID string, raw []byte, status, reason string) store.ReviewMessage {
	review := store.ReviewMessage{
		TenantID: tenantID,
		Source:   bankSource,
		BodyHash: sha256.Sum256(raw),
		Status:   status,
		Reason:   reason,
		Raw:      raw,
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		return review
	}
	review.MessageID = strings.TrimSpace(msg.Header.Get("Message-ID"))
	review.FromAddress = strings.TrimSpace(msg.Header.Get("From"))
	review.ToAddresses = headerAddresses(msg.Header.Get("To"))
	if body, err := pagosmail.NormalizeBody(msg); err == nil {
		review.BodyHash = sha256.Sum256(body)
	}
	return review
}

func originalToMatches(value, registered string) bool {
	addresses, err := mail.ParseAddressList(value)
	if err != nil || len(addresses) != 1 {
		return false
	}
	return strings.EqualFold(addresses[0].Address, registered)
}

func headerAddresses(value string) []string {
	addresses, err := mail.ParseAddressList(value)
	if err != nil {
		return []string{}
	}
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		result = append(result, strings.ToLower(address.Address))
	}
	return result
}

var gmailCodePattern = regexp.MustCompile(`\b[0-9]{6,12}\b`)

func singleGmailCode(body string) (string, bool) {
	matches := gmailCodePattern.FindAllString(body, -1)
	if len(matches) != 1 {
		return "", false
	}
	return matches[0], true
}

func looksLikeGmailConfirmation(raw []byte) bool {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	from := strings.ToLower(msg.Header.Get("From"))
	subject := strings.ToLower(msg.Header.Get("Subject"))
	return strings.Contains(from, "forwarding-noreply@google.com") || strings.Contains(subject, "gmail forwarding confirmation")
}
