package inbound

import (
	"context"
	"crypto/sha256"
	"errors"
	"net"
	"net/mail"
	"regexp"
	"strings"
	"time"

	pagosmail "pagos/internal/mail"
	"pagos/internal/store"
)

const (
	bankDKIMDomain = "notificacionesbancolombia.com"
	bankSender     = "alertasynotificaciones@notificacionesbancolombia.com"
	bankSource     = "bancolombia"
)

var ErrUnknownTenant = errors.New("unknown inbound tenant")

type Repository interface {
	TenantByID(ctx context.Context, id string) (store.Tenant, bool, error)
	IngestBankMessage(ctx context.Context, input store.BankMessage) (store.IngestResult, error)
	RecordReview(ctx context.Context, input store.ReviewMessage) error
	SaveGmailConfirmation(ctx context.Context, tenantID, code string, receivedAt time.Time) error
}

type Service struct {
	repo     Repository
	lookup   pagosmail.LookupTXT
	resolver func(context.Context, string) ([]string, error)
	parser   pagosmail.Parser
}

func NewService(repo Repository, lookup pagosmail.LookupTXT) *Service {
	if lookup == nil {
		lookup = net.LookupTXT
	}
	return &Service{repo: repo, lookup: lookup, parser: pagosmail.NewBancolombiaV1()}
}

func NewServiceWithResolver(repo Repository) *Service {
	return &Service{
		repo:     repo,
		resolver: net.DefaultResolver.LookupTXT,
		parser:   pagosmail.NewBancolombiaV1(),
	}
}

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

	lookup := s.lookup
	if s.resolver != nil {
		lookup = func(name string) ([]string, error) {
			return s.resolver(ctx, name)
		}
	}
	authenticated, authErr := pagosmail.AuthenticateContext(ctx, raw, lookup, bankDKIMDomain, bankSender)
	if errors.Is(authErr, pagosmail.ErrTemporaryAuthentication) {
		return authErr
	}
	if authErr == nil {
		payment, parseErr := s.parser.Parse(authenticated.Message)
		reason := ""
		switch {
		case parseErr != nil:
			reason = "parser rejected authenticated bank message"
		case !originalToMatches(authenticated.Message.Header.Get("To"), tenant.RegisteredEmail):
			reason = "signed To does not match registered tenant email"
		case payment.AccountSuffix != tenant.AccountSuffix:
			reason = "destination account suffix does not match tenant"
		}
		if reason != "" {
			return s.repo.RecordReview(ctx, bankReview(tenant.ID, authenticated, payment, parseErr, reason))
		}
		bodyHash := sha256.Sum256(payment.NormalizedBody)
		_, err := s.repo.IngestBankMessage(ctx, store.BankMessage{
			TenantID:      tenant.ID,
			Source:        bankSource,
			MessageID:     payment.MessageID,
			DKIMDomain:    authenticated.Domain,
			BodyHash:      bodyHash,
			SignedHeaders: authenticated.SignedHeaders,
			FromAddress:   bankSender,
			ToAddresses:   headerAddresses(authenticated.Message.Header.Get("To")),
			Payment:       payment,
			Raw:           authenticated.Raw,
		})
		return err
	}

	gmailMessage, gmailErr := pagosmail.AuthenticateGmailConfirmationContext(ctx, raw, lookup)
	if errors.Is(gmailErr, pagosmail.ErrTemporaryAuthentication) {
		return gmailErr
	}
	if gmailErr == nil {
		body, err := pagosmail.NormalizeBody(gmailMessage)
		if err == nil {
			if code, ok := singleGmailCode(string(body)); ok {
				return s.repo.SaveGmailConfirmation(ctx, tenant.ID, code, time.Now().UTC())
			}
		}
	}
	return s.repo.RecordReview(ctx, untrustedReview(tenant.ID, raw))
}

func bankReview(tenantID string, authenticated *pagosmail.AuthenticatedMessage, payment pagosmail.Payment, parseErr error, reason string) store.ReviewMessage {
	body := payment.NormalizedBody
	if parseErr != nil || len(body) == 0 {
		body, _ = pagosmail.NormalizeBody(authenticated.Message)
	}
	if len(body) == 0 {
		body = authenticated.Raw
	}
	return store.ReviewMessage{
		TenantID:      tenantID,
		Source:        bankSource,
		MessageID:     strings.TrimSpace(authenticated.Message.Header.Get("Message-ID")),
		DKIMDomain:    authenticated.Domain,
		BodyHash:      sha256.Sum256(body),
		SignedHeaders: authenticated.SignedHeaders,
		FromAddress:   bankSender,
		ToAddresses:   headerAddresses(authenticated.Message.Header.Get("To")),
		Reason:        reason,
		Raw:           authenticated.Raw,
	}
}

func untrustedReview(tenantID string, raw []byte) store.ReviewMessage {
	review := store.ReviewMessage{
		TenantID: tenantID,
		Source:   bankSource,
		BodyHash: sha256.Sum256(raw),
		Reason:   "message is not authenticated by the trusted bank or Gmail",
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
