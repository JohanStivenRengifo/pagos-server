package mail

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"regexp"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
	"pagos/internal/domain"
)

type LookupTXT func(domain string) ([]string, error)

type AuthenticatedMessage struct {
	Raw           []byte
	Message       *mail.Message
	Domain        string
	SignedHeaders []string
}

var (
	ErrUntrusted               = errors.New("message is not authenticated by a trusted sender")
	ErrTemporaryAuthentication = errors.New("email authentication temporarily unavailable")
	ErrDKIMBodyModified        = errors.New("DKIM body hash does not match the received message")
)

func Authenticate(raw []byte, lookup LookupTXT, trustedDomain, expectedFrom string) (*AuthenticatedMessage, error) {
	return AuthenticateContext(context.Background(), raw, lookup, trustedDomain, expectedFrom)
}

func AuthenticateContext(ctx context.Context, raw []byte, lookup LookupTXT, trustedDomain, expectedFrom string) (*AuthenticatedMessage, error) {
	from, err := mail.ParseAddress(expectedFrom)
	if err != nil {
		return nil, ErrUntrusted
	}
	at := strings.LastIndex(from.Address, "@")
	if at <= 0 || at == len(from.Address)-1 {
		return nil, ErrUntrusted
	}
	policies := []domain.MailSenderPolicy{{FromDomain: from.Address[at+1:], DKIMDomain: trustedDomain}}
	return authenticatePolicy(ctx, raw, lookup, policies, expectedFrom)
}

func AuthenticatePolicy(raw []byte, lookup LookupTXT, policies []domain.MailSenderPolicy) (*AuthenticatedMessage, error) {
	return AuthenticatePolicyContext(context.Background(), raw, lookup, policies)
}

func AuthenticatePolicyContext(ctx context.Context, raw []byte, lookup LookupTXT, policies []domain.MailSenderPolicy) (*AuthenticatedMessage, error) {
	return authenticatePolicy(ctx, raw, lookup, policies, "")
}

func authenticatePolicy(ctx context.Context, raw []byte, lookup LookupTXT, policies []domain.MailSenderPolicy, expectedFrom string) (*AuthenticatedMessage, error) {
	originals, err := ExtractOriginals(raw)
	if err != nil {
		return nil, ErrUntrusted
	}
	temporaryFailure := false
	bodyModified := false
	for _, original := range originals {
		authenticated, err := authenticateOne(ctx, original, lookup, policies, expectedFrom)
		if err == nil {
			return authenticated, nil
		}
		switch {
		case errors.Is(err, ErrTemporaryAuthentication):
			temporaryFailure = true
		case errors.Is(err, ErrDKIMBodyModified):
			bodyModified = true
		}
	}
	if temporaryFailure || ctx.Err() != nil {
		return nil, ErrTemporaryAuthentication
	}
	if bodyModified {
		return nil, ErrDKIMBodyModified
	}
	return nil, ErrUntrusted
}

func AuthenticateGmailConfirmation(raw []byte, lookup LookupTXT) (*mail.Message, error) {
	return AuthenticateGmailConfirmationContext(context.Background(), raw, lookup)
}

func AuthenticateGmailConfirmationContext(ctx context.Context, raw []byte, lookup LookupTXT) (*mail.Message, error) {
	policies := []domain.MailSenderPolicy{{FromDomain: "google.com", DKIMDomain: "google.com"}}
	authenticated, err := authenticateOne(ctx, raw, lookup, policies, "forwarding-noreply@google.com")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(strings.ToLower(authenticated.Message.Header.Get("Subject")), "gmail forwarding confirmation") {
		return nil, ErrUntrusted
	}
	return authenticated.Message, nil
}

func authenticateOne(ctx context.Context, raw []byte, lookup LookupTXT, policies []domain.MailSenderPolicy, expectedFrom string) (*AuthenticatedMessage, error) {
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			return lookup(name)
		},
		MaxVerifications: 3,
	})
	if err != nil {
		if dkim.IsTempFail(err) || ctx.Err() != nil {
			return nil, ErrTemporaryAuthentication
		}
		return nil, ErrUntrusted
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrUntrusted
	}
	from, fromErr := mail.ParseAddress(msg.Header.Get("From"))
	fromDomain := ""
	if fromErr == nil {
		if at := strings.LastIndex(from.Address, "@"); at > 0 && at < len(from.Address)-1 {
			fromDomain = strings.ToLower(from.Address[at+1:])
		}
	}
	temporaryFailure := false
	bodyModified := false
	for _, verification := range verifications {
		if verification.Err != nil {
			if dkim.IsTempFail(verification.Err) {
				temporaryFailure = true
			}
			if strings.Contains(strings.ToLower(verification.Err.Error()), "body hash did not verify") && policyMatches(fromDomain, verification.Domain, policies) {
				bodyModified = true
			}
			continue
		}
		if !policyMatches(fromDomain, verification.Domain, policies) || !signsAll(verification.HeaderKeys, "from", "to", "date", "message-id") {
			continue
		}
		if !singleCriticalHeaders(msg.Header) {
			continue
		}
		if expectedFrom != "" && (fromErr != nil || !strings.EqualFold(from.Address, expectedFrom)) {
			continue
		}
		if _, err := mail.ParseDate(msg.Header.Get("Date")); err != nil {
			continue
		}
		return &AuthenticatedMessage{
			Raw:           raw,
			Message:       msg,
			Domain:        verification.Domain,
			SignedHeaders: verification.HeaderKeys,
		}, nil
	}
	if temporaryFailure || ctx.Err() != nil {
		return nil, ErrTemporaryAuthentication
	}
	if bodyModified {
		return nil, ErrDKIMBodyModified
	}
	return nil, ErrUntrusted
}

func policyMatches(fromDomain, dkimDomain string, policies []domain.MailSenderPolicy) bool {
	if fromDomain == "" {
		return false
	}
	for _, policy := range policies {
		if strings.EqualFold(fromDomain, policy.FromDomain) && strings.EqualFold(dkimDomain, policy.DKIMDomain) {
			return true
		}
	}
	return false
}

func singleCriticalHeaders(header mail.Header) bool {
	for _, name := range []string{"From", "To", "Date", "Message-ID"} {
		if len(headerValues(header, name)) != 1 {
			return false
		}
	}
	return true
}

func headerValues(header mail.Header, name string) []string {
	var values []string
	for key, entries := range header {
		if strings.EqualFold(key, name) {
			values = append(values, entries...)
		}
	}
	return values
}

var dkimDomainPattern = regexp.MustCompile(`(?i)(?:^|;)\s*d\s*=\s*([^;\s]+)`)

func ObservedDKIMDomains(raw []byte) []string {
	originals, err := ExtractOriginals(raw)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var result []string
	for _, original := range originals {
		msg, err := mail.ReadMessage(bytes.NewReader(original))
		if err != nil {
			continue
		}
		for _, signature := range headerValues(msg.Header, "DKIM-Signature") {
			match := dkimDomainPattern.FindStringSubmatch(signature)
			if match == nil {
				continue
			}
			domainName := strings.ToLower(match[1])
			if !seen[domainName] {
				seen[domainName] = true
				result = append(result, domainName)
			}
		}
	}
	return result
}

func signsAll(headers []string, required ...string) bool {
	for _, want := range required {
		found := false
		for _, header := range headers {
			if strings.EqualFold(header, want) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
