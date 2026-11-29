package mail

import (
	"bytes"
	"context"
	"errors"
	"net/mail"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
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
)

func Authenticate(raw []byte, lookup LookupTXT, trustedDomain, expectedFrom string) (*AuthenticatedMessage, error) {
	return AuthenticateContext(context.Background(), raw, lookup, trustedDomain, expectedFrom)
}

func AuthenticateContext(ctx context.Context, raw []byte, lookup LookupTXT, trustedDomain, expectedFrom string) (*AuthenticatedMessage, error) {
	originals, err := ExtractOriginals(raw)
	if err != nil {
		return nil, ErrUntrusted
	}
	temporaryFailure := false
	for _, original := range originals {
		authenticated, err := authenticateOne(ctx, original, lookup, trustedDomain, expectedFrom)
		if err == nil {
			return authenticated, nil
		}
		if errors.Is(err, ErrTemporaryAuthentication) {
			temporaryFailure = true
		}
	}
	if temporaryFailure || ctx.Err() != nil {
		return nil, ErrTemporaryAuthentication
	}
	return nil, ErrUntrusted
}

func AuthenticateGmailConfirmation(raw []byte, lookup LookupTXT) (*mail.Message, error) {
	return AuthenticateGmailConfirmationContext(context.Background(), raw, lookup)
}

func AuthenticateGmailConfirmationContext(ctx context.Context, raw []byte, lookup LookupTXT) (*mail.Message, error) {
	authenticated, err := authenticateOne(ctx, raw, lookup, "gmail.com", "forwarding-noreply@google.com")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(strings.ToLower(authenticated.Message.Header.Get("Subject")), "gmail forwarding confirmation") {
		return nil, ErrUntrusted
	}
	return authenticated.Message, nil
}

func authenticateOne(ctx context.Context, raw []byte, lookup LookupTXT, trustedDomain, expectedFrom string) (*AuthenticatedMessage, error) {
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
	temporaryFailure := false
	for _, verification := range verifications {
		if verification.Err != nil {
			if dkim.IsTempFail(verification.Err) {
				temporaryFailure = true
			}
			continue
		}
		if !strings.EqualFold(verification.Domain, trustedDomain) || !signsAll(verification.HeaderKeys, "from", "to", "date", "message-id") {
			continue
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			continue
		}
		if !singleCriticalHeaders(msg.Header) {
			continue
		}
		from, err := mail.ParseAddress(msg.Header.Get("From"))
		if err != nil || !strings.EqualFold(from.Address, expectedFrom) {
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
	return nil, ErrUntrusted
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
