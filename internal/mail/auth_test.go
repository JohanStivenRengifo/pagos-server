package mail

import (
	"bytes"
	"errors"
	"net"
	"testing"

	"pagos/internal/domain"
	"pagos/internal/testutil"
)

const (
	bankDomain = "notificacionesbancolombia.com"
	bankFrom   = "alertasynotificaciones@notificacionesbancolombia.com"
	tenantTo   = "tenant@example.com"
	messageID  = "<bank-123@example.com>"
)

func bankFixture(t *testing.T, keys []string) testutil.SignedFixture {
	t.Helper()
	return testutil.SignDKIM(t, bankDomain, bankFrom, tenantTo,
		"Sun, 29 Nov 2026 10:00:00 -0500", messageID,
		"Movimiento en tu cuenta", "Monto: $ 100.000,00\nCuenta destino: 4321\n", keys)
}

func TestAuthenticateAcceptsFullySignedBankMessage(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})

	got, err := Authenticate(fixture.Raw, fixture.LookupTXT, bankDomain, bankFrom)
	if err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if got.Domain != bankDomain || !bytes.Equal(got.Raw, fixture.Raw) {
		t.Fatalf("unexpected authenticated message: %+v", got)
	}
}

func TestAuthenticateRejectsUntrustedDomain(t *testing.T) {
	fixture := testutil.SignDKIM(t, "attacker.example", bankFrom, tenantTo,
		"Sun, 29 Nov 2026 10:00:00 -0500", messageID, "subject", "body",
		[]string{"from", "to", "date", "message-id"})

	if _, err := Authenticate(fixture.Raw, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Authenticate() error = %v, want ErrUntrusted", err)
	}
}

func TestAuthenticateRejectsUnexpectedSender(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})

	if _, err := Authenticate(fixture.Raw, fixture.LookupTXT, bankDomain, "other@example.com"); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Authenticate() error = %v, want ErrUntrusted", err)
	}
}

func TestAuthenticateRequiresSecurityHeadersSigned(t *testing.T) {
	for _, missing := range []string{"to", "date", "message-id"} {
		t.Run(missing, func(t *testing.T) {
			keys := []string{"from", "to", "date", "message-id"}
			filtered := keys[:0]
			for _, key := range keys {
				if key != missing {
					filtered = append(filtered, key)
				}
			}
			fixture := bankFixture(t, filtered)

			if _, err := Authenticate(fixture.Raw, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrUntrusted) {
				t.Fatalf("Authenticate() error = %v, want ErrUntrusted", err)
			}
		})
	}
}

func TestAuthenticateRejectsModifiedBody(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	modified := bytes.Replace(fixture.Raw, []byte("100.000,00"), []byte("999.000,00"), 1)

	if _, err := Authenticate(modified, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrDKIMBodyModified) {
		t.Fatalf("Authenticate() error = %v, want ErrDKIMBodyModified", err)
	}
}

func TestAuthenticateRejectsModifiedSignedTo(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	modified := bytes.Replace(fixture.Raw, []byte(tenantTo), []byte("attacker@example.com"), 1)

	if _, err := Authenticate(modified, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Authenticate() error = %v, want ErrUntrusted", err)
	}
}

func TestAuthenticateRejectsDuplicateCriticalHeaders(t *testing.T) {
	for _, header := range []string{
		"From: attacker@example.com",
		"To: tenant@example.com",
		"Date: Sun, 29 Nov 2026 11:00:00 -0500",
		"Message-ID: <forged@example.com>",
	} {
		t.Run(header, func(t *testing.T) {
			fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
			raw := append([]byte(header+"\r\n"), fixture.Raw...)
			if _, err := Authenticate(raw, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrUntrusted) {
				t.Fatalf("Authenticate() error = %v, want ErrUntrusted", err)
			}
		})
	}
}

func TestAuthenticatePreservesTemporaryDNSFailures(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	lookup := func(string) ([]string, error) {
		return nil, &net.DNSError{Err: "temporary DNS failure", IsTemporary: true}
	}
	if _, err := Authenticate(fixture.Raw, lookup, bankDomain, bankFrom); !errors.Is(err, ErrTemporaryAuthentication) {
		t.Fatalf("Authenticate() error = %v, want ErrTemporaryAuthentication", err)
	}
}

func TestAuthenticateRejectsTooManySignatures(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	raw := testutil.RepeatFirstSignature(t, fixture.Raw, 4)

	if _, err := Authenticate(raw, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("Authenticate() error = %v, want ErrUntrusted", err)
	}
}

func TestAuthenticatePolicyUsesFromAndDKIMDomainPair(t *testing.T) {
	fixture := testutil.SignDKIM(t, bankDomain, "alertasynotificaciones@ayn.notificacionesbancolombia.com", tenantTo,
		"Sun, 29 Nov 2026 10:00:00 -0500", messageID, "subject", "body",
		[]string{"from", "to", "date", "message-id"})
	policies := []domain.MailSenderPolicy{{FromDomain: "ayn.notificacionesbancolombia.com", DKIMDomain: bankDomain}}
	if _, err := AuthenticatePolicy(fixture.Raw, fixture.LookupTXT, policies); err != nil {
		t.Fatalf("AuthenticatePolicy() error = %v", err)
	}
	policies[0].FromDomain = "an.notificacionesbancolombia.com"
	if _, err := AuthenticatePolicy(fixture.Raw, fixture.LookupTXT, policies); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("mismatched From policy error = %v, want ErrUntrusted", err)
	}
}

func TestAuthenticatePolicyRejectsMismatchedDKIMDomain(t *testing.T) {
	fixture := testutil.SignDKIM(t, "ayn.notificacionesbancolombia.com", "alertasynotificaciones@ayn.notificacionesbancolombia.com", tenantTo,
		"Sun, 29 Nov 2026 10:00:00 -0500", messageID, "subject", "body",
		[]string{"from", "to", "date", "message-id"})
	policies := []domain.MailSenderPolicy{{FromDomain: "ayn.notificacionesbancolombia.com", DKIMDomain: bankDomain}}
	if _, err := AuthenticatePolicy(fixture.Raw, fixture.LookupTXT, policies); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("mismatched DKIM policy error = %v, want ErrUntrusted", err)
	}
}

func TestAuthenticatePolicyDistinguishesModifiedBody(t *testing.T) {
	fixture := testutil.SignDKIM(t, bankDomain, "alertasynotificaciones@ayn.notificacionesbancolombia.com", tenantTo,
		"Sun, 29 Nov 2026 10:00:00 -0500", messageID, "subject", "original body",
		[]string{"from", "to", "date", "message-id"})
	modified := bytes.Replace(fixture.Raw, []byte("original body"), []byte("modified body"), 1)
	policies := []domain.MailSenderPolicy{{FromDomain: "ayn.notificacionesbancolombia.com", DKIMDomain: bankDomain}}
	if _, err := AuthenticatePolicy(modified, fixture.LookupTXT, policies); !errors.Is(err, ErrDKIMBodyModified) {
		t.Fatalf("AuthenticatePolicy() error = %v, want ErrDKIMBodyModified", err)
	}
}

func TestObservedDKIMDomainsIncludesRejectedSignatures(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	got := ObservedDKIMDomains(fixture.Raw)
	if len(got) != 1 || got[0] != bankDomain {
		t.Fatalf("ObservedDKIMDomains() = %v", got)
	}
}

func TestAuthenticateGmailConfirmation(t *testing.T) {
	fixture := testutil.SignDKIM(t, "google.com", "forwarding-noreply@google.com", "t_secret@in.example.com",
		"Sun, 29 Nov 2026 10:00:00 -0500", "<gmail-123@google.com>",
		"Gmail Forwarding Confirmation", "Your confirmation code is 12345678.",
		[]string{"from", "to", "date", "message-id"})

	msg, err := AuthenticateGmailConfirmation(fixture.Raw, fixture.LookupTXT)
	if err != nil {
		t.Fatalf("AuthenticateGmailConfirmation() error = %v", err)
	}
	if msg.Header.Get("Subject") != "Gmail Forwarding Confirmation" {
		t.Fatalf("unexpected subject %q", msg.Header.Get("Subject"))
	}
}

func TestAuthenticateGmailConfirmationRejectsForgedSender(t *testing.T) {
	fixture := testutil.SignDKIM(t, "google.com", "attacker@gmail.com", "t_secret@in.example.com",
		"Sun, 29 Nov 2026 10:00:00 -0500", "<gmail-123@google.com>",
		"Gmail Forwarding Confirmation", "12345678",
		[]string{"from", "to", "date", "message-id"})

	if _, err := AuthenticateGmailConfirmation(fixture.Raw, fixture.LookupTXT); !errors.Is(err, ErrUntrusted) {
		t.Fatalf("AuthenticateGmailConfirmation() error = %v, want ErrUntrusted", err)
	}
}
