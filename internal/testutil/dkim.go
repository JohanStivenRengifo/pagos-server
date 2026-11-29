package testutil

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

type TestTB interface {
	Helper()
	Fatalf(format string, args ...any)
}

type SignedFixture struct {
	Raw       []byte
	LookupTXT func(domain string) ([]string, error)
}

func SignDKIM(tb TestTB, domain, from, to, date, messageID, subject, body string, headerKeys []string) SignedFixture {
	tb.Helper()
	return SignDKIMWithContentType(tb, domain, from, to, date, messageID, subject, body, "text/plain; charset=UTF-8", headerKeys)
}

func SignDKIMWithContentType(tb TestTB, domain, from, to, date, messageID, subject, body, contentType string, headerKeys []string) SignedFixture {
	tb.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatalf("generate RSA key: %v", err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		tb.Fatalf("marshal public key: %v", err)
	}
	txt := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(publicDER)

	raw := fmt.Sprintf("From: %s\r\nTo: %s\r\nDate: %s\r\nMessage-ID: %s\r\nSubject: %s\r\nContent-Type: %s\r\n\r\n%s",
		from, to, date, messageID, subject, contentType, body)
	signer, err := dkim.NewSigner(&dkim.SignOptions{
		Domain:                 domain,
		Selector:               "test",
		Signer:                 key,
		Hash:                   crypto.SHA256,
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		HeaderKeys:             headerKeys,
	})
	if err != nil {
		tb.Fatalf("create DKIM signer: %v", err)
	}
	if _, err := signer.Write([]byte(raw)); err != nil {
		tb.Fatalf("sign message: %v", err)
	}
	if err := signer.Close(); err != nil {
		tb.Fatalf("close signer: %v", err)
	}

	var signed bytes.Buffer
	signed.WriteString(signer.Signature())
	signed.WriteString(raw)
	lookup := func(name string) ([]string, error) {
		if name != "test._domainkey."+domain {
			return nil, fmt.Errorf("unexpected DNS lookup %q", name)
		}
		return []string{txt}, nil
	}
	return SignedFixture{Raw: signed.Bytes(), LookupTXT: lookup}
}

func RepeatFirstSignature(tb TestTB, raw []byte, count int) []byte {
	tb.Helper()
	lineEnd := bytes.Index(raw, []byte("\r\n"))
	if lineEnd < 0 {
		tb.Fatalf("signed message has no header line ending")
	}
	signature := raw[:lineEnd+2]
	var out bytes.Buffer
	for range count {
		out.Write(signature)
	}
	out.Write(raw)
	return out.Bytes()
}

func ContainsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}
