package mail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"mime/multipart"
	"testing"
)

func forwardedFixture(t *testing.T, original []byte, inline bool) []byte {
	t.Helper()
	if inline {
		body := "An email has been forwarded to you.\r\n\r\n---------- Forwarded message ---------\r\n" + string(original)
		return []byte("From: tenant@gmail.com\r\nTo: t_secret@in.example.com\r\nSubject: Fwd: bank alert\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body)
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreatePart(textprotoMIMEHeader("message/rfc822", "", "original"))
	if err != nil {
		t.Fatalf("create MIME part: %v", err)
	}
	if _, err := part.Write(original); err != nil {
		t.Fatalf("write MIME part: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close MIME writer: %v", err)
	}
	return []byte("From: tenant@gmail.com\r\nTo: t_secret@in.example.com\r\nSubject: Fwd: bank alert\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=" + writer.Boundary() + "\r\n\r\n" + body.String())
}

func textprotoMIMEHeader(contentType, encoding, disposition string) map[string][]string {
	h := map[string][]string{"Content-Type": {contentType}}
	if encoding != "" {
		h["Content-Transfer-Encoding"] = []string{encoding}
	}
	if disposition != "" {
		h["Content-Disposition"] = []string{`attachment; filename="original.eml"`}
	}
	return h
}

func TestExtractOriginalsAuthenticatesRFC822Attachment(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	wrapper := forwardedFixture(t, fixture.Raw, false)

	got, err := Authenticate(wrapper, fixture.LookupTXT, bankDomain, bankFrom)
	if err != nil {
		t.Fatalf("Authenticate(wrapper) error = %v", err)
	}
	if !bytes.Equal(got.Raw, fixture.Raw) {
		t.Fatal("authenticated bytes are not the attached original")
	}
}

func TestExtractOriginalsAuthenticatesInlineForwardedBlock(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	wrapper := forwardedFixture(t, fixture.Raw, true)

	got, err := Authenticate(wrapper, fixture.LookupTXT, bankDomain, bankFrom)
	if err != nil {
		t.Fatalf("Authenticate(wrapper) error = %v", err)
	}
	if !bytes.Equal(got.Raw, fixture.Raw) {
		t.Fatal("authenticated bytes are not the inline original")
	}
}

func TestExtractOriginalsRejectsModifiedAttachment(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	modified := bytes.Replace(fixture.Raw, []byte("100.000,00"), []byte("999.000,00"), 1)
	wrapper := forwardedFixture(t, modified, false)

	if _, err := Authenticate(wrapper, fixture.LookupTXT, bankDomain, bankFrom); !errors.Is(err, ErrDKIMBodyModified) {
		t.Fatalf("Authenticate(wrapper) error = %v, want ErrDKIMBodyModified", err)
	}
}

func TestExtractOriginalsIgnoresWrapperHeaders(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	wrapper := bytes.Replace(forwardedFixture(t, fixture.Raw, false), []byte("tenant@gmail.com"), []byte("attacker@gmail.com"), 1)

	if _, err := Authenticate(wrapper, fixture.LookupTXT, bankDomain, bankFrom); err != nil {
		t.Fatalf("wrapper headers must not replace original headers: %v", err)
	}
}

func TestExtractOriginalsBoundsNestedMessages(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	raw := forwardedFixture(t, fixture.Raw, false)
	for i := 0; i < 5; i++ {
		raw = forwardedFixture(t, raw, false)
	}

	originals, err := ExtractOriginals(raw)
	if err != nil {
		t.Fatalf("ExtractOriginals() error = %v", err)
	}
	if len(originals) > 4 {
		t.Fatalf("got %d originals, want at most direct + 3 nested", len(originals))
	}
}

func TestExtractOriginalsDecodesCaseInsensitiveBase64(t *testing.T) {
	fixture := bankFixture(t, []string{"from", "to", "date", "message-id"})
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, err := writer.CreatePart(textprotoMIMEHeader("message/rfc822", "Base64", "original"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(base64.StdEncoding.EncodeToString(fixture.Raw))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	wrapper := []byte("From: tenant@gmail.com\r\nTo: t_secret@in.example.com\r\nSubject: Fwd\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=" + writer.Boundary() + "\r\n\r\n" + body.String())
	if _, err := Authenticate(wrapper, fixture.LookupTXT, bankDomain, bankFrom); err != nil {
		t.Fatalf("Authenticate(wrapper) error = %v", err)
	}
}

func TestExtractOriginalsRejectsOversizedNestedMessage(t *testing.T) {
	large := append([]byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: large\r\n\r\n"), bytes.Repeat([]byte("x"), 1<<20)...)
	wrapper := forwardedFixture(t, large, false)

	originals, err := ExtractOriginals(wrapper)
	if err != nil {
		t.Fatalf("ExtractOriginals() error = %v", err)
	}
	for _, original := range originals[1:] {
		if len(original) > 1<<20 {
			t.Fatal("oversized nested original was returned")
		}
	}
}
