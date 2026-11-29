package mail

import (
	"bytes"
	"net/mail"
	"testing"
)

func messageWith(contentType, transferEncoding, body string) *mail.Message {
	raw := "From: a@example.com\r\nTo: b@example.com\r\nSubject: test\r\nMIME-Version: 1.0\r\nContent-Type: " + contentType + "\r\n"
	if transferEncoding != "" {
		raw += "Content-Transfer-Encoding: " + transferEncoding + "\r\n"
	}
	raw += "\r\n" + body
	msg, err := mail.ReadMessage(bytes.NewBufferString(raw))
	if err != nil {
		panic(err)
	}
	return msg
}

func TestNormalizeBodyCollapsesWhitespace(t *testing.T) {
	first, err := NormalizeBody(messageWith("text/plain; charset=UTF-8", "", "Monto:   $1.000,00\r\n\r\nCuenta destino: 4321\r\n"))
	if err != nil {
		t.Fatalf("NormalizeBody() error = %v", err)
	}
	second, err := NormalizeBody(messageWith("text/plain; charset=UTF-8", "", "Monto: $1.000,00\nCuenta destino: 4321"))
	if err != nil {
		t.Fatalf("NormalizeBody() error = %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatalf("normalized bodies differ: %q != %q", first, second)
	}
	if string(first) != "Monto: $1.000,00 Cuenta destino: 4321" {
		t.Fatalf("NormalizeBody() = %q", first)
	}
}

func TestNormalizeBodyDecodesQuotedPrintable(t *testing.T) {
	msg := messageWith("text/plain; charset=UTF-8", "quoted-printable", "Monto: $1.000,00=0ACuenta destino: 4321")
	got, err := NormalizeBody(msg)
	if err != nil {
		t.Fatalf("NormalizeBody() error = %v", err)
	}
	if string(got) != "Monto: $1.000,00 Cuenta destino: 4321" {
		t.Fatalf("NormalizeBody() = %q", got)
	}
}

func TestNormalizeBodyConvertsHTMLAndIgnoresScripts(t *testing.T) {
	htmlBody := `<html><head><style>.x { color: red }</style></head><body><script>alert('bad')</script><p>Monto:&nbsp;$1.000,00</p><p>Cuenta destino: 4321</p></body></html>`
	got, err := NormalizeBody(messageWith("text/html; charset=UTF-8", "", htmlBody))
	if err != nil {
		t.Fatalf("NormalizeBody() error = %v", err)
	}
	if string(got) != "Monto: $1.000,00 Cuenta destino: 4321" {
		t.Fatalf("NormalizeBody() = %q", got)
	}
}

func TestNormalizeBodyPrefersPlainTextInMultipart(t *testing.T) {
	boundary := "pagos-boundary"
	body := "--" + boundary + "\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>HTML only</p>\r\n" +
		"--" + boundary + "\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nPlain text wins\r\n" +
		"--" + boundary + "--\r\n"
	got, err := NormalizeBody(messageWith("multipart/alternative; boundary="+boundary, "", body))
	if err != nil {
		t.Fatalf("NormalizeBody() error = %v", err)
	}
	if string(got) != "Plain text wins" {
		t.Fatalf("NormalizeBody() = %q", got)
	}
}

func TestNormalizeBodyRejectsUnsupportedOrEmptyBodies(t *testing.T) {
	if _, err := NormalizeBody(messageWith("application/pdf", "", "not-text")); err == nil {
		t.Fatal("NormalizeBody() accepted application/pdf")
	}
	if _, err := NormalizeBody(messageWith("text/plain; charset=UTF-8", "", " \r\n\t")); err == nil {
		t.Fatal("NormalizeBody() accepted empty text")
	}
}

func TestNormalizeBodyDecodesISO88591(t *testing.T) {
	msg := messageWith("text/plain; charset=ISO-8859-1", "base64", "Tm90aWZpY2FjafNuIEJhbmNvbG9tYmlh")
	got, err := NormalizeBody(msg)
	if err != nil {
		t.Fatalf("NormalizeBody() error = %v", err)
	}
	if string(got) != "Notificación Bancolombia" {
		t.Fatalf("NormalizeBody() = %q", got)
	}
}
