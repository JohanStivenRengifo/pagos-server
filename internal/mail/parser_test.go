package mail

import (
	"bytes"
	"net/mail"
	"testing"
)

func parseMessage(t *testing.T, body string) *mail.Message {
	t.Helper()
	raw := "From: " + bankFrom + "\r\nTo: " + tenantTo + "\r\nDate: Sun, 29 Nov 2026 10:00:00 -0500\r\nMessage-ID: " + messageID + "\r\nSubject: Movimiento\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n" + body
	msg, err := mail.ReadMessage(bytes.NewBufferString(raw))
	if err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
	return msg
}

func TestBancolombiaV1ParsesColombianAmounts(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  int64
	}{
		{"colombian", "$ 1.234.567,89", 123456789},
		{"decimal point", "1234567.89", 123456789},
		{"thousands points", "$ 1.234.567", 123456700},
		{"whole pesos", "$ 100.000", 10000000},
		{"no separator", "123456789", 12345678900},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := parseMessage(t, "Monto: "+tt.value+"\nCuenta destino: 4321\n")
			got, err := NewBancolombiaV1().Parse(msg)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got.AmountCents != tt.want {
				t.Fatalf("AmountCents = %d, want %d", got.AmountCents, tt.want)
			}
		})
	}
}

func TestBancolombiaV1ParsesAccountSuffix(t *testing.T) {
	for _, account := range []string{"4321", "123400004321", "1234 0000 4321"} {
		t.Run(account, func(t *testing.T) {
			msg := parseMessage(t, "Valor: $ 100.000,00\nCuenta destino: "+account+"\n")
			got, err := NewBancolombiaV1().Parse(msg)
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got.AccountSuffix != "4321" {
				t.Fatalf("AccountSuffix = %q, want 4321", got.AccountSuffix)
			}
		})
	}
}

func TestBancolombiaV1RejectsAmbiguousOrMissingValues(t *testing.T) {
	tests := map[string]string{
		"ambiguous comma":       "Monto: $1,234\nCuenta destino: 4321",
		"US style reserved":     "Monto: $12,000.00\nCuenta destino: 4321",
		"trailing separator":    "Monto: $1.234,\nCuenta destino: 4321",
		"space separator":       "Monto: $1.234 ,\nCuenta destino: 4321",
		"trailing letters":      "Monto: $1.234abc\nCuenta destino: 4321",
		"invalid grouping":      "Monto: $1.23.456\nCuenta destino: 4321",
		"invalid leading group": "Monto: $1234.567\nCuenta destino: 4321",
		"missing amount":        "Cuenta destino: 4321",
		"missing account":       "Monto: $1.000,00",
		"short account":         "Monto: $1.000,00\nCuenta destino: 123",
		"two amounts":           "Monto: $1.000,00\nValor: $2.000,00\nCuenta destino: 4321",
		"two accounts":          "Monto: $1.000,00\nCuenta destino: 4321\nCuenta destino: 9876",
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := NewBancolombiaV1().Parse(parseMessage(t, body)); err == nil {
				t.Fatal("Parse() succeeded, want error")
			}
		})
	}
}

func TestBancolombiaV1RejectsBadDateOrMessageID(t *testing.T) {
	parser := NewBancolombiaV1()
	body := "Monto: $1.000,00\nCuenta destino: 4321"

	msg := parseMessage(t, body)
	msg.Header["Date"] = []string{"not-a-date"}
	if _, err := parser.Parse(msg); err == nil {
		t.Fatal("Parse() accepted malformed Date")
	}

	msg = parseMessage(t, body)
	msg.Header["Message-Id"] = []string{""}
	if _, err := parser.Parse(msg); err == nil {
		t.Fatal("Parse() accepted missing Message-ID")
	}
}

func TestBancolombiaV1ReturnsSignedMessageMetadata(t *testing.T) {
	got, err := NewBancolombiaV1().Parse(parseMessage(t, "Monto: $1.000,00\nCuenta destino: 4321"))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got.MessageID != messageID {
		t.Fatalf("MessageID = %q, want %q", got.MessageID, messageID)
	}
	if got.Date.IsZero() {
		t.Fatal("Date is zero")
	}
	if !bytes.Contains(got.NormalizedBody, []byte("Monto: $1.000,00")) {
		t.Fatalf("NormalizedBody = %q", got.NormalizedBody)
	}
}

func TestBancolombiaV1Version(t *testing.T) {
	if got := NewBancolombiaV1().Version(); got != "bancolombia/1" {
		t.Fatalf("Version() = %q, want bancolombia/1", got)
	}
}
