package mail

import (
	"bytes"
	"io"
	"net/mail"
	"os"
	"testing"
	"time"

	"pagos/internal/domain"
)

const receivedA1Text = "Bancolombia: Johan, recibiste una transferencia de PAGADOR UNO EJEMPLO por $12,000.00 en tu cuenta *1111 conectada a la llave 3000000000 el 25/11/26 a las 22:15. Con llaves es de una y gratis. Dudas al 018000912345."

func loadReceivedKeyFixture(t *testing.T, name string) *mail.Message {
	t.Helper()
	raw, err := os.ReadFile("testdata/recibida-llave/" + name + ".eml")
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("parse fixture %s: %v", name, err)
	}
	return msg
}

func TestRecibidaLlaveV1ParsesRealReceivedTransfers(t *testing.T) {
	tests := []struct {
		name       string
		payer      string
		amount     int64
		key        string
		occurredAt time.Time
	}{
		{"A1", "PAGADOR UNO EJEMPLO", 1200000, "3000000000", time.Date(2026, 11, 26, 3, 15, 0, 0, time.UTC)},
		{"A2", "PAGADOR DOS", 100000, "@ejemplo754", time.Date(2026, 10, 3, 23, 42, 0, 0, time.UTC)},
		{"A3", "PAGADOR TRES", 29104600, "3000000000", time.Date(2026, 9, 30, 17, 52, 0, 0, time.UTC)},
	}
	parser := NewBancolombiaRecibidaLlaveV1()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parser.Parse(loadReceivedKeyFixture(t, tt.name))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got.Classification != domain.ReceivedTransfer || got.PayerName != tt.payer || got.AmountCents != tt.amount || got.AccountSuffix != "1111" || got.AccountKey != tt.key {
				t.Fatalf("parsed transfer = %+v", got)
			}
			if !got.Date.Equal(tt.occurredAt) || got.Date.Location() != time.UTC {
				t.Fatalf("occurred at = %v (%v), want %v UTC", got.Date, got.Date.Location(), tt.occurredAt)
			}
			if parser.Version() != "bancolombia/recibida-llave/v1" {
				t.Fatalf("Version() = %q", parser.Version())
			}
		})
	}
}

func TestRecibidaLlaveV1ExplicitlyIgnoresOtherTemplates(t *testing.T) {
	parser := NewBancolombiaRecibidaLlaveV1()
	for _, name := range []string{"A4", "A5", "A6", "A7", "A8", "A9"} {
		t.Run(name, func(t *testing.T) {
			got, err := parser.Parse(loadReceivedKeyFixture(t, name))
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got.Classification != domain.IgnoredTransfer {
				t.Fatalf("classification = %q, want IGNORED", got.Classification)
			}
			if got.AmountCents != 0 || got.AccountSuffix != "" || got.AccountKey != "" {
				t.Fatalf("ignored template produced payment fields: %+v", got)
			}
		})
	}
}

func TestRecibidaLlaveV1RejectsMultipleTransferBlocks(t *testing.T) {
	msg := loadReceivedKeyFixture(t, "A1")
	body := `<html><body><table><tr><td><b>` + receivedA1Text + `</b></td></tr><tr><td><b>` + receivedA1Text + `</b></td></tr></table></body></html>`
	msg.Body = io.NopCloser(bytes.NewBufferString(body))
	if _, err := NewBancolombiaRecibidaLlaveV1().Parse(msg); err == nil {
		t.Fatal("Parse() accepted multiple received-transfer blocks")
	}
}

func TestRecibidaLlaveV1RejectsUnknownTemplate(t *testing.T) {
	msg := loadReceivedKeyFixture(t, "A9")
	body := `<html><body><table><tr><td><b>Bancolombia: mensaje desconocido sin datos de transferencia.</b></td></tr></table></body></html>`
	msg.Body = io.NopCloser(bytes.NewBufferString(body))
	if _, err := NewBancolombiaRecibidaLlaveV1().Parse(msg); err == nil {
		t.Fatal("Parse() accepted an unknown template")
	}
}
