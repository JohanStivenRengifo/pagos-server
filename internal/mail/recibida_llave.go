package mail

import (
	"errors"
	"fmt"
	"math"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pagos/internal/domain"
)

type bancolombiaRecibidaLlaveV1 struct{}

func NewBancolombiaRecibidaLlaveV1() domain.Parser { return bancolombiaRecibidaLlaveV1{} }

func (bancolombiaRecibidaLlaveV1) Version() string { return "bancolombia/recibida-llave/v1" }

var receivedTransferPattern = regexp.MustCompile(`(?i)Bancolombia:\s*.+?,\s*recibiste una transferencia de\s+(.+?)\s+por\s+\$([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})?)\s+en tu cuenta\s+\*([0-9]{4})\s+conectada a la llave\s+(@?[a-z0-9_]+)\s+el\s+([0-9]{2}/[0-9]{2}/[0-9]{2})\s+a las\s+([0-9]{2}:[0-9]{2})`)

func (bancolombiaRecibidaLlaveV1) Parse(msg *mail.Message) (domain.ParsedTransfer, error) {
	normalized, err := NormalizeBody(msg)
	if err != nil {
		return domain.ParsedTransfer{}, err
	}
	text := string(normalized)
	result := domain.ParsedTransfer{
		MessageID:      strings.TrimSpace(msg.Header.Get("Message-ID")),
		NormalizedBody: normalized,
	}
	if result.MessageID == "" {
		return domain.ParsedTransfer{}, errors.New("Message-ID is required")
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{"transferiste", "compraste", "retiraste", "recibiste un pago", "cambiaste tu clave"} {
		if strings.Contains(lower, marker) {
			result.Classification = domain.IgnoredTransfer
			return result, nil
		}
	}

	matches := receivedTransferPattern.FindAllStringSubmatch(text, -1)
	if len(matches) != 1 {
		return domain.ParsedTransfer{}, fmt.Errorf("expected exactly one received-transfer block, got %d", len(matches))
	}
	match := matches[0]
	amount, err := parseReceivedKeyAmount(match[2])
	if err != nil {
		return domain.ParsedTransfer{}, err
	}
	bogota, err := time.LoadLocation("America/Bogota")
	if err != nil {
		return domain.ParsedTransfer{}, fmt.Errorf("load Bogota timezone: %w", err)
	}
	occurredAt, err := time.ParseInLocation("02/01/06 15:04", match[5]+" "+match[6], bogota)
	if err != nil {
		return domain.ParsedTransfer{}, fmt.Errorf("parse transfer date/time: %w", err)
	}
	accountKey, err := domain.NormalizeAccountKey(match[4])
	if err != nil {
		return domain.ParsedTransfer{}, err
	}
	result.PayerName = strings.TrimSpace(match[1])
	result.AmountCents = amount
	result.AccountSuffix = match[3]
	result.AccountKey = accountKey
	result.Date = occurredAt.UTC()
	result.Classification = domain.ReceivedTransfer
	return result, nil
}

func parseReceivedKeyAmount(value string) (int64, error) {
	parts := strings.SplitN(value, ".", 2)
	pesos, err := strconv.ParseInt(strings.ReplaceAll(parts[0], ",", ""), 10, 64)
	if err != nil || pesos <= 0 {
		return 0, fmt.Errorf("invalid received-transfer amount %q", value)
	}
	cents := int64(0)
	if len(parts) == 2 {
		cents, err = strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid received-transfer cents %q", value)
		}
	}
	if pesos > (math.MaxInt64-cents)/100 {
		return 0, errors.New("received-transfer amount overflows centavos")
	}
	return pesos*100 + cents, nil
}
