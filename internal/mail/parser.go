package mail

import (
	"errors"
	"fmt"
	"math"
	"net/mail"
	"regexp"
	"strconv"
	"strings"

	"pagos/internal/domain"
)

type Payment = domain.ParsedTransfer

type Parser = domain.Parser

type bancolombiaV1 struct{}

func NewBancolombiaV1() Parser { return bancolombiaV1{} }

func (bancolombiaV1) Version() string { return "bancolombia/1" }

var (
	amountPattern  = regexp.MustCompile(`(?i)\b(?:monto|valor)\s*:\s*(\$?\s*[0-9][0-9.,]*)`)
	accountPattern = regexp.MustCompile(`(?i)\bcuenta\s+(?:de\s+)?destino\s*:\s*([0-9][0-9\s-]*)`)
)

func (bancolombiaV1) Parse(msg *mail.Message) (Payment, error) {
	normalized, err := NormalizeBody(msg)
	if err != nil {
		return Payment{}, err
	}
	text := string(normalized)
	amountMatches := amountPattern.FindAllStringSubmatchIndex(text, -1)
	if len(amountMatches) != 1 {
		return Payment{}, fmt.Errorf("expected exactly one labeled amount, got %d", len(amountMatches))
	}
	valueStart, valueEnd := amountMatches[0][2], amountMatches[0][3]
	if valueEnd < len(text) {
		if text[valueEnd] != ' ' {
			return Payment{}, errors.New("amount contains invalid trailing characters")
		}
		for valueEnd < len(text) && text[valueEnd] == ' ' {
			valueEnd++
		}
		if valueEnd < len(text) && (text[valueEnd] == '.' || text[valueEnd] == ',') {
			return Payment{}, errors.New("amount contains a separated trailing punctuation mark")
		}
	}
	amount, err := parseAmount(text[valueStart:amountMatches[0][3]])
	if err != nil {
		return Payment{}, err
	}

	accountMatches := accountPattern.FindAllStringSubmatch(text, -1)
	if len(accountMatches) != 1 {
		return Payment{}, fmt.Errorf("expected exactly one destination account, got %d", len(accountMatches))
	}
	digits := strings.NewReplacer(" ", "", "-", "").Replace(accountMatches[0][1])
	if len(digits) < 4 {
		return Payment{}, errors.New("destination account has fewer than four digits")
	}

	date, err := mail.ParseDate(msg.Header.Get("Date"))
	if err != nil {
		return Payment{}, fmt.Errorf("parse Date: %w", err)
	}
	messageID := strings.TrimSpace(msg.Header.Get("Message-ID"))
	if messageID == "" {
		return Payment{}, errors.New("Message-ID is required")
	}
	return Payment{
		AmountCents:    amount,
		AccountSuffix:  digits[len(digits)-4:],
		Date:           date,
		MessageID:      messageID,
		NormalizedBody: normalized,
	}, nil
}

func parseAmount(value string) (int64, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "$")
	value = strings.TrimSpace(strings.TrimPrefix(value, "cop"))
	value = strings.ReplaceAll(value, " ", "")
	if value == "" {
		return 0, errors.New("amount is empty")
	}
	for _, r := range value {
		if (r < '0' || r > '9') && r != '.' && r != ',' {
			return 0, fmt.Errorf("invalid amount %q", value)
		}
	}

	dots := strings.Count(value, ".")
	commas := strings.Count(value, ",")
	integerPart, fraction := value, ""
	switch {
	case dots > 0 && commas > 0:
		if strings.Contains(value, ",") && strings.LastIndex(value, ".") > strings.LastIndex(value, ",") {
			return 0, fmt.Errorf("US-style amount belongs to a template-specific parser: %q", value)
		}
		decimalAt := strings.LastIndexAny(value, ".,")
		decimal := value[decimalAt]
		integerPart = value[:decimalAt]
		fraction = value[decimalAt+1:]
		other := ","
		if decimal == ',' {
			other = "."
		}
		if fraction == "" || len(fraction) > 2 || !validGroupedInteger(integerPart, other[0]) {
			return 0, fmt.Errorf("invalid amount %q", value)
		}
		integerPart = strings.ReplaceAll(integerPart, string(other), "")
	case dots > 1 || commas > 1:
		separator := byte('.')
		if commas > dots {
			separator = ','
		}
		if !validGroupedInteger(value, separator) {
			return 0, fmt.Errorf("invalid amount grouping %q", value)
		}
		integerPart = strings.NewReplacer(".", "", ",", "").Replace(value)
	case dots == 1 || commas == 1:
		separatorAt := strings.IndexAny(value, ".,")
		separator := value[separatorAt]
		if separator == ',' && len(value[separatorAt+1:]) == 3 {
			return 0, fmt.Errorf("ambiguous amount %q", value)
		}
		if separator == '.' && len(value[separatorAt+1:]) == 3 {
			if !validGroupedInteger(value, '.') {
				return 0, fmt.Errorf("invalid amount grouping %q", value)
			}
			integerPart = strings.ReplaceAll(value, ".", "")
		} else {
			integerPart = value[:separatorAt]
			fraction = value[separatorAt+1:]
		}
	}
	if integerPart == "" || len(fraction) > 2 {
		return 0, fmt.Errorf("invalid amount %q", value)
	}
	pesos, err := strconv.ParseInt(integerPart, 10, 64)
	if err != nil || pesos <= 0 {
		return 0, fmt.Errorf("invalid amount %q", value)
	}
	cents := int64(0)
	if fraction != "" {
		cents, err = strconv.ParseInt(fraction, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid amount fraction %q", fraction)
		}
		if len(fraction) == 1 {
			cents *= 10
		}
	}
	if pesos > (math.MaxInt64-cents)/100 {
		return 0, errors.New("amount overflows centavos")
	}
	return pesos*100 + cents, nil
}

func validGroupedInteger(value string, separator byte) bool {
	groups := strings.Split(value, string(separator))
	if len(groups) == 0 || len(groups[0]) < 1 || len(groups[0]) > 3 {
		return false
	}
	for i, group := range groups {
		if group == "" || (i > 0 && len(group) != 3) {
			return false
		}
		for _, r := range group {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}
