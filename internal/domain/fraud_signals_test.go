package domain

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestCanonicalFraudSignalIdentifierNormalizesOnlySupportedIdentifiers(t *testing.T) {
	tests := []struct {
		name  string
		kind  FraudSignalKind
		value string
		want  string
	}{
		{name: "phone", kind: FraudSignalPhone, value: "+57 (300) 123-4567", want: "+573001234567"},
		{name: "whatsapp", kind: FraudSignalWhatsApp, value: "+1 202 555 0123", want: "+12025550123"},
		{name: "receipt hash", kind: FraudSignalReceiptHash, value: " " + strings.Repeat("AB", 32) + " ", want: strings.Repeat("ab", 32)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CanonicalFraudSignalIdentifier(tt.kind, tt.value)
			if err != nil || got != tt.want {
				t.Fatalf("CanonicalFraudSignalIdentifier() = %q, %v, want %q", got, err, tt.want)
			}
		})
	}
}

func TestCanonicalFraudSignalIdentifierRejectsNamesAndMalformedValues(t *testing.T) {
	tests := []struct {
		name  string
		kind  FraudSignalKind
		value string
	}{
		{name: "name is not a signal type", kind: FraudSignalKind("NAME"), value: "Juan Garcia"},
		{name: "name in phone field", kind: FraudSignalPhone, value: "Juan Garcia"},
		{name: "local phone without country", kind: FraudSignalPhone, value: "3001234567"},
		{name: "zero country code", kind: FraudSignalWhatsApp, value: "+03001234567"},
		{name: "short phone", kind: FraudSignalPhone, value: "+123"},
		{name: "long phone", kind: FraudSignalPhone, value: "+1234567890123456"},
		{name: "short receipt hash", kind: FraudSignalReceiptHash, value: strings.Repeat("ab", 31)},
		{name: "non hex receipt hash", kind: FraudSignalReceiptHash, value: strings.Repeat("zz", 32)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := CanonicalFraudSignalIdentifier(tt.kind, tt.value); err == nil {
				t.Fatalf("CanonicalFraudSignalIdentifier() = %q, want rejection", got)
			}
		})
	}
}

func TestFraudSignalDigestUsesDomainSeparatedHMACSHA256(t *testing.T) {
	phone := FraudSignalDigest([]byte("key"), FraudSignalPhone, "+573001234567")
	if got := hex.EncodeToString(phone[:]); got != "4535ace8523964ddd166b77958f344b4a502ccbdc30dec89e2fb5d6af114dfb3" {
		t.Fatalf("phone HMAC = %s, want known SHA-256 vector", got)
	}

	receipt := FraudSignalDigest([]byte("key"), FraudSignalReceiptHash, hex.EncodeToString(func() []byte {
		value := make([]byte, 32)
		for i := range value {
			value[i] = byte(i)
		}
		return value
	}()))
	if got := hex.EncodeToString(receipt[:]); got != "d110076a9ada7a70d3fff2bcb5d249cb4dec9f0d0fad437c40c317e8093e8546" {
		t.Fatalf("receipt HMAC = %s, want known SHA-256 vector", got)
	}

	otherKind := FraudSignalDigest([]byte("key"), FraudSignalWhatsApp, "+573001234567")
	if phone == otherKind {
		t.Fatal("different identifier kinds produced the same HMAC")
	}
	otherSalt := FraudSignalDigest([]byte("other"), FraudSignalPhone, "+573001234567")
	if phone == otherSalt {
		t.Fatal("different global salts produced the same HMAC")
	}
}
