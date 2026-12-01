package testutil

import (
	"bytes"

	"pagos/internal/domain"
	"pagos/internal/retention"
)

func RawMailCipher(tb TestTB) domain.RawMailCipher {
	tb.Helper()
	key := bytes.Repeat([]byte{0x42}, 32)
	cipher, err := retention.NewAESGCM("v1", map[string][]byte{"v1": key})
	if err != nil {
		tb.Fatalf("create test raw-mail cipher: %v", err)
	}
	return cipher
}

func PublicTokenKey(tb TestTB) []byte {
	tb.Helper()
	return bytes.Repeat([]byte{0x50}, 32)
}
