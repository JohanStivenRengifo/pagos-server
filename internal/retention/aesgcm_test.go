package retention

import (
	"bytes"
	"errors"
	"strconv"
	"testing"

	"pagos/internal/domain"
)

func testKey(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed
	}
	return key
}

func TestAESGCMRoundTripRecordsVersionAndFreshNonce(t *testing.T) {
	cipher, err := NewAESGCM("v1", map[string][]byte{"v1": testKey(1)})
	if err != nil {
		t.Fatalf("NewAESGCM() error = %v", err)
	}
	plaintext := []byte("From: payer@example.com\r\n\r\nsensitive raw mail")

	first, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	second, err := cipher.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("second Encrypt() error = %v", err)
	}
	if first.KeyVersion != "v1" || len(first.Nonce) != 12 {
		t.Fatalf("encrypted metadata = %+v, want v1 and a 12-byte nonce", first)
	}
	if bytes.Contains(first.Ciphertext, plaintext) {
		t.Fatal("ciphertext contains plaintext raw mail")
	}
	if bytes.Equal(first.Ciphertext, second.Ciphertext) || bytes.Equal(first.Nonce, second.Nonce) {
		t.Fatal("repeated encryption reused ciphertext or a nonce")
	}
	decrypted, err := cipher.Decrypt(first)
	if err != nil || !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("Decrypt() = %q, %v, want original plaintext", decrypted, err)
	}
}

func TestAESGCMRejectsKeysThatAreNotExactly32Bytes(t *testing.T) {
	for _, size := range []int{0, 31, 33} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			if _, err := NewAESGCM("v1", map[string][]byte{"v1": make([]byte, size)}); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("NewAESGCM() error = %v, want ErrInvalidKey", err)
			}
		})
	}
	if _, err := NewAESGCM("", map[string][]byte{"v1": testKey(1)}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty active version error = %v, want ErrInvalidKey", err)
	}
	if _, err := NewAESGCM("v2", map[string][]byte{"v1": testKey(1)}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("missing active version error = %v, want ErrInvalidKey", err)
	}
}

func TestAESGCMDecryptRejectsTamperingAndUnknownVersions(t *testing.T) {
	cipher, err := NewAESGCM("v2", map[string][]byte{"v1": testKey(1), "v2": testKey(2)})
	if err != nil {
		t.Fatal(err)
	}
	original, err := cipher.Encrypt([]byte("raw evidence"))
	if err != nil {
		t.Fatal(err)
	}

	tamperedCiphertext := original
	tamperedCiphertext.Ciphertext = append([]byte(nil), original.Ciphertext...)
	tamperedCiphertext.Ciphertext[0] ^= 0xff
	tamperedNonce := original
	tamperedNonce.Nonce = append([]byte(nil), original.Nonce...)
	tamperedNonce.Nonce[0] ^= 0xff
	tamperedVersion := original
	tamperedVersion.KeyVersion = "v1"
	unknownVersion := original
	unknownVersion.KeyVersion = "v3"

	for name, value := range map[string]domain.RawMailCiphertext{
		"ciphertext": tamperedCiphertext,
		"nonce":      tamperedNonce,
		"version":    tamperedVersion,
		"unknown":    unknownVersion,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := cipher.Decrypt(value); !errors.Is(err, ErrInvalidCiphertext) {
				t.Fatalf("Decrypt() error = %v, want ErrInvalidCiphertext", err)
			}
		})
	}
}
