package retention

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"pagos/internal/domain"
)

var (
	ErrInvalidKey        = errors.New("raw-mail encryption key must be exactly 32 bytes with a valid active version")
	ErrInvalidCiphertext = domain.ErrInvalidRawMailCiphertext
)

type aesGCMCipher struct {
	activeVersion string
	keys          map[string]cipher.AEAD
}

func NewAESGCM(activeVersion string, keys map[string][]byte) (domain.RawMailCipher, error) {
	activeVersion = strings.TrimSpace(activeVersion)
	if !validKeyVersion(activeVersion) || len(keys) == 0 {
		return nil, ErrInvalidKey
	}
	instances := make(map[string]cipher.AEAD, len(keys))
	for version, rawKey := range keys {
		if !validKeyVersion(version) || len(rawKey) != 32 {
			return nil, ErrInvalidKey
		}
		block, err := aes.NewCipher(rawKey)
		if err != nil {
			return nil, ErrInvalidKey
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, ErrInvalidKey
		}
		instances[version] = aead
	}
	if _, ok := instances[activeVersion]; !ok {
		return nil, ErrInvalidKey
	}
	return &aesGCMCipher{activeVersion: activeVersion, keys: instances}, nil
}

func (c *aesGCMCipher) ActiveKeyVersion() string { return c.activeVersion }

func (c *aesGCMCipher) Encrypt(plaintext []byte) (domain.RawMailCiphertext, error) {
	aead := c.keys[c.activeVersion]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return domain.RawMailCiphertext{}, fmt.Errorf("generate raw-mail nonce: %w", err)
	}
	return domain.RawMailCiphertext{
		KeyVersion: c.activeVersion,
		Nonce:      nonce,
		Ciphertext: aead.Seal(nil, nonce, plaintext, []byte(c.activeVersion)),
	}, nil
}

func (c *aesGCMCipher) Decrypt(value domain.RawMailCiphertext) ([]byte, error) {
	aead, ok := c.keys[value.KeyVersion]
	if !ok {
		return nil, fmt.Errorf("%w: %w", domain.ErrInvalidRawMailCiphertext, domain.ErrUnknownRawMailKeyVersion)
	}
	if len(value.Nonce) != aead.NonceSize() || len(value.Ciphertext) < aead.Overhead() {
		return nil, domain.ErrInvalidRawMailCiphertext
	}
	plaintext, err := aead.Open(nil, value.Nonce, value.Ciphertext, []byte(value.KeyVersion))
	if err != nil {
		return nil, domain.ErrInvalidRawMailCiphertext
	}
	return plaintext, nil
}

func validKeyVersion(version string) bool {
	if len(version) < 1 || len(version) > 64 {
		return false
	}
	for _, r := range version {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
			return false
		}
	}
	return true
}
