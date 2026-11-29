package domain

import (
	"errors"
	"regexp"
	"strings"
)

var accountKeyPattern = regexp.MustCompile(`^@?[A-Za-z0-9_]+$`)

func NormalizeAccountKey(value string) (string, error) {
	key := strings.TrimSpace(value)
	if len(key) > 64 || !accountKeyPattern.MatchString(key) {
		return "", errors.New("account key must contain only letters, digits, underscore and an optional leading @")
	}
	return strings.ToLower(key), nil
}
