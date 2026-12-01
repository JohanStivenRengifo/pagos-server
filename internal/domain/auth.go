package domain

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	OTPDigits              = 6
	OTPTTL                 = 10 * time.Minute
	OTPMaxAttempts         = 5
	OTPEmailRateLimit      = 5
	OTPEmailRateWindow     = time.Hour
	OTPIPRateLimit         = 20
	OTPIPRateWindow        = time.Hour
	OTPSendShortRetries    = 2
	SessionInactivityTTL   = 7 * 24 * time.Hour
	SessionAbsoluteTTL     = 30 * 24 * time.Hour
	SessionTokenBytes      = 32
	SessionCookieName      = "__Host-session"
)

var (
	ErrOTPInvalid          = errors.New("invalid or expired code")
	ErrOTPTooManyAttempts  = errors.New("too many otp attempts")
	ErrOTPRateLimited      = errors.New("otp rate limited")
	ErrSessionNotFound     = errors.New("session not found")
	ErrSessionExpired      = errors.New("session expired")
	ErrMailerNotConfigured = errors.New("mailer not configured")
)

type MailMessage struct {
	To       string
	Subject  string
	TextBody string
	HTMLBody string
}

type Mailer interface {
	Send(ctx context.Context, msg MailMessage) error
}

type MailOutboxStatus string

const (
	MailOutboxPending   MailOutboxStatus = "PENDING"
	MailOutboxSent      MailOutboxStatus = "SENT"
	MailOutboxFailed    MailOutboxStatus = "FAILED"
	MailOutboxDead      MailOutboxStatus = "DEAD_LETTER"
)

type MailOutboxMessage struct {
	ID            string
	TenantID      string
	ToEmail       string
	Subject       string
	BodyText      string
	BodyHTML      string
	Status        MailOutboxStatus
	Attempts      int
	MaxAttempts   int
	NextAttemptAt time.Time
	LastAttemptAt *time.Time
	LastError     string
	CreatedAt     time.Time
	SentAt        *time.Time
	DedupeKey     string
}

type OTPChallenge struct {
	ID           string
	Email        string
	CodeHash     [32]byte
	CreatedAt    time.Time
	ExpiresAt    time.Time
	ConsumedAt   *time.Time
	AttemptCount int
	MaxAttempts  int
	RequestIP    string
}

type PersonSession struct {
	ID                  string
	TokenHash           [32]byte
	CSRFToken           string
	Email               string
	ActiveTenantID      string
	ActiveUserID        string
	ActiveRole          Role
	ActiveScopes        []Scope
	CreatedAt           time.Time
	LastActivityAt      time.Time
	InactivityExpiresAt time.Time
	AbsoluteExpiresAt   time.Time
	RevokedAt           *time.Time
	RevokeReason        string
	IP                  string
	UserAgent           string
}

func (s PersonSession) Expired(now time.Time) bool {
	if s.RevokedAt != nil {
		return true
	}
	if !s.AbsoluteExpiresAt.IsZero() && !now.Before(s.AbsoluteExpiresAt) {
		return true
	}
	if !s.InactivityExpiresAt.IsZero() && !now.Before(s.InactivityExpiresAt) {
		return true
	}
	return false
}

type SessionView struct {
	ID             string    `json:"id"`
	CreatedAt      time.Time `json:"created_at"`
	LastActivityAt time.Time `json:"last_activity_at"`
	IP             string    `json:"ip,omitempty"`
	UserAgent      string    `json:"user_agent,omitempty"`
	Current        bool      `json:"current"`
}

type OTPRequest struct {
	Email string
	IP    string
	Now   time.Time
}

type OTPVerifyRequest struct {
	Email     string
	Code      string
	IP        string
	UserAgent string
	Now       time.Time
}

type OTPVerifyResult struct {
	Session    PersonSession
	RawToken   string
	IsNewUser  bool
	Email      string
}

func NormalizeEmail(email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(email) > 254 || len(email) < 3 || !strings.Contains(email, "@") {
		return "", fmt.Errorf("invalid email")
	}
	// light validation; avoid leaking too much
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || !strings.Contains(parts[1], ".") {
		return "", fmt.Errorf("invalid email")
	}
	return email, nil
}

func GenerateOTPCode() (string, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	// 6 digits, 000000-999999
	n := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) % 1000000
	return fmt.Sprintf("%06d", n), nil
}

func HashOTPCode(email, code string) [32]byte {
	// bind to email to reduce cross-account reuse; still constant-time compared via hash
	v := strings.ToLower(strings.TrimSpace(email)) + "\n" + strings.TrimSpace(code)
	return sha256.Sum256([]byte(v))
}

func GenerateSessionToken() (string, [32]byte, error) {
	var b [SessionTokenBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", [32]byte{}, err
	}
	token := hex.EncodeToString(b[:])
	hash := sha256.Sum256([]byte(token))
	return token, hash, nil
}

func GenerateCSRFToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func ConstantTimeEqualString(a, b string) bool {
	if len(a) != len(b) {
		// compare hashes to avoid length leak on secrets where possible; caller should hash
		ah := sha256.Sum256([]byte(a))
		bh := sha256.Sum256([]byte(b))
		return subtle.ConstantTimeCompare(ah[:], bh[:]) == 1
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
