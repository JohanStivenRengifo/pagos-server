package domain

import (
	"context"
	"time"
)

type OTPRepository interface {
	CreateOTPChallenge(ctx context.Context, email, codeHash string, expiresAt, now time.Time, requestIP string, maxAttempts int) (OTPChallenge, error)
	GetLatestActiveOTPChallenge(ctx context.Context, email string, now time.Time) (OTPChallenge, bool, error)
	IncrementOTPAttempt(ctx context.Context, challengeID string, now time.Time) (OTPChallenge, error)
	ConsumeOTPChallenge(ctx context.Context, challengeID string, now time.Time) error
	InvalidateOTPChallenges(ctx context.Context, email string, now time.Time) error
	CountRecentOTPChallenges(ctx context.Context, kind, value string, since time.Time) (int, error)
	RecordOTPRateLimitHit(ctx context.Context, kind, value string, windowStart time.Time) error
}

type SessionRepository interface {
	CreatePersonSession(ctx context.Context, session PersonSession, rawTokenHash [32]byte) (PersonSession, error)
	GetPersonSessionByTokenHash(ctx context.Context, tokenHash [32]byte, now time.Time) (PersonSession, bool, error)
	TouchPersonSession(ctx context.Context, sessionID string, now time.Time, inactivityExpiresAt time.Time) error
	RotatePersonSessionToken(ctx context.Context, sessionID string, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time, activeTenantID, activeUserID string, activeRole Role, activeScopes []Scope) (PersonSession, error)
	RevokePersonSession(ctx context.Context, sessionID string, reason string, now time.Time) error
	RevokeAllPersonSessions(ctx context.Context, email string, reason string, now time.Time) (int, error)
	ListPersonSessions(ctx context.Context, email string, now time.Time) ([]PersonSession, error)
	UpdatePersonSessionActiveTenant(ctx context.Context, sessionID string, tenantID, userID string, role Role, scopes []Scope, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time) (PersonSession, error)
}

type PersonDirectory interface {
	FindUserMembershipsByEmail(ctx context.Context, email string) ([]PersonMembership, error)
	EnsurePersonForEmail(ctx context.Context, email string) (PersonIdentity, error)
}

type PersonMembership struct {
	TenantID    string
	TenantName  string
	UserID      string
	Email       string
	DisplayName string
	Role        Role
}

type PersonIdentity struct {
	Email  string
	Users  []PersonMembership
}

type MailOutboxRepository interface {
	EnqueueMail(ctx context.Context, msg MailOutboxMessage) (MailOutboxMessage, error)
	ClaimPendingMail(ctx context.Context, now time.Time, limit int) ([]MailOutboxMessage, error)
	MarkMailSent(ctx context.Context, id string, now time.Time) error
	MarkMailFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error
}
