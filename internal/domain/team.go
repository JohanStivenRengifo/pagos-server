package domain

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"time"
)

// InvitationTTL is how long a team invitation link stays valid (single use).
const InvitationTTL = 72 * time.Hour

// TeamInvitation is an email invitation to join a business with a fixed role.
// Only the token hash is stored; the raw token travels in the invitation mail.
type TeamInvitation struct {
	ID              string
	TenantID        string
	Email           string
	Role            Role
	InvitedByUserID string
	ExpiresAt       time.Time
	AcceptedAt      *time.Time
	RevokedAt       *time.Time
	CreatedAt       time.Time
}

func (i TeamInvitation) Pending(now time.Time) bool {
	return i.AcceptedAt == nil && i.RevokedAt == nil && now.Before(i.ExpiresAt)
}

type NewTeamInvitation struct {
	TenantID        string
	Email           string
	Role            Role
	InvitedByUserID string
}

// CreatedTeamInvitation carries the raw token exactly once, for the invitation mail.
type CreatedTeamInvitation struct {
	TeamInvitation
	Token string
}

// TeamInvitationContext is what the accept page may disclose before login.
type TeamInvitationContext struct {
	Invitation TeamInvitation
	TenantName string
}

// TeamInvitationAcceptance reports what accepting an invitation changed.
type TeamInvitationAcceptance struct {
	Invitation        TeamInvitation
	UserID            string
	MembershipCreated bool
}

// TeamMember joins a membership with its user for the team screen.
type TeamMember struct {
	MembershipID string
	UserID       string
	TenantID     string
	Email        string
	DisplayName  string
	Role         Role
	CreatedAt    time.Time
}

// GenerateInvitationToken returns a 32-byte hex token and the sha256 hash that
// is persisted. The raw token is never stored.
func GenerateInvitationToken() (string, [32]byte, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", [32]byte{}, err
	}
	token := hex.EncodeToString(b[:])
	return token, sha256.Sum256([]byte(token)), nil
}
