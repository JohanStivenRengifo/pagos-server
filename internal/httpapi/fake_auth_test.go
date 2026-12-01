package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"pagos/internal/domain"
)

func (f *fakeStore) CreateOTPChallenge(_ context.Context, email, codeHashHex string, expiresAt, now time.Time, requestIP string, maxAttempts int) (domain.OTPChallenge, error) {
	h, _ := hex.DecodeString(codeHashHex)
	var ch domain.OTPChallenge
	ch.ID = fmt.Sprintf("otp-%d", len(f.otpChallenges)+1)
	ch.Email = strings.ToLower(strings.TrimSpace(email))
	if len(h) == 32 { copy(ch.CodeHash[:], h) }
	ch.CreatedAt = now
	ch.ExpiresAt = expiresAt
	ch.AttemptCount = 0
	ch.MaxAttempts = maxAttempts
	ch.RequestIP = requestIP
	f.otpChallenges = append(f.otpChallenges, ch)
	return ch, nil
}

func (f *fakeStore) GetLatestActiveOTPChallenge(_ context.Context, email string, now time.Time) (domain.OTPChallenge, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	for i := len(f.otpChallenges) - 1; i >= 0; i-- {
		ch := f.otpChallenges[i]
		if ch.Email == email && ch.ConsumedAt == nil && now.Before(ch.ExpiresAt) {
			return ch, true, nil
		}
	}
	return domain.OTPChallenge{}, false, nil
}

func (f *fakeStore) IncrementOTPAttempt(_ context.Context, challengeID string, _ time.Time) (domain.OTPChallenge, error) {
	for i := range f.otpChallenges {
		if f.otpChallenges[i].ID == challengeID {
			f.otpChallenges[i].AttemptCount++
			return f.otpChallenges[i], nil
		}
	}
	return domain.OTPChallenge{}, fmt.Errorf("not found")
}

func (f *fakeStore) ConsumeOTPChallenge(_ context.Context, challengeID string, now time.Time) error {
	for i := range f.otpChallenges {
		if f.otpChallenges[i].ID == challengeID && f.otpChallenges[i].ConsumedAt == nil {
			t := now
			f.otpChallenges[i].ConsumedAt = &t
			return nil
		}
	}
	return domain.ErrOTPInvalid
}

func (f *fakeStore) InvalidateOTPChallenges(_ context.Context, email string, now time.Time) error {
	email = strings.ToLower(strings.TrimSpace(email))
	for i := range f.otpChallenges {
		if f.otpChallenges[i].Email == email && f.otpChallenges[i].ConsumedAt == nil {
			t := now
			f.otpChallenges[i].ConsumedAt = &t
		}
	}
	return nil
}

func (f *fakeStore) CountRecentOTPChallenges(_ context.Context, kind, value string, since time.Time) (int, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	count := 0
	for _, ch := range f.otpChallenges {
		if !ch.CreatedAt.Before(since) {
			if kind == "email" && ch.Email == value { count++ }
			if kind == "ip" && ch.RequestIP == value { count++ }
		}
	}
	if v, ok := f.authRateCounts[kind+":"+value]; ok && v > count {
		count = v
	}
	return count, nil
}

func (f *fakeStore) RecordOTPRateLimitHit(_ context.Context, kind, value string, _ time.Time) error {
	k := kind + ":" + strings.ToLower(strings.TrimSpace(value))
	f.authRateCounts[k]++
	return nil
}

func (f *fakeStore) CreatePersonSession(_ context.Context, session domain.PersonSession, rawTokenHash [32]byte) (domain.PersonSession, error) {
	if f.personSessions == nil { f.personSessions = make(map[[32]byte]domain.PersonSession) }
	if f.sessionsByID == nil { f.sessionsByID = make(map[string]domain.PersonSession) }
	session.ID = fmt.Sprintf("sess-%d", len(f.sessionsByID)+1)
	session.TokenHash = rawTokenHash
	f.personSessions[rawTokenHash] = session
	f.sessionsByID[session.ID] = session
	return session, nil
}

func (f *fakeStore) GetPersonSessionByTokenHash(_ context.Context, tokenHash [32]byte, now time.Time) (domain.PersonSession, bool, error) {
	sess, ok := f.personSessions[tokenHash]
	if !ok { return domain.PersonSession{}, false, nil }
	if sess.Expired(now) { return domain.PersonSession{}, false, nil }
	return sess, true, nil
}

func (f *fakeStore) TouchPersonSession(_ context.Context, sessionID string, now time.Time, inactivityExpiresAt time.Time) error {
	if sess, ok := f.sessionsByID[sessionID]; ok {
		sess.LastActivityAt = now
		sess.InactivityExpiresAt = inactivityExpiresAt
		f.sessionsByID[sessionID] = sess
		f.personSessions[sess.TokenHash] = sess
	}
	return nil
}

func (f *fakeStore) RotatePersonSessionToken(_ context.Context, sessionID string, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time, activeTenantID, activeUserID string, activeRole domain.Role, activeScopes []domain.Scope) (domain.PersonSession, error) {
	sess, ok := f.sessionsByID[sessionID]
	if !ok { return domain.PersonSession{}, fmt.Errorf("not found") }
	delete(f.personSessions, sess.TokenHash)
	sess.TokenHash = newTokenHash
	sess.CSRFToken = newCSRF
	sess.LastActivityAt = now
	sess.InactivityExpiresAt = inactivityExpiresAt
	sess.AbsoluteExpiresAt = absoluteExpiresAt
	sess.ActiveTenantID = activeTenantID
	sess.ActiveUserID = activeUserID
	sess.ActiveRole = activeRole
	sess.ActiveScopes = append([]domain.Scope(nil), activeScopes...)
	f.sessionsByID[sessionID] = sess
	f.personSessions[newTokenHash] = sess
	return sess, nil
}

func (f *fakeStore) RevokePersonSession(_ context.Context, sessionID string, reason string, now time.Time) error {
	if sess, ok := f.sessionsByID[sessionID]; ok {
		t := now
		sess.RevokedAt = &t
		sess.RevokeReason = reason
		f.sessionsByID[sessionID] = sess
		f.personSessions[sess.TokenHash] = sess
	}
	return nil
}

func (f *fakeStore) RevokeAllPersonSessions(_ context.Context, email string, reason string, now time.Time) (int, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	count := 0
	for id, sess := range f.sessionsByID {
		if strings.EqualFold(sess.Email, email) && sess.RevokedAt == nil {
			t := now
			sess.RevokedAt = &t
			sess.RevokeReason = reason
			f.sessionsByID[id] = sess
			f.personSessions[sess.TokenHash] = sess
			count++
		}
	}
	return count, nil
}

func (f *fakeStore) ListPersonSessions(_ context.Context, email string, now time.Time) ([]domain.PersonSession, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	out := make([]domain.PersonSession, 0)
	for _, sess := range f.sessionsByID {
		if strings.EqualFold(sess.Email, email) && !sess.Expired(now) {
			out = append(out, sess)
		}
	}
	return out, nil
}

func (f *fakeStore) FindUserMembershipsByEmail(_ context.Context, email string) ([]domain.PersonMembership, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	out := make([]domain.PersonMembership, 0)
	for tenantID, users := range f.users {
		for _, u := range users {
			if strings.EqualFold(u.Email, email) {
				role := domain.RoleViewer
				for _, m := range f.memberships[tenantID] {
					if m.UserID == u.ID {
						role = m.Role
					}
				}
				out = append(out, domain.PersonMembership{TenantID: tenantID, UserID: u.ID, Email: u.Email, DisplayName: u.DisplayName, Role: role})
			}
		}
	}
	_ = email
	return out, nil
}

func (f *fakeStore) EnsurePersonForEmail(_ context.Context, email string) (domain.PersonIdentity, error) {
	ms, _ := f.FindUserMembershipsByEmail(context.Background(), email)
	return domain.PersonIdentity{Email: strings.ToLower(strings.TrimSpace(email)), Users: ms}, nil
}

// helper for tests to seed a session directly
func (f *fakeStore) seedPersonSession(sess domain.PersonSession, rawToken string) {
	if f.personSessions == nil { f.personSessions = make(map[[32]byte]domain.PersonSession) }
	if f.sessionsByID == nil { f.sessionsByID = make(map[string]domain.PersonSession) }
	hash := sha256.Sum256([]byte(rawToken))
	sess.TokenHash = hash
	if sess.ID == "" { sess.ID = fmt.Sprintf("sess-%d", len(f.sessionsByID)+1) }
	f.personSessions[hash] = sess
	f.sessionsByID[sess.ID] = sess
}
func (f *fakeStore) UpdatePersonSessionActiveTenant(ctx context.Context, sessionID string, tenantID, userID string, role domain.Role, scopes []domain.Scope, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time) (domain.PersonSession, error) {
	return f.RotatePersonSessionToken(ctx, sessionID, newTokenHash, newCSRF, now, inactivityExpiresAt, absoluteExpiresAt, tenantID, userID, role, scopes)
}
