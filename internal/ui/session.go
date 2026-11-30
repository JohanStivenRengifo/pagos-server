package ui

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"

	"pagos/internal/domain"
)

type Session struct {
	ID        string
	TenantID  string
	UserID    string
	Role      domain.Role
	Scopes    []domain.Scope
	CSRFToken string
	ExpiresAt time.Time
	CreatedAt time.Time
}

type SessionStore struct {
	mu           sync.Mutex
	sessions     map[string]Session
	loginTokens  map[string]time.Time
	now          func() time.Time
	ttl          time.Duration
	loginTokenTTL time.Duration
}

func NewSessionStore(now func() time.Time) *SessionStore {
	if now == nil {
		now = time.Now
	}
	return &SessionStore{
		sessions:      make(map[string]Session),
		loginTokens:   make(map[string]time.Time),
		now:           now,
		ttl:           8 * time.Hour,
		loginTokenTTL: 1 * time.Hour,
	}
}

func (s *SessionStore) Create(tenantID, userID string, role domain.Role, scopes []domain.Scope) Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, _ := randomToken(32)
	csrf, _ := randomToken(32)
	now := s.now().UTC()
	session := Session{
		ID:        id,
		TenantID:  tenantID,
		UserID:    userID,
		Role:      role,
		Scopes:    append([]domain.Scope(nil), scopes...),
		CSRFToken: csrf,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}
	s.sessions[id] = session
	return session
}

func (s *SessionStore) Get(id string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[id]
	if !ok {
		return Session{}, false
	}
	if s.now().UTC().After(session.ExpiresAt) {
		delete(s.sessions, id)
		return Session{}, false
	}
	return session, true
}

func (s *SessionStore) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, id)
}

func (s *SessionStore) IssueLoginToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, _ := randomToken(32)
	s.loginTokens[token] = s.now().UTC().Add(s.loginTokenTTL)
	// prune
	for t, exp := range s.loginTokens {
		if s.now().UTC().After(exp) {
			delete(s.loginTokens, t)
		}
	}
	return token
}

func (s *SessionStore) ValidateLoginToken(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.loginTokens[token]
	if !ok {
		return false
	}
	if s.now().UTC().After(exp) {
		delete(s.loginTokens, token)
		return false
	}
	return true
}

func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
