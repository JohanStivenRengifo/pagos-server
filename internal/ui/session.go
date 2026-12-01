package ui

import (
	"time"

	"pagos/internal/domain"
)

// Session is the UI view of an authenticated person session.
type Session struct {
	ID                string
	TenantID          string
	UserID            string
	Role              domain.Role
	Scopes            []domain.Scope
	CSRFToken         string
	ExpiresAt         time.Time
	AbsoluteExpiresAt time.Time
	CreatedAt         time.Time
	Email             string
}
