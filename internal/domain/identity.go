package domain

import (
	"context"
	"time"
)

type Scope string

const (
	ScopeIntentsWrite   Scope = "intents:write"
	ScopeIntentsRead    Scope = "intents:read"
	ScopeWebhooksManage Scope = "webhooks:manage"
	ScopeAdmin          Scope = "admin"
)

func (s Scope) Valid() bool {
	switch s {
	case ScopeIntentsWrite, ScopeIntentsRead, ScopeWebhooksManage, ScopeAdmin:
		return true
	default:
		return false
	}
}

func HasScope(scopes []Scope, wanted Scope) bool {
	for _, scope := range scopes {
		if scope == wanted || scope == ScopeAdmin {
			return true
		}
	}
	return false
}

type Role string

const (
	RoleOwner   Role = "OWNER"
	RoleAdmin   Role = "ADMIN"
	RoleCashier Role = "CASHIER"
	RoleViewer  Role = "VIEWER"
)

func (r Role) Valid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleCashier, RoleViewer:
		return true
	default:
		return false
	}
}

type User struct {
	ID          string
	TenantID    string
	Email       string
	DisplayName string
	CreatedAt   time.Time
}

type NewUser struct {
	TenantID    string
	Email       string
	DisplayName string
}

type Membership struct {
	ID        string
	TenantID  string
	UserID    string
	Role      Role
	CreatedAt time.Time
}

type NewMembership struct {
	TenantID string
	UserID   string
	Role     Role
}

type APIKey struct {
	ID              string
	TenantID        string
	Name            string
	Prefix          string
	Scopes          []Scope
	CreatedByUserID string
	CreatedAt       time.Time
	LastUsedAt      *time.Time
	RevokedAt       *time.Time
}

type NewAPIKey struct {
	TenantID        string
	Name            string
	Scopes          []Scope
	CreatedByUserID string
}

type CreatedAPIKey struct {
	APIKey
	Secret string
}

type APIKeyResolution struct {
	Tenant Tenant
	KeyID  string
	Scopes []Scope
	UserID string
	Role   Role
}

type AuditActor struct {
	Type   string
	UserID string
	KeyID  string
	IP     string
}

type AuditEntry struct {
	ID          string
	TenantID    string
	ActorUserID string
	ActorKeyID  string
	ActorType   string
	Action      string
	TargetType  string
	TargetID    string
	IP          string
	Diff        map[string]any
	CreatedAt   time.Time
}

type auditActorContextKey struct{}

func WithAuditActor(ctx context.Context, actor AuditActor) context.Context {
	return context.WithValue(ctx, auditActorContextKey{}, actor)
}

func AuditActorFromContext(ctx context.Context) AuditActor {
	actor, _ := ctx.Value(auditActorContextKey{}).(AuditActor)
	return actor
}
