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

// Capability is a permission a person can exercise in the business dashboard.
// The role matrix is the single source of truth for UI navigation, page access
// and write actions.
type Capability string

const (
	CapIntentsView       Capability = "intents.view"
	CapIntentsCreate     Capability = "intents.create"
	CapVerifierUse       Capability = "verifier.use"
	CapReviewReconcile   Capability = "review.reconcile"
	CapAccountsManage    Capability = "accounts.manage"
	CapTeamManage        Capability = "team.manage"
	CapKeysManage        Capability = "keys.manage"
	CapWebhooksManage    Capability = "webhooks.manage"
	CapAuditView         Capability = "audit.view"
	CapSettingsManage    Capability = "settings.manage"
	CapOwnershipTransfer Capability = "ownership.transfer"
	CapBusinessDelete    Capability = "business.delete"
)

// RoleCan reports whether role may exercise capability. Unknown capabilities
// are denied for every role.
func RoleCan(role Role, capability Capability) bool {
	switch capability {
	case CapIntentsView:
		return role == RoleOwner || role == RoleAdmin || role == RoleCashier || role == RoleViewer
	case CapIntentsCreate, CapVerifierUse:
		return role == RoleOwner || role == RoleAdmin || role == RoleCashier
	case CapReviewReconcile, CapAccountsManage, CapTeamManage, CapKeysManage,
		CapWebhooksManage, CapAuditView, CapSettingsManage:
		return role == RoleOwner || role == RoleAdmin
	case CapOwnershipTransfer, CapBusinessDelete:
		return role == RoleOwner
	default:
		return false
	}
}

// Permissions is the capability set rendered into templates.
type Permissions map[Capability]bool

// AllCapabilities is the complete matrix, used for exhaustive checks.
var AllCapabilities = []Capability{
	CapIntentsView, CapIntentsCreate, CapVerifierUse, CapReviewReconcile,
	CapAccountsManage, CapTeamManage, CapKeysManage, CapWebhooksManage,
	CapAuditView, CapSettingsManage, CapOwnershipTransfer, CapBusinessDelete,
}

func PermissionsFor(role Role) Permissions {
	permissions := make(Permissions)
	for _, capability := range AllCapabilities {
		if RoleCan(role, capability) {
			permissions[capability] = true
		}
	}
	return permissions
}

// Allows converts the template's string literal into a Capability.
func (p Permissions) Allows(name string) bool {
	return p[Capability(name)]
}

// CanAssignRole reports whether actor may give target role to a membership.
// Only an OWNER can grant or change OWNER, which is the ownership transfer.
func CanAssignRole(actor, target Role) bool {
	if !target.Valid() || (actor != RoleOwner && actor != RoleAdmin) {
		return false
	}
	if target == RoleOwner {
		return actor == RoleOwner
	}
	return true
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
