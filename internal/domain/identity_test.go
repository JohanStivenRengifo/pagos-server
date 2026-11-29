package domain

import (
	"context"
	"testing"
)

func TestIdentityRolesAndScopesValidate(t *testing.T) {
	for _, role := range []Role{RoleOwner, RoleAdmin, RoleCashier, RoleViewer} {
		if !role.Valid() {
			t.Errorf("role %q should be valid", role)
		}
	}
	for _, role := range []Role{"", "SUPERUSER", "owner"} {
		if role.Valid() {
			t.Errorf("role %q should be invalid", role)
		}
	}
	for _, scope := range []Scope{ScopeIntentsWrite, ScopeIntentsRead, ScopeWebhooksManage, ScopeAdmin} {
		if !scope.Valid() {
			t.Errorf("scope %q should be valid", scope)
		}
	}
	for _, scope := range []Scope{"", "intents:delete", "ADMIN"} {
		if scope.Valid() {
			t.Errorf("scope %q should be invalid", scope)
		}
	}
}

func TestHasScopeRequiresExactScope(t *testing.T) {
	scopes := []Scope{ScopeIntentsRead, ScopeIntentsWrite}
	if !HasScope(scopes, ScopeIntentsRead) {
		t.Fatal("intents:read should be present")
	}
	if HasScope(scopes, ScopeAdmin) {
		t.Fatal("unrelated scopes must not imply admin")
	}
}

func TestAdminScopeGrantsAllAPIScopes(t *testing.T) {
	scopes := []Scope{ScopeAdmin}
	for _, scope := range []Scope{ScopeIntentsWrite, ScopeIntentsRead, ScopeWebhooksManage, ScopeAdmin} {
		if !HasScope(scopes, scope) {
			t.Errorf("admin scope should grant %q", scope)
		}
	}
}

func TestAuditActorContextRoundTrip(t *testing.T) {
	actor := AuditActor{Type: "api_key", KeyID: "key-1", IP: "203.0.113.8"}
	ctx := WithAuditActor(context.Background(), actor)
	if got := AuditActorFromContext(ctx); got != actor {
		t.Fatalf("AuditActorFromContext() = %+v, want %+v", got, actor)
	}
	if got := AuditActorFromContext(context.Background()); got != (AuditActor{}) {
		t.Fatalf("AuditActorFromContext() without actor = %+v, want zero value", got)
	}
}
