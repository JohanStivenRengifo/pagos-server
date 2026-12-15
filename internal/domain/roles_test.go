package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestRoleCapabilityMatrix(t *testing.T) {
	allowed := map[Capability]map[Role]bool{
		CapIntentsView:       {RoleOwner: true, RoleAdmin: true, RoleCashier: true, RoleViewer: true},
		CapIntentsCreate:     {RoleOwner: true, RoleAdmin: true, RoleCashier: true, RoleViewer: false},
		CapVerifierUse:       {RoleOwner: true, RoleAdmin: true, RoleCashier: true, RoleViewer: false},
		CapReviewReconcile:   {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapAccountsManage:    {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapTeamManage:        {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapKeysManage:        {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapWebhooksManage:    {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapAuditView:         {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapSettingsManage:    {RoleOwner: true, RoleAdmin: true, RoleCashier: false, RoleViewer: false},
		CapOwnershipTransfer: {RoleOwner: true, RoleAdmin: false, RoleCashier: false, RoleViewer: false},
		CapBusinessDelete:    {RoleOwner: true, RoleAdmin: false, RoleCashier: false, RoleViewer: false},
	}
	roles := []Role{RoleOwner, RoleAdmin, RoleCashier, RoleViewer}
	for capability, byRole := range allowed {
		for _, role := range roles {
			want := byRole[role]
			if got := RoleCan(role, capability); got != want {
				t.Errorf("RoleCan(%s, %s) = %t, want %t", role, capability, got, want)
			}
		}
	}
	for _, role := range roles {
		if RoleCan(role, Capability("unknown")) {
			t.Errorf("RoleCan(%s, unknown) = true, want false", role)
		}
	}
	if RoleCan(Role(""), CapIntentsView) {
		t.Error("empty role must not grant capabilities")
	}
}

func TestPermissionsForExposeCapabilitiesToTemplates(t *testing.T) {
	viewer := PermissionsFor(RoleViewer)
	if !viewer.Allows(string(CapIntentsView)) {
		t.Error("viewer should allow intents.view")
	}
	for _, capability := range []Capability{CapIntentsCreate, CapTeamManage, CapOwnershipTransfer} {
		if viewer.Allows(string(capability)) {
			t.Errorf("viewer should not allow %s", capability)
		}
	}
	admin := PermissionsFor(RoleAdmin)
	if !admin.Allows(string(CapTeamManage)) || admin.Allows(string(CapOwnershipTransfer)) {
		t.Errorf("admin permissions = %+v", admin)
	}
	owner := PermissionsFor(RoleOwner)
	if !owner.Allows(string(CapOwnershipTransfer)) || !owner.Allows(string(CapBusinessDelete)) {
		t.Errorf("owner permissions = %+v", owner)
	}
}

func TestCanAssignRole(t *testing.T) {
	cases := []struct {
		actor  Role
		target Role
		want   bool
	}{
		{RoleOwner, RoleOwner, true},
		{RoleOwner, RoleAdmin, true},
		{RoleOwner, RoleCashier, true},
		{RoleOwner, RoleViewer, true},
		{RoleAdmin, RoleOwner, false},
		{RoleAdmin, RoleAdmin, true},
		{RoleAdmin, RoleCashier, true},
		{RoleAdmin, RoleViewer, true},
		{RoleCashier, RoleViewer, false},
		{RoleViewer, RoleViewer, false},
		{RoleOwner, Role("SUPERUSER"), false},
	}
	for _, tc := range cases {
		if got := CanAssignRole(tc.actor, tc.target); got != tc.want {
			t.Errorf("CanAssignRole(%s, %s) = %t, want %t", tc.actor, tc.target, got, tc.want)
		}
	}
}

func TestGenerateInvitationTokenIsHashedSingleUseSecret(t *testing.T) {
	token, hash, err := GenerateInvitationToken()
	if err != nil {
		t.Fatal(err)
	}
	if len(token) != 64 {
		t.Fatalf("token length = %d, want 64 hex chars", len(token))
	}
	if _, err := hex.DecodeString(token); err != nil {
		t.Fatalf("token is not hex: %v", err)
	}
	want := sha256.Sum256([]byte(token))
	if hash != want {
		t.Fatal("returned hash does not match sha256(token)")
	}
	other, otherHash, err := GenerateInvitationToken()
	if err != nil {
		t.Fatal(err)
	}
	if other == token || otherHash == hash {
		t.Fatal("invitation tokens must be unique")
	}
}
