package httpapi

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"pagos/internal/domain"
	"pagos/internal/store"
)

// In-memory team behavior for handler tests that do not need PostgreSQL.
func (f *fakeStore) ListTeamMembers(_ context.Context, tenantID string) ([]domain.TeamMember, error) {
	members := make([]domain.TeamMember, 0)
	roles := make(map[string]domain.Role)
	for _, membership := range f.memberships[tenantID] {
		roles[membership.UserID] = membership.Role
	}
	for _, user := range f.users[tenantID] {
		role, ok := roles[user.ID]
		if !ok {
			continue
		}
		members = append(members, domain.TeamMember{
			MembershipID: "membership-" + user.ID, UserID: user.ID, TenantID: tenantID,
			Email: user.Email, DisplayName: user.DisplayName, Role: role, CreatedAt: user.CreatedAt,
		})
	}
	return members, nil
}

func (f *fakeStore) UpdateMembershipRole(_ context.Context, tenantID, membershipID string, newRole, actorRole domain.Role, _ string) (domain.Membership, error) {
	if !domain.CanAssignRole(actorRole, newRole) {
		return domain.Membership{}, store.ErrRoleNotAssignable
	}
	for i := range f.memberships[tenantID] {
		membership := &f.memberships[tenantID][i]
		if "membership-"+membership.UserID != membershipID {
			continue
		}
		if membership.Role == domain.RoleOwner && newRole != domain.RoleOwner && ownerCount(f.memberships[tenantID]) <= 1 {
			return domain.Membership{}, store.ErrLastOwner
		}
		membership.Role = newRole
		return *membership, nil
	}
	return domain.Membership{}, store.ErrMembershipNotFound
}

func (f *fakeStore) RevokeMembership(_ context.Context, tenantID, membershipID string, actorRole domain.Role, _ string) error {
	memberships := f.memberships[tenantID]
	for i := range memberships {
		if "membership-"+memberships[i].UserID != membershipID {
			continue
		}
		if memberships[i].Role == domain.RoleOwner {
			if actorRole != domain.RoleOwner {
				return store.ErrRoleNotAssignable
			}
			if ownerCount(memberships) <= 1 {
				return store.ErrLastOwner
			}
		}
		f.memberships[tenantID] = append(memberships[:i], memberships[i+1:]...)
		return nil
	}
	return store.ErrMembershipNotFound
}

func ownerCount(memberships []domain.Membership) int {
	count := 0
	for _, membership := range memberships {
		if membership.Role == domain.RoleOwner {
			count++
		}
	}
	return count
}

func (f *fakeStore) CreateTeamInvitation(_ context.Context, input domain.NewTeamInvitation) (domain.CreatedTeamInvitation, error) {
	if input.Role == domain.RoleOwner || !input.Role.Valid() {
		return domain.CreatedTeamInvitation{}, store.ErrInvalidInput
	}
	n := len(f.teamInvitations[input.TenantID]) + 1
	invitation := domain.TeamInvitation{
		ID: fmt.Sprintf("invitation-%d", n), TenantID: input.TenantID, Email: input.Email,
		Role: input.Role, InvitedByUserID: input.InvitedByUserID,
		ExpiresAt: time.Now().UTC().Add(domain.InvitationTTL), CreatedAt: time.Now().UTC(),
	}
	f.teamInvitations[input.TenantID] = append(f.teamInvitations[input.TenantID], invitation)
	token := fmt.Sprintf("invite-token-%d", n)
	f.invitationsByHash[fmt.Sprintf("%x", sha256.Sum256([]byte(token)))] = invitation
	return domain.CreatedTeamInvitation{TeamInvitation: invitation, Token: token}, nil
}

func (f *fakeStore) ListTeamInvitations(_ context.Context, tenantID string) ([]domain.TeamInvitation, error) {
	pending := make([]domain.TeamInvitation, 0)
	now := time.Now().UTC()
	for _, invitation := range f.teamInvitations[tenantID] {
		if invitation.Pending(now) {
			pending = append(pending, invitation)
		}
	}
	return pending, nil
}

func (f *fakeStore) RevokeTeamInvitation(_ context.Context, tenantID, invitationID string) error {
	for i := range f.teamInvitations[tenantID] {
		if f.teamInvitations[tenantID][i].ID != invitationID {
			continue
		}
		now := time.Now().UTC()
		if f.teamInvitations[tenantID][i].AcceptedAt != nil {
			return store.ErrInvitationUsed
		}
		f.teamInvitations[tenantID][i].RevokedAt = &now
		return nil
	}
	return store.ErrInvitationNotFound
}

func (f *fakeStore) ResolveTeamInvitation(_ context.Context, tokenHash [32]byte) (domain.TeamInvitationContext, bool, error) {
	invitation, ok := f.invitationsByHash[fmt.Sprintf("%x", tokenHash)]
	if !ok {
		return domain.TeamInvitationContext{}, false, nil
	}
	return domain.TeamInvitationContext{Invitation: invitation, TenantName: "Negocio"}, true, nil
}

func (f *fakeStore) AcceptTeamInvitation(_ context.Context, tokenHash [32]byte, email string, now time.Time) (domain.TeamInvitationAcceptance, error) {
	invitation, ok := f.invitationsByHash[fmt.Sprintf("%x", tokenHash)]
	if !ok {
		return domain.TeamInvitationAcceptance{}, store.ErrInvitationNotFound
	}
	if invitation.AcceptedAt != nil {
		return domain.TeamInvitationAcceptance{}, store.ErrInvitationUsed
	}
	if !now.Before(invitation.ExpiresAt) {
		return domain.TeamInvitationAcceptance{}, store.ErrInvitationExpired
	}
	if invitation.Email != email {
		return domain.TeamInvitationAcceptance{}, store.ErrInvitationEmailMismatch
	}
	user := domain.User{ID: "accepted-user", TenantID: invitation.TenantID, Email: email, CreatedAt: now}
	f.users[invitation.TenantID] = append(f.users[invitation.TenantID], user)
	f.memberships[invitation.TenantID] = append(f.memberships[invitation.TenantID], domain.Membership{
		ID: "membership-accepted", TenantID: invitation.TenantID, UserID: user.ID, Role: invitation.Role, CreatedAt: now,
	})
	accepted := now
	invitation.AcceptedAt = &accepted
	f.invitationsByHash[fmt.Sprintf("%x", tokenHash)] = invitation
	return domain.TeamInvitationAcceptance{Invitation: invitation, UserID: user.ID, MembershipCreated: true}, nil
}

func (f *fakeStore) EnqueueMail(_ context.Context, msg domain.MailOutboxMessage) (domain.MailOutboxMessage, error) {
	msg.ID = fmt.Sprintf("mail-%d", len(f.mailOutbox)+1)
	f.mailOutbox = append(f.mailOutbox, msg)
	return msg, nil
}
