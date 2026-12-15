package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"pagos/internal/domain"
)

const teamInvitationColumns = `id, tenant_id::text, email, role, COALESCE(invited_by_user_id::text, ''),
	expires_at, accepted_at, revoked_at, created_at`

func scanTeamInvitation(row pgx.Row) (domain.TeamInvitation, error) {
	var invitation domain.TeamInvitation
	var role string
	err := row.Scan(&invitation.ID, &invitation.TenantID, &invitation.Email, &role,
		&invitation.InvitedByUserID, &invitation.ExpiresAt, &invitation.AcceptedAt,
		&invitation.RevokedAt, &invitation.CreatedAt)
	invitation.Role = domain.Role(role)
	return invitation, err
}

func (s *Store) withInvitationTokenTx(ctx context.Context, tokenHash [32]byte, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.invitation_token_hash', $1, true)`, fmt.Sprintf("%x", tokenHash)); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func validInvitedRole(role domain.Role) bool {
	return role == domain.RoleAdmin || role == domain.RoleCashier || role == domain.RoleViewer
}

func (s *Store) CreateTeamInvitation(ctx context.Context, input domain.NewTeamInvitation) (domain.CreatedTeamInvitation, error) {
	email, err := canonicalEmail(input.Email)
	if err != nil {
		return domain.CreatedTeamInvitation{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	if !validInvitedRole(input.Role) {
		return domain.CreatedTeamInvitation{}, fmt.Errorf("%w: invited role must be ADMIN, CASHIER or VIEWER", ErrInvalidInput)
	}
	token, tokenHash, err := domain.GenerateInvitationToken()
	if err != nil {
		return domain.CreatedTeamInvitation{}, err
	}
	var created domain.CreatedTeamInvitation
	err = s.withTenantTx(ctx, input.TenantID, func(tx pgx.Tx) error {
		if input.InvitedByUserID != "" {
			var member bool
			if err := tx.QueryRow(ctx, `
				SELECT EXISTS(SELECT 1 FROM memberships WHERE tenant_id=$1 AND user_id=$2)`,
				input.TenantID, input.InvitedByUserID).Scan(&member); err != nil {
				return err
			}
			if !member {
				return ErrUserNotFound
			}
		}
		// A new invitation supersedes any outstanding one for the same email.
		if _, err := tx.Exec(ctx, `
			UPDATE team_invitations SET revoked_at=now()
			WHERE tenant_id=$1 AND email=$2 AND accepted_at IS NULL AND revoked_at IS NULL`,
			input.TenantID, email); err != nil {
			return err
		}
		invitation, err := scanTeamInvitation(tx.QueryRow(ctx, `
			INSERT INTO team_invitations (tenant_id, email, role, token_hash, invited_by_user_id, expires_at)
			VALUES ($1, $2, $3, $4, NULLIF($5, '')::uuid, $6)
			RETURNING `+teamInvitationColumns,
			input.TenantID, email, input.Role, tokenHash[:], input.InvitedByUserID,
			time.Now().UTC().Add(domain.InvitationTTL)))
		if err != nil {
			return err
		}
		created.TeamInvitation = invitation
		created.Token = token
		return writeAuditTx(ctx, tx, input.TenantID, "team.invite", "team_invitation", invitation.ID, map[string]any{
			"email": email, "role": input.Role,
		})
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.CreatedTeamInvitation{}, ErrInvitationExists
		}
		return domain.CreatedTeamInvitation{}, fmt.Errorf("create team invitation: %w", err)
	}
	return created, nil
}

// ListTeamInvitations returns outstanding (pending) invitations for a business.
func (s *Store) ListTeamInvitations(ctx context.Context, tenantID string) ([]domain.TeamInvitation, error) {
	invitations := make([]domain.TeamInvitation, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT `+teamInvitationColumns+` FROM team_invitations
			WHERE tenant_id=$1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
			ORDER BY created_at DESC, id DESC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			invitation, err := scanTeamInvitation(rows)
			if err != nil {
				return err
			}
			invitations = append(invitations, invitation)
		}
		return rows.Err()
	})
	return invitations, err
}

func (s *Store) RevokeTeamInvitation(ctx context.Context, tenantID, invitationID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var email string
		var acceptedAt, revokedAt *time.Time
		err := tx.QueryRow(ctx, `
			SELECT email, accepted_at, revoked_at FROM team_invitations
			WHERE tenant_id=$1 AND id=$2`, tenantID, invitationID).Scan(&email, &acceptedAt, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvitationNotFound
		}
		if err != nil {
			return err
		}
		if acceptedAt != nil {
			return ErrInvitationUsed
		}
		if revokedAt != nil {
			return nil
		}
		if _, err := tx.Exec(ctx, `
			UPDATE team_invitations SET revoked_at=now()
			WHERE tenant_id=$1 AND id=$2 AND accepted_at IS NULL AND revoked_at IS NULL`,
			tenantID, invitationID); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "team.invitation_revoked", "team_invitation", invitationID, map[string]any{
			"email": email,
		})
	})
}

// ResolveTeamInvitation looks an invitation up by token hash before login.
// Callers must check Pending(now) before disclosing anything.
func (s *Store) ResolveTeamInvitation(ctx context.Context, tokenHash [32]byte) (domain.TeamInvitationContext, bool, error) {
	var out domain.TeamInvitationContext
	found := false
	err := s.withInvitationTokenTx(ctx, tokenHash, func(tx pgx.Tx) error {
		var role string
		err := tx.QueryRow(ctx, `
			SELECT i.id, i.tenant_id::text, i.email, i.role, COALESCE(i.invited_by_user_id::text, ''),
				i.expires_at, i.accepted_at, i.revoked_at, i.created_at,
				COALESCE(NULLIF(t.business_name, ''), t.registered_email)
			FROM team_invitations i
			JOIN tenants t ON t.id = i.tenant_id
			WHERE i.token_hash=$1`, tokenHash[:]).Scan(
			&out.Invitation.ID, &out.Invitation.TenantID, &out.Invitation.Email, &role,
			&out.Invitation.InvitedByUserID, &out.Invitation.ExpiresAt, &out.Invitation.AcceptedAt,
			&out.Invitation.RevokedAt, &out.Invitation.CreatedAt, &out.TenantName)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Invitation.Role = domain.Role(role)
		found = true
		return nil
	})
	return out, found, err
}

// AcceptTeamInvitation consumes the invitation exactly once, creates the user
// for the invited email when it does not exist and adds the invited membership.
// An existing membership keeps its current role (accepting never demotes).
func (s *Store) AcceptTeamInvitation(ctx context.Context, tokenHash [32]byte, email string, now time.Time) (domain.TeamInvitationAcceptance, error) {
	email, err := canonicalEmail(email)
	if err != nil {
		return domain.TeamInvitationAcceptance{}, fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	var acceptance domain.TeamInvitationAcceptance
	err = s.withInvitationTokenTx(ctx, tokenHash, func(tx pgx.Tx) error {
		invitation, err := scanTeamInvitation(tx.QueryRow(ctx, `
			SELECT `+teamInvitationColumns+` FROM team_invitations WHERE token_hash=$1 FOR UPDATE`,
			tokenHash[:]))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvitationNotFound
		}
		if err != nil {
			return err
		}
		switch {
		case invitation.AcceptedAt != nil:
			return ErrInvitationUsed
		case invitation.RevokedAt != nil:
			return ErrInvitationNotFound
		case !now.UTC().Before(invitation.ExpiresAt):
			return ErrInvitationExpired
		case !strings.EqualFold(invitation.Email, email):
			return ErrInvitationEmailMismatch
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, invitation.TenantID); err != nil {
			return err
		}
		var userID string
		if err := tx.QueryRow(ctx, `
			INSERT INTO users (tenant_id, email)
			VALUES ($1, $2)
			ON CONFLICT (tenant_id, email) DO UPDATE SET email=EXCLUDED.email
			RETURNING id`, invitation.TenantID, email).Scan(&userID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO memberships (tenant_id, user_id, role)
			VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, user_id) DO NOTHING`,
			invitation.TenantID, userID, invitation.Role)
		if err != nil {
			return err
		}
		acceptance.MembershipCreated = tag.RowsAffected() == 1
		tag, err = tx.Exec(ctx, `
			UPDATE team_invitations SET accepted_at=$2
			WHERE id=$1 AND accepted_at IS NULL AND revoked_at IS NULL`,
			invitation.ID, now.UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrInvitationUsed
		}
		invitation.AcceptedAt = &now
		acceptance.Invitation = invitation
		acceptance.UserID = userID
		actor := domain.AuditActorFromContext(ctx)
		if actor.Type == "" {
			actor.Type = "user"
		}
		if actor.UserID == "" {
			actor.UserID = userID
		}
		return writeAuditTxWithActor(ctx, tx, invitation.TenantID, actor, "team.invitation_accepted", "team_invitation", invitation.ID, map[string]any{
			"email": email, "role": invitation.Role, "membership_created": acceptance.MembershipCreated,
		})
	})
	if err != nil {
		return domain.TeamInvitationAcceptance{}, err
	}
	return acceptance, nil
}

func (s *Store) ListTeamMembers(ctx context.Context, tenantID string) ([]domain.TeamMember, error) {
	members := make([]domain.TeamMember, 0)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT m.id, m.user_id, m.tenant_id, u.email, u.display_name, m.role, m.created_at
			FROM memberships m
			JOIN users u ON u.id = m.user_id AND u.tenant_id = m.tenant_id
			WHERE m.tenant_id=$1
			ORDER BY m.created_at, m.id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var member domain.TeamMember
			var role string
			if err := rows.Scan(&member.MembershipID, &member.UserID, &member.TenantID,
				&member.Email, &member.DisplayName, &role, &member.CreatedAt); err != nil {
				return err
			}
			member.Role = domain.Role(role)
			members = append(members, member)
		}
		return rows.Err()
	})
	return members, err
}

// UpdateMembershipRole changes a member role. Only OWNER may grant or touch
// OWNER; the last OWNER cannot be demoted. Sessions of that user in the tenant
// are revoked so the new role applies immediately.
func (s *Store) UpdateMembershipRole(ctx context.Context, tenantID, membershipID string, newRole, actorRole domain.Role, actorUserID string) (domain.Membership, error) {
	if !newRole.Valid() {
		return domain.Membership{}, fmt.Errorf("%w: invalid role", ErrInvalidInput)
	}
	if actorRole != domain.RoleOwner && actorRole != domain.RoleAdmin {
		return domain.Membership{}, ErrRoleNotAssignable
	}
	var updated domain.Membership
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var currentRole domain.Role
		var userID, email string
		var createdAt time.Time
		err := tx.QueryRow(ctx, `
			SELECT m.role, m.user_id::text, u.email, m.created_at
			FROM memberships m
			JOIN users u ON u.id = m.user_id AND u.tenant_id = m.tenant_id
			WHERE m.tenant_id=$1 AND m.id=$2
			FOR UPDATE OF m`, tenantID, membershipID).Scan(&currentRole, &userID, &email, &createdAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMembershipNotFound
		}
		if err != nil {
			return err
		}
		if !domain.CanAssignRole(actorRole, newRole) || (currentRole == domain.RoleOwner && actorRole != domain.RoleOwner) {
			return ErrRoleNotAssignable
		}
		if currentRole == domain.RoleOwner && newRole != domain.RoleOwner {
			if err := ensureAnotherOwner(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		if currentRole == newRole {
			updated = domain.Membership{ID: membershipID, TenantID: tenantID, UserID: userID, Role: currentRole, CreatedAt: createdAt}
			return nil
		}
		err = tx.QueryRow(ctx, `
			UPDATE memberships SET role=$3
			WHERE tenant_id=$1 AND id=$2
			RETURNING id, tenant_id, user_id, role, created_at`,
			tenantID, membershipID, newRole).Scan(
			&updated.ID, &updated.TenantID, &updated.UserID, &updated.Role, &updated.CreatedAt)
		if err != nil {
			return err
		}
		if err := revokeTenantSessionsTx(ctx, tx, tenantID, email, "role_changed", time.Now().UTC()); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "team.role_changed", "membership", membershipID, map[string]any{
			"email": email, "from": currentRole, "to": newRole, "actor_user_id": actorUserID,
		})
	})
	if err != nil {
		return domain.Membership{}, teamWriteErr("update membership role", err)
	}
	return updated, nil
}

// RevokeMembership removes a member from a business and revokes their sessions
// in that tenant only. The last OWNER cannot be removed.
func (s *Store) RevokeMembership(ctx context.Context, tenantID, membershipID string, actorRole domain.Role, actorUserID string) error {
	if actorRole != domain.RoleOwner && actorRole != domain.RoleAdmin {
		return ErrRoleNotAssignable
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var currentRole domain.Role
		var email string
		err := tx.QueryRow(ctx, `
			SELECT m.role, u.email
			FROM memberships m
			JOIN users u ON u.id = m.user_id AND u.tenant_id = m.tenant_id
			WHERE m.tenant_id=$1 AND m.id=$2
			FOR UPDATE OF m`, tenantID, membershipID).Scan(&currentRole, &email)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrMembershipNotFound
		}
		if err != nil {
			return err
		}
		if currentRole == domain.RoleOwner {
			if actorRole != domain.RoleOwner {
				return ErrRoleNotAssignable
			}
			if err := ensureAnotherOwner(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, `DELETE FROM memberships WHERE tenant_id=$1 AND id=$2`, tenantID, membershipID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrMembershipNotFound
		}
		if err := revokeTenantSessionsTx(ctx, tx, tenantID, email, "access_revoked", time.Now().UTC()); err != nil {
			return err
		}
		return writeAuditTx(ctx, tx, tenantID, "team.access_revoked", "membership", membershipID, map[string]any{
			"email": email, "role": currentRole, "actor_user_id": actorUserID,
		})
	})
	return teamWriteErr("revoke membership", err)
}

func ensureAnotherOwner(ctx context.Context, tx pgx.Tx, tenantID string) error {
	// Lock every OWNER row so concurrent demotions serialize instead of both
	// seeing two owners and committing zero.
	rows, err := tx.Query(ctx, `
		SELECT id FROM memberships
		WHERE tenant_id=$1 AND role='OWNER'
		ORDER BY id
		FOR UPDATE`, tenantID)
	if err != nil {
		return err
	}
	owners := 0
	for rows.Next() {
		owners++
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if owners <= 1 {
		return ErrLastOwner
	}
	return nil
}

func revokeTenantSessionsTx(ctx context.Context, tx pgx.Tx, tenantID, email, reason string, now time.Time) error {
	_, err := tx.Exec(ctx, `
		UPDATE person_sessions SET revoked_at=$4, revoke_reason=$3
		WHERE email=$1 AND active_tenant_id=$2 AND revoked_at IS NULL`,
		strings.ToLower(strings.TrimSpace(email)), tenantID, reason, now.UTC())
	return err
}

func teamWriteErr(operation string, err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" {
		// The only check violation reachable from membership UPDATE/DELETE here
		// is the last-OWNER trigger (role values are validated in Go).
		return ErrLastOwner
	}
	if errors.Is(err, ErrLastOwner) || errors.Is(err, ErrRoleNotAssignable) ||
		errors.Is(err, ErrMembershipNotFound) || errors.Is(err, ErrUserNotFound) {
		return err
	}
	return fmt.Errorf("%s: %w", operation, err)
}
