package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"pagos/internal/domain"
	"pagos/internal/testutil"
)

func newTeamTestRepo(t *testing.T) *Store {
	t.Helper()
	databaseURL := os.Getenv("TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	schema := fmt.Sprintf("store_team_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, `CREATE SCHEMA `+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), `DROP SCHEMA `+pgx.Identifier{schema}.Sanitize()+` CASCADE`)
	})
	separator := "?"
	if strings.Contains(databaseURL, "?") {
		separator = "&"
	}
	repo, err := New(ctx, databaseURL+separator+"search_path="+schema, testutil.RawMailCipher(t), testutil.PublicTokenKey(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	return repo
}

func seedTeamTenant(t *testing.T, repo *Store) (tenantID, ownerUserID, ownerMembershipID string) {
	t.Helper()
	ctx := context.Background()
	suffix := time.Now().UnixNano()
	tenant, err := repo.CreateTenant(ctx, NewTenant{
		RegisteredEmail: fmt.Sprintf("dueno-%d@example.com", suffix),
		AccountSuffix:   "4321", AccountKey: "3000000000", InboundDomain: "in.example.com",
	})
	if err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	owner, err := repo.CreateUser(ctx, NewUser{TenantID: tenant.ID, Email: fmt.Sprintf("dueno-%d@example.com", suffix), DisplayName: "Dueño"})
	if err != nil {
		t.Fatalf("CreateUser owner: %v", err)
	}
	membership, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenant.ID, UserID: owner.ID, Role: domain.RoleOwner})
	if err != nil {
		t.Fatalf("CreateMembership owner: %v", err)
	}
	return tenant.ID, owner.ID, membership.ID
}

func hashInvitationToken(t *testing.T, token string) [32]byte {
	t.Helper()
	return sha256.Sum256([]byte(token))
}

func TestTeamInvitationLifecycle(t *testing.T) {
	repo := newTeamTestRepo(t)
	ctx := context.Background()
	tenantID, ownerUserID, _ := seedTeamTenant(t, repo)
	invitee := fmt.Sprintf("invitado-%d@example.com", time.Now().UnixNano())

	created, err := repo.CreateTeamInvitation(ctx, domain.NewTeamInvitation{
		TenantID: tenantID, Email: invitee, Role: domain.RoleAdmin, InvitedByUserID: ownerUserID,
	})
	if err != nil {
		t.Fatalf("CreateTeamInvitation: %v", err)
	}
	if created.Token == "" || created.ID == "" || created.Role != domain.RoleAdmin || !created.Pending(time.Now().UTC()) {
		t.Fatalf("created invitation = %+v", created)
	}
	if got := created.ExpiresAt.Sub(created.CreatedAt); got < 71*time.Hour || got > 73*time.Hour {
		t.Fatalf("invitation TTL = %v, want about 72h", got)
	}

	hash := hashInvitationToken(t, created.Token)
	resolved, found, err := repo.ResolveTeamInvitation(ctx, hash)
	if err != nil || !found {
		t.Fatalf("ResolveTeamInvitation = %+v, %t, %v", resolved, found, err)
	}
	if resolved.Invitation.Email != invitee || resolved.Invitation.Role != domain.RoleAdmin || resolved.TenantName == "" {
		t.Fatalf("resolved context = %+v", resolved)
	}

	if _, err := repo.AcceptTeamInvitation(ctx, hash, "otro@example.com", time.Now().UTC()); !errors.Is(err, ErrInvitationEmailMismatch) {
		t.Fatalf("accept with foreign email = %v, want ErrInvitationEmailMismatch", err)
	}
	acceptance, err := repo.AcceptTeamInvitation(ctx, hash, invitee, time.Now().UTC())
	if err != nil {
		t.Fatalf("AcceptTeamInvitation: %v", err)
	}
	if !acceptance.MembershipCreated || acceptance.UserID == "" {
		t.Fatalf("acceptance = %+v, want created membership", acceptance)
	}
	memberships, err := repo.FindUserMembershipsByEmail(ctx, invitee)
	if err != nil || len(memberships) != 1 || memberships[0].TenantID != tenantID || memberships[0].Role != domain.RoleAdmin {
		t.Fatalf("invitee memberships = %+v, %v", memberships, err)
	}
	if _, err := repo.AcceptTeamInvitation(ctx, hash, invitee, time.Now().UTC()); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("second accept = %v, want ErrInvitationUsed", err)
	}
	pending, err := repo.ListTeamInvitations(ctx, tenantID)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending invitations after accept = %+v, %v", pending, err)
	}
}

func TestTeamInvitationExpiryRevocationAndReplacement(t *testing.T) {
	repo := newTeamTestRepo(t)
	ctx := context.Background()
	tenantID, ownerUserID, _ := seedTeamTenant(t, repo)
	invitee := fmt.Sprintf("vencida-%d@example.com", time.Now().UnixNano())

	created, err := repo.CreateTeamInvitation(ctx, domain.NewTeamInvitation{TenantID: tenantID, Email: invitee, Role: domain.RoleCashier, InvitedByUserID: ownerUserID})
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE team_invitations SET created_at=now() - interval '73 hours', expires_at=now() - interval '1 minute' WHERE id=$1`, created.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.AcceptTeamInvitation(ctx, hashInvitationToken(t, created.Token), invitee, time.Now().UTC()); !errors.Is(err, ErrInvitationExpired) {
		t.Fatalf("expired accept = %v, want ErrInvitationExpired", err)
	}

	replacement, err := repo.CreateTeamInvitation(ctx, domain.NewTeamInvitation{TenantID: tenantID, Email: invitee, Role: domain.RoleViewer, InvitedByUserID: ownerUserID})
	if err != nil {
		t.Fatalf("replacement invitation: %v", err)
	}
	if err := repo.RevokeTeamInvitation(ctx, tenantID, replacement.ID); err != nil {
		t.Fatalf("RevokeTeamInvitation: %v", err)
	}
	if _, err := repo.AcceptTeamInvitation(ctx, hashInvitationToken(t, replacement.Token), invitee, time.Now().UTC()); !errors.Is(err, ErrInvitationNotFound) {
		t.Fatalf("revoked accept = %v, want ErrInvitationNotFound", err)
	}
	if _, found, err := repo.ResolveTeamInvitation(ctx, hashInvitationToken(t, "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f")); err != nil || found {
		t.Fatalf("unknown token found=%t err=%v", found, err)
	}
	if _, err := repo.CreateTeamInvitation(ctx, domain.NewTeamInvitation{TenantID: tenantID, Email: invitee, Role: domain.RoleOwner}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("OWNER invitation = %v, want ErrInvalidInput", err)
	}
}

func TestLastOwnerCannotBeDemotedOrRemoved(t *testing.T) {
	repo := newTeamTestRepo(t)
	ctx := context.Background()
	tenantID, ownerUserID, ownerMembershipID := seedTeamTenant(t, repo)

	if _, err := repo.UpdateMembershipRole(ctx, tenantID, ownerMembershipID, domain.RoleViewer, domain.RoleOwner, ownerUserID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("demote last owner = %v, want ErrLastOwner", err)
	}
	if err := repo.RevokeMembership(ctx, tenantID, ownerMembershipID, domain.RoleOwner, ownerUserID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("remove last owner = %v, want ErrLastOwner", err)
	}
	if _, err := repo.UpdateMembershipRole(ctx, tenantID, ownerMembershipID, domain.RoleAdmin, domain.RoleAdmin, "admin-user"); !errors.Is(err, ErrRoleNotAssignable) {
		t.Fatalf("admin changes owner = %v, want ErrRoleNotAssignable", err)
	}
	if _, err := repo.UpdateMembershipRole(ctx, tenantID, ownerMembershipID, domain.RoleOwner, domain.RoleAdmin, "admin-user"); !errors.Is(err, ErrRoleNotAssignable) {
		t.Fatalf("admin assigns owner = %v, want ErrRoleNotAssignable", err)
	}

	// The database trigger is a backstop even when the store guard is bypassed.
	tx, err := repo.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, tenantID); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `UPDATE memberships SET role='VIEWER' WHERE id=$1`, ownerMembershipID)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("direct demotion error = %v, want check_violation from last-owner trigger", err)
	}

	second, err := repo.CreateUser(ctx, NewUser{TenantID: tenantID, Email: fmt.Sprintf("segundo-%d@example.com", time.Now().UnixNano())})
	if err != nil {
		t.Fatal(err)
	}
	secondMembership, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantID, UserID: second.ID, Role: domain.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.UpdateMembershipRole(ctx, tenantID, secondMembership.ID, domain.RoleOwner, domain.RoleOwner, ownerUserID); err != nil {
		t.Fatalf("owner promotes second owner: %v", err)
	}
	if _, err := repo.UpdateMembershipRole(ctx, tenantID, ownerMembershipID, domain.RoleAdmin, domain.RoleOwner, ownerUserID); err != nil {
		t.Fatalf("demote with another owner present: %v", err)
	}
	if err := repo.RevokeMembership(ctx, tenantID, secondMembership.ID, domain.RoleOwner, ownerUserID); !errors.Is(err, ErrLastOwner) {
		t.Fatalf("remove remaining owner = %v, want ErrLastOwner", err)
	}
}

func TestMembershipRoleChangeAndRevocationInvalidateTenantSessionsOnly(t *testing.T) {
	repo := newTeamTestRepo(t)
	ctx := context.Background()
	tenantA, ownerA, _ := seedTeamTenant(t, repo)
	suffix := time.Now().UnixNano()
	email := fmt.Sprintf("miembro-%d@example.com", suffix)

	// Same email belongs to two businesses; sessions are per tenant.
	otherTenant, err := repo.CreateTenant(ctx, NewTenant{RegisteredEmail: fmt.Sprintf("otro-%d@example.com", suffix), AccountSuffix: "1111", AccountKey: "3000000001", InboundDomain: "in.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	memberA, err := repo.CreateUser(ctx, NewUser{TenantID: tenantA, Email: email, DisplayName: "Miembro"})
	if err != nil {
		t.Fatal(err)
	}
	membershipA, err := repo.CreateMembership(ctx, NewMembership{TenantID: tenantA, UserID: memberA.ID, Role: domain.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	memberB, err := repo.CreateUser(ctx, NewUser{TenantID: otherTenant.ID, Email: email, DisplayName: "Miembro"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.CreateMembership(ctx, NewMembership{TenantID: otherTenant.ID, UserID: memberB.ID, Role: domain.RoleAdmin}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	createSession := func(tenantID, userID, raw string) [32]byte {
		hash := sha256.Sum256([]byte(raw))
		if _, err := repo.CreatePersonSession(ctx, domain.PersonSession{
			CSRFToken: strings.Repeat("a", 32), Email: email, ActiveTenantID: tenantID, ActiveUserID: userID,
			ActiveRole: domain.RoleAdmin, CreatedAt: now, LastActivityAt: now,
			InactivityExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour),
		}, hash); err != nil {
			t.Fatalf("CreatePersonSession: %v", err)
		}
		return hash
	}
	sessionA := createSession(tenantA, memberA.ID, "raw-session-a")
	sessionB := createSession(otherTenant.ID, memberB.ID, "raw-session-b")

	if _, err := repo.UpdateMembershipRole(ctx, tenantA, membershipA.ID, domain.RoleViewer, domain.RoleOwner, ownerA); err != nil {
		t.Fatalf("UpdateMembershipRole: %v", err)
	}
	if _, ok, err := repo.GetPersonSessionByTokenHash(ctx, sessionA, now); err != nil || ok {
		t.Fatalf("session in changed tenant still valid: ok=%t err=%v", ok, err)
	}
	if _, ok, err := repo.GetPersonSessionByTokenHash(ctx, sessionB, now); err != nil || !ok {
		t.Fatalf("session in other tenant = ok:%t err:%v, want still valid", ok, err)
	}

	sessionA2 := createSession(tenantA, memberA.ID, "raw-session-a2")
	if err := repo.RevokeMembership(ctx, tenantA, membershipA.ID, domain.RoleOwner, ownerA); err != nil {
		t.Fatalf("RevokeMembership: %v", err)
	}
	if _, ok, err := repo.GetPersonSessionByTokenHash(ctx, sessionA2, now); err != nil || ok {
		t.Fatalf("session after access revocation: ok=%t err=%v", ok, err)
	}
}
