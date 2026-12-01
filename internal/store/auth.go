package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

func (s *Store) withAuthSystemTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.auth_system', 'true', true)`); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) CreateOTPChallenge(ctx context.Context, email, codeHashHex string, expiresAt, now time.Time, requestIP string, maxAttempts int) (domain.OTPChallenge, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	hash, err := hex.DecodeString(codeHashHex)
	if err != nil || len(hash) != 32 {
		return domain.OTPChallenge{}, fmt.Errorf("%w: invalid code hash", ErrInvalidInput)
	}
	var c domain.OTPChallenge
	var hashOut []byte
	err = s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO otp_challenges (email, code_hash, created_at, expires_at, request_ip, max_attempts)
			VALUES ($1, $2, $3, $4, $5, $6)
			RETURNING id, email, code_hash, created_at, expires_at, consumed_at, attempt_count, max_attempts, request_ip`,
			email, hash, now.UTC(), expiresAt.UTC(), requestIP, maxAttempts,
		).Scan(&c.ID, &c.Email, &hashOut, &c.CreatedAt, &c.ExpiresAt, &c.ConsumedAt, &c.AttemptCount, &c.MaxAttempts, &c.RequestIP)
	})
	if err != nil {
		return domain.OTPChallenge{}, err
	}
	copy(c.CodeHash[:], hashOut)
	return c, nil
}

func (s *Store) GetLatestActiveOTPChallenge(ctx context.Context, email string, now time.Time) (domain.OTPChallenge, bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var c domain.OTPChallenge
	var hashOut []byte
	found := false
	err := s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT id, email, code_hash, created_at, expires_at, consumed_at, attempt_count, max_attempts, request_ip
			FROM otp_challenges
			WHERE email=$1 AND consumed_at IS NULL AND expires_at > $2
			ORDER BY created_at DESC, id DESC
			LIMIT 1`, email, now.UTC(),
		).Scan(&c.ID, &c.Email, &hashOut, &c.CreatedAt, &c.ExpiresAt, &c.ConsumedAt, &c.AttemptCount, &c.MaxAttempts, &c.RequestIP)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return domain.OTPChallenge{}, false, err
	}
	if !found {
		return domain.OTPChallenge{}, false, nil
	}
	copy(c.CodeHash[:], hashOut)
	return c, true, nil
}

func (s *Store) IncrementOTPAttempt(ctx context.Context, challengeID string, now time.Time) (domain.OTPChallenge, error) {
	var c domain.OTPChallenge
	var hashOut []byte
	err := s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			UPDATE otp_challenges
			SET attempt_count = attempt_count + 1
			WHERE id=$1
			RETURNING id, email, code_hash, created_at, expires_at, consumed_at, attempt_count, max_attempts, request_ip`,
			challengeID,
		).Scan(&c.ID, &c.Email, &hashOut, &c.CreatedAt, &c.ExpiresAt, &c.ConsumedAt, &c.AttemptCount, &c.MaxAttempts, &c.RequestIP)
	})
	if err != nil {
		return domain.OTPChallenge{}, err
	}
	copy(c.CodeHash[:], hashOut)
	return c, nil
}

func (s *Store) ConsumeOTPChallenge(ctx context.Context, challengeID string, now time.Time) error {
	return s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE otp_challenges SET consumed_at=$2
			WHERE id=$1 AND consumed_at IS NULL`, challengeID, now.UTC())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return domain.ErrOTPInvalid
		}
		return nil
	})
}

func (s *Store) InvalidateOTPChallenges(ctx context.Context, email string, now time.Time) error {
	email = strings.ToLower(strings.TrimSpace(email))
	return s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE otp_challenges SET consumed_at=$2
			WHERE email=$1 AND consumed_at IS NULL`, email, now.UTC())
		return err
	})
}

func (s *Store) CountRecentOTPChallenges(ctx context.Context, kind, value string, since time.Time) (int, error) {
	kind = strings.TrimSpace(kind)
	value = strings.ToLower(strings.TrimSpace(value))
	var count int
	err := s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		if kind == "email" {
			return tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM otp_challenges
				WHERE email=$1 AND created_at >= $2`, value, since.UTC()).Scan(&count)
		}
		if kind == "ip" {
			return tx.QueryRow(ctx, `
				SELECT COUNT(*) FROM otp_challenges
				WHERE request_ip=$1 AND created_at >= $2`, value, since.UTC()).Scan(&count)
		}
		return fmt.Errorf("%w: unknown otp rate limit kind", ErrInvalidInput)
	})
	return count, err
}

func (s *Store) RecordOTPRateLimitHit(ctx context.Context, kind, value string, windowStart time.Time) error {
	kind = strings.TrimSpace(kind)
	value = strings.ToLower(strings.TrimSpace(value))
	return s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO otp_rate_limits (kind, value, window_start, count)
			VALUES ($1, $2, $3, 1)
			ON CONFLICT (kind, value, window_start) DO UPDATE SET count = otp_rate_limits.count + 1`,
			kind, value, windowStart.UTC())
		return err
	})
}

func (s *Store) CreatePersonSession(ctx context.Context, session domain.PersonSession, rawTokenHash [32]byte) (domain.PersonSession, error) {
	csrf := strings.TrimSpace(session.CSRFToken)
	email := strings.ToLower(strings.TrimSpace(session.Email))
	if csrf == "" || email == "" {
		return domain.PersonSession{}, fmt.Errorf("%w: invalid session", ErrInvalidInput)
	}
	var activeTenantID any
	if session.ActiveTenantID != "" {
		activeTenantID = session.ActiveTenantID
	}
	var activeUserID any
	if session.ActiveUserID != "" {
		activeUserID = session.ActiveUserID
	}
	var activeRole any
	if session.ActiveRole != "" {
		activeRole = string(session.ActiveRole)
	}
	scopeStrings := make([]string, 0, len(session.ActiveScopes))
	for _, sc := range session.ActiveScopes {
		scopeStrings = append(scopeStrings, string(sc))
	}
	var out domain.PersonSession
	var tokenHash []byte
	var scopes []string
	err := s.withSessionEmailTx(ctx, email, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			INSERT INTO person_sessions (
				token_hash, csrf_token, email, active_tenant_id, active_user_id, active_role, active_scopes,
				created_at, last_activity_at, inactivity_expires_at, absolute_expires_at, ip, user_agent
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			RETURNING id, token_hash, csrf_token, email, COALESCE(active_tenant_id::text,''), COALESCE(active_user_id::text,''),
				COALESCE(active_role,''), active_scopes, created_at, last_activity_at, inactivity_expires_at, absolute_expires_at,
				revoked_at, revoke_reason, ip, user_agent`,
			rawTokenHash[:], csrf, email, activeTenantID, activeUserID, activeRole, scopeStrings,
			session.CreatedAt.UTC(), session.LastActivityAt.UTC(), session.InactivityExpiresAt.UTC(), session.AbsoluteExpiresAt.UTC(),
			session.IP, session.UserAgent,
		).Scan(&out.ID, &tokenHash, &out.CSRFToken, &out.Email, &out.ActiveTenantID, &out.ActiveUserID, &out.ActiveRole, &scopes,
			&out.CreatedAt, &out.LastActivityAt, &out.InactivityExpiresAt, &out.AbsoluteExpiresAt,
			&out.RevokedAt, &out.RevokeReason, &out.IP, &out.UserAgent)
	})
	if err != nil {
		return domain.PersonSession{}, err
	}
	copy(out.TokenHash[:], tokenHash)
	out.ActiveScopes = scopesFromStrings(scopes)
	return out, nil
}

func (s *Store) withSessionEmailTx(ctx context.Context, email string, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.session_email', $1, true)`, strings.ToLower(strings.TrimSpace(email))); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) withSessionTokenTx(ctx context.Context, tokenHash [32]byte, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT set_config('app.session_token_hash', $1, true)`, hex.EncodeToString(tokenHash[:])); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func scanPersonSession(row pgx.Row) (domain.PersonSession, error) {
	var out domain.PersonSession
	var tokenHash []byte
	var scopes []string
	var activeRole string
	err := row.Scan(&out.ID, &tokenHash, &out.CSRFToken, &out.Email, &out.ActiveTenantID, &out.ActiveUserID, &activeRole, &scopes,
		&out.CreatedAt, &out.LastActivityAt, &out.InactivityExpiresAt, &out.AbsoluteExpiresAt,
		&out.RevokedAt, &out.RevokeReason, &out.IP, &out.UserAgent)
	if err != nil {
		return domain.PersonSession{}, err
	}
	copy(out.TokenHash[:], tokenHash)
	out.ActiveRole = domain.Role(activeRole)
	out.ActiveScopes = scopesFromStrings(scopes)
	return out, nil
}

const personSessionColumns = `id, token_hash, csrf_token, email, COALESCE(active_tenant_id::text,''), COALESCE(active_user_id::text,''), COALESCE(active_role,''), active_scopes, created_at, last_activity_at, inactivity_expires_at, absolute_expires_at, revoked_at, revoke_reason, ip, user_agent`

func scopesFromStrings(in []string) []domain.Scope {
	out := make([]domain.Scope, 0, len(in))
	for _, s := range in {
		out = append(out, domain.Scope(s))
	}
	return out
}

func (s *Store) GetPersonSessionByTokenHash(ctx context.Context, tokenHash [32]byte, now time.Time) (domain.PersonSession, bool, error) {
	var sess domain.PersonSession
	found := false
	err := s.withSessionTokenTx(ctx, tokenHash, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+personSessionColumns+` FROM person_sessions WHERE token_hash=$1`, tokenHash[:])
		got, err := scanPersonSession(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		sess = got
		found = true
		return nil
	})
	if err != nil || !found {
		return domain.PersonSession{}, false, err
	}
	if sess.Expired(now.UTC()) {
		return domain.PersonSession{}, false, nil
	}
	return sess, true, nil
}

func (s *Store) TouchPersonSession(ctx context.Context, sessionID string, now time.Time, inactivityExpiresAt time.Time) error {
	return s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE person_sessions SET last_activity_at=$2, inactivity_expires_at=$3
			WHERE id=$1 AND revoked_at IS NULL`, sessionID, now.UTC(), inactivityExpiresAt.UTC())
		return err
	})
}

func (s *Store) RevokePersonSession(ctx context.Context, sessionID string, reason string, now time.Time) error {
	return s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE person_sessions SET revoked_at=$2, revoke_reason=$3
			WHERE id=$1 AND revoked_at IS NULL`, sessionID, now.UTC(), reason)
		return err
	})
}

func (s *Store) RevokeAllPersonSessions(ctx context.Context, email string, reason string, now time.Time) (int, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var count int
	err := s.withSessionEmailTx(ctx, email, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE person_sessions SET revoked_at=$2, revoke_reason=$3
			WHERE email=$1 AND revoked_at IS NULL`, email, now.UTC(), reason)
		if err != nil {
			return err
		}
		count = int(tag.RowsAffected())
		return nil
	})
	return count, err
}

func (s *Store) ListPersonSessions(ctx context.Context, email string, now time.Time) ([]domain.PersonSession, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	out := make([]domain.PersonSession, 0)
	err := s.withSessionEmailTx(ctx, email, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+personSessionColumns+` FROM person_sessions WHERE email=$1 ORDER BY last_activity_at DESC, id DESC`, email)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			sess, err := scanPersonSession(rows)
			if err != nil {
				return err
			}
			if !sess.Expired(now.UTC()) {
				out = append(out, sess)
			}
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) RotatePersonSessionToken(ctx context.Context, sessionID string, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time, activeTenantID, activeUserID string, activeRole domain.Role, activeScopes []domain.Scope) (domain.PersonSession, error) {
	var out domain.PersonSession
	scopeStrings := make([]string, 0, len(activeScopes))
	for _, sc := range activeScopes { scopeStrings = append(scopeStrings, string(sc)) }
	err := s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		var tenantArg, userArg, roleArg any
		if activeTenantID != "" { tenantArg = activeTenantID }
		if activeUserID != "" { userArg = activeUserID }
		if activeRole != "" { roleArg = string(activeRole) }
		row := tx.QueryRow(ctx, `
			UPDATE person_sessions
			SET token_hash=$2, csrf_token=$3, last_activity_at=$4, inactivity_expires_at=$5, absolute_expires_at=$6,
				active_tenant_id=$7, active_user_id=$8, active_role=$9, active_scopes=$10
			WHERE id=$1 AND revoked_at IS NULL
			RETURNING `+personSessionColumns,
			sessionID, newTokenHash[:], newCSRF, now.UTC(), inactivityExpiresAt.UTC(), absoluteExpiresAt.UTC(), tenantArg, userArg, roleArg, scopeStrings)
		var err error
		out, err = scanPersonSession(row)
		return err
	})
	return out, err
}

func (s *Store) UpdatePersonSessionActiveTenant(ctx context.Context, sessionID string, tenantID, userID string, role domain.Role, scopes []domain.Scope, newTokenHash [32]byte, newCSRF string, now time.Time, inactivityExpiresAt, absoluteExpiresAt time.Time) (domain.PersonSession, error) {
	return s.RotatePersonSessionToken(ctx, sessionID, newTokenHash, newCSRF, now, inactivityExpiresAt, absoluteExpiresAt, tenantID, userID, role, scopes)
}

func (s *Store) FindUserMembershipsByEmail(ctx context.Context, email string) ([]domain.PersonMembership, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	out := make([]domain.PersonMembership, 0)
	err := s.withAuthSystemTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT m.tenant_id::text, COALESCE(t.registered_email, ''), u.id::text, u.email, u.display_name, m.role
			FROM users u
			JOIN memberships m ON m.user_id = u.id AND m.tenant_id = u.tenant_id
			JOIN tenants t ON t.id = m.tenant_id
			WHERE lower(u.email) = $1 AND t.status = 'ACTIVE'
			ORDER BY t.created_at, m.created_at`, email)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pm domain.PersonMembership
			var role string
			if err := rows.Scan(&pm.TenantID, &pm.TenantName, &pm.UserID, &pm.Email, &pm.DisplayName, &role); err != nil {
				return err
			}
			pm.Role = domain.Role(role)
			out = append(out, pm)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) EnsurePersonForEmail(ctx context.Context, email string) (domain.PersonIdentity, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	memberships, err := s.FindUserMembershipsByEmail(ctx, email)
	if err != nil {
		return domain.PersonIdentity{}, err
	}
	return domain.PersonIdentity{Email: email, Users: memberships}, nil
}
