package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pagos/internal/domain"
)

type AuditWriter interface {
	AppendAudit(ctx context.Context, entry domain.AuditEntry) error
}

type OTPStore interface {
	domain.OTPRepository
	domain.SessionRepository
	domain.PersonDirectory
	AuditWriter
}

type Service struct {
	store  OTPStore
	mailer domain.Mailer
	now    func() time.Time
}

func NewService(store OTPStore, mailer domain.Mailer, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{store: store, mailer: mailer, now: now}
}

type RequestOTPInput struct {
	Email string
	IP    string
}

func (s *Service) RequestOTP(ctx context.Context, in RequestOTPInput) error {
	email, err := domain.NormalizeEmail(in.Email)
	if err != nil {
		// same generic behavior
		return nil
	}
	ip := strings.TrimSpace(in.IP)
	if ip == "" {
		ip = "unknown"
	}
	now := s.now().UTC()

	// Rate limits: per email 5/hr, per IP 20/hr (conservative). Always do work to avoid obvious timing leak.
	emailCount, emailErr := s.store.CountRecentOTPChallenges(ctx, "email", email, now.Add(-domain.OTPEmailRateWindow))
	ipCount, ipErr := s.store.CountRecentOTPChallenges(ctx, "ip", ip, now.Add(-domain.OTPIPRateWindow))
	rateLimited := emailErr != nil || ipErr != nil || emailCount >= domain.OTPEmailRateLimit || ipCount >= domain.OTPIPRateLimit

	code, err := domain.GenerateOTPCode()
	if err != nil {
		slog.Default().Error("otp generate failed", "error", err)
		return nil
	}
	codeHash := domain.HashOTPCode(email, code)

	if rateLimited {
		// keep response identical; do not send.
		return nil
	}

	if err := s.store.InvalidateOTPChallenges(ctx, email, now); err != nil {
		slog.Default().Error("otp invalidate failed", "error", err)
		return nil
	}
	if _, err := s.store.CreateOTPChallenge(ctx, email, hexEncode(codeHash[:]), now.Add(domain.OTPTTL), now, ip, domain.OTPMaxAttempts); err != nil {
		slog.Default().Error("otp create failed", "error", err)
		return nil
	}


	if s.mailer != nil {
		msg := domain.MailMessage{
			To:      email,
			Subject: "Tu código de acceso",
			TextBody: fmt.Sprintf("Tu código de acceso es: %s\n\nVence en 10 minutos. Si no lo solicitaste, ignora este correo.", code),
		}
		// synchronous send with short retry
		var sendErr error
		for attempt := 0; attempt <= domain.OTPSendShortRetries; attempt++ {
			sendErr = s.mailer.Send(ctx, msg)
			if sendErr == nil {
				break
			}
			if attempt < domain.OTPSendShortRetries {
				time.Sleep(50 * time.Millisecond)
			}
		}
		if sendErr != nil {
			slog.Default().Error("otp send failed", "error", sendErr, "email", email)
			// do not reveal; user can retry request
		}
	}
	return nil
}

type VerifyOTPInput struct {
	Email     string
	Code      string
	IP        string
	UserAgent string
}

func (s *Service) VerifyOTP(ctx context.Context, in VerifyOTPInput) (domain.OTPVerifyResult, error) {
	email, err := domain.NormalizeEmail(in.Email)
	if err != nil {
		return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
	}
	code := strings.TrimSpace(in.Code)
	if len(code) != domain.OTPDigits {
		return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
		}
	}
	now := s.now().UTC()
	ip := strings.TrimSpace(in.IP)
	if ip == "" { ip = "unknown" }
	ua := strings.TrimSpace(in.UserAgent)
	if len(ua) > 512 { ua = ua[:512] }

	challenge, ok, err := s.store.GetLatestActiveOTPChallenge(ctx, email, now)
	if err != nil {
		return domain.OTPVerifyResult{}, err
	}
	if !ok {
		dummy := domain.HashOTPCode(email, code)
		other := sha256.Sum256([]byte("dummy"))
		subtle.ConstantTimeCompare(dummy[:], other[:])
		s.auditOTPFailure(ctx, email, ip, "no_active_challenge")
		return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
	}
	if challenge.ConsumedAt != nil || !now.Before(challenge.ExpiresAt) {
		want := domain.HashOTPCode(email, code)
		subtle.ConstantTimeCompare(want[:], challenge.CodeHash[:])
		s.auditOTPFailure(ctx, email, ip, "expired_or_consumed")
		return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
	}
	if challenge.AttemptCount >= challenge.MaxAttempts {
		want := domain.HashOTPCode(email, code)
		subtle.ConstantTimeCompare(want[:], challenge.CodeHash[:])
		s.auditOTPFailure(ctx, email, ip, "too_many_attempts")
		return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
	}

	want := domain.HashOTPCode(email, code)
	if subtle.ConstantTimeCompare(want[:], challenge.CodeHash[:]) != 1 {
		updated, applied, incErr := s.store.RegisterFailedOTPAttempt(ctx, challenge.ID, now)
		if incErr != nil {
			return domain.OTPVerifyResult{}, incErr
		}
		reason := "invalid_code"
		if !applied {
			reason = "invalid_or_exhausted"
		} else if updated.AttemptCount >= updated.MaxAttempts {
			reason = "max_attempts_reached"
		}
		s.auditOTPFailure(ctx, email, ip, reason)
		return domain.OTPVerifyResult{}, domain.ErrOTPInvalid
	}

	if err := s.store.ConsumeOTPChallenge(ctx, challenge.ID, now); err != nil {
		return domain.OTPVerifyResult{}, err
	}
	_ = s.store.InvalidateOTPChallenges(ctx, email, now)

	memberships, err := s.store.FindUserMembershipsByEmail(ctx, email)
	if err != nil {
		return domain.OTPVerifyResult{}, err
	}
	isNew := len(memberships) == 0

	rawToken, tokenHash, err := domain.GenerateSessionToken()
	if err != nil {
		return domain.OTPVerifyResult{}, err
	}
	csrf, err := domain.GenerateCSRFToken()
	if err != nil {
		return domain.OTPVerifyResult{}, err
	}

	session := domain.PersonSession{
		CSRFToken:           csrf,
		Email:               email,
		CreatedAt:           now,
		LastActivityAt:      now,
		InactivityExpiresAt: now.Add(domain.SessionInactivityTTL),
		AbsoluteExpiresAt:   now.Add(domain.SessionAbsoluteTTL),
		IP:                  ip,
		UserAgent:           ua,
	}
	if len(memberships) == 1 {
		m := memberships[0]
		session.ActiveTenantID = m.TenantID
		session.ActiveUserID = m.UserID
		session.ActiveRole = m.Role
	} else if len(memberships) > 1 {
		// force explicit selection - pick none, UI will show chooser
		session.ActiveTenantID = ""
	}

	created, err := s.store.CreatePersonSession(ctx, session, tokenHash)
	if err != nil {
		return domain.OTPVerifyResult{}, err
	}
	created.CSRFToken = csrf
	return domain.OTPVerifyResult{Session: created, RawToken: rawToken, IsNewUser: isNew, Email: email}, nil
}

func (s *Service) auditOTPFailure(ctx context.Context, email, ip, reason string) {
	memberships, err := s.store.FindUserMembershipsByEmail(ctx, email)
	if err != nil {
		slog.Default().Warn("otp failure audit lookup failed", "error", err)
		return
	}
	for _, m := range memberships {
		_ = s.store.AppendAudit(ctx, domain.AuditEntry{
			TenantID:    m.TenantID,
			ActorType:   "anonymous",
			ActorUserID: m.UserID,
			Action:      "auth.otp_failed",
			TargetType:  "user",
			TargetID:    m.UserID,
			IP:          ip,
			Diff:        map[string]any{"email": email, "reason": reason},
		})
	}
}

func hexEncode(b []byte) string {
	const hextable = "0123456789abcdef"
	dst := make([]byte, len(b)*2)
	for i, v := range b {
		dst[i*2] = hextable[v>>4]
		dst[i*2+1] = hextable[v&0x0f]
	}
	return string(dst)
}
