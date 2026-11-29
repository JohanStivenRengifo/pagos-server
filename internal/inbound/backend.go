package inbound

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/emersion/go-smtp"
	"pagos/internal/store"
)

const (
	messageProcessingTimeout = 10 * time.Second
	defaultTenantRateLimit   = 10
	defaultIPRateLimit       = 30
	rateLimitWindow          = time.Minute
)

type TenantResolver interface {
	ByInboundAddress(ctx context.Context, address string) (store.Tenant, bool, error)
}

type TransferSink interface {
	Ingest(ctx context.Context, tenantID string, raw []byte) error
}

type Backend struct {
	ctx     context.Context
	tenants TenantResolver
	sink    TransferSink
	limiter *ingressLimiter
}

func NewBackend(tenants TenantResolver, sink TransferSink) *Backend {
	return NewBackendWithContext(context.Background(), tenants, sink)
}

func NewBackendWithContext(ctx context.Context, tenants TenantResolver, sink TransferSink) *Backend {
	return newBackendWithLimits(ctx, tenants, sink, defaultTenantRateLimit, defaultIPRateLimit)
}

func newBackendWithLimits(ctx context.Context, tenants TenantResolver, sink TransferSink, tenantLimit, ipLimit int) *Backend {
	return &Backend{
		ctx:     ctx,
		tenants: tenants,
		sink:    sink,
		limiter: &ingressLimiter{
			tenantLimit: tenantLimit,
			ipLimit:     ipLimit,
			windows:     make(map[string]rateWindow),
		},
	}
}

func (b *Backend) NewSession(conn *smtp.Conn) (smtp.Session, error) {
	ip := "unknown"
	if conn != nil {
		if netConn := conn.Conn(); netConn != nil && netConn.RemoteAddr() != nil {
			if host, _, err := net.SplitHostPort(netConn.RemoteAddr().String()); err == nil {
				ip = host
			}
		}
	}
	return &session{backend: b, ip: ip}, nil
}

type session struct {
	backend  *Backend
	tenantID string
	ip       string
}

func (s *session) Mail(string, *smtp.MailOptions) error { return nil }

func (s *session) Rcpt(to string, _ *smtp.RcptOptions) error {
	ctx, cancel := context.WithTimeout(s.backend.ctx, messageProcessingTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return &smtp.SMTPError{Code: 451, Message: "temporary recipient lookup failure"}
	}
	tenant, ok, err := s.backend.tenants.ByInboundAddress(ctx, strings.ToLower(strings.TrimSpace(to)))
	if err != nil {
		return &smtp.SMTPError{Code: 451, Message: "temporary recipient lookup failure"}
	}
	if !ok {
		return &smtp.SMTPError{Code: 550, Message: "unknown recipient"}
	}
	s.tenantID = tenant.ID
	return nil
}

func (s *session) Data(r io.Reader) error {
	if s.tenantID == "" {
		return &smtp.SMTPError{Code: 503, Message: "recipient required"}
	}
	ctx, cancel := context.WithTimeout(s.backend.ctx, messageProcessingTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return &smtp.SMTPError{Code: 451, Message: "temporary message storage failure"}
	}
	if !s.backend.limiter.allow("tenant:"+s.tenantID, s.backend.limiter.tenantLimit) ||
		!s.backend.limiter.allow("ip:"+s.ip, s.backend.limiter.ipLimit) {
		return &smtp.SMTPError{Code: 452, Message: "too many messages"}
	}
	raw, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if errors.Is(err, smtp.ErrDataTooLarge) {
		return &smtp.SMTPError{Code: 552, Message: "message exceeds 1 MiB"}
	}
	if err != nil {
		return &smtp.SMTPError{Code: 451, Message: "temporary read failure"}
	}
	if len(raw) > 1<<20 {
		return &smtp.SMTPError{Code: 552, Message: "message exceeds 1 MiB"}
	}
	if err := s.backend.sink.Ingest(ctx, s.tenantID, raw); err != nil {
		if errors.Is(err, store.ErrReviewQuotaExceeded) {
			return &smtp.SMTPError{Code: 552, Message: "tenant review storage quota exceeded"}
		}
		return &smtp.SMTPError{Code: 451, Message: "temporary message storage failure"}
	}
	return nil
}

func (s *session) Reset()        { s.tenantID = "" }
func (s *session) Logout() error { return nil }

var _ smtp.Backend = (*Backend)(nil)

type rateWindow struct {
	start time.Time
	count int
}

type ingressLimiter struct {
	mu          sync.Mutex
	tenantLimit int
	ipLimit     int
	windows     map[string]rateWindow
	checks      uint
}

func (l *ingressLimiter) allow(key string, limit int) bool {
	if limit <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checks++
	if l.checks%100 == 0 {
		for existingKey, window := range l.windows {
			if now.Sub(window.start) > 2*rateLimitWindow {
				delete(l.windows, existingKey)
			}
		}
	}
	window := l.windows[key]
	if window.start.IsZero() || now.Sub(window.start) >= rateLimitWindow {
		window = rateWindow{start: now}
	}
	if window.count >= limit {
		l.windows[key] = window
		return false
	}
	window.count++
	l.windows[key] = window
	return true
}
