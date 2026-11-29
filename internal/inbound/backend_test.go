package inbound

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"
	"pagos/internal/domain"
	"pagos/internal/store"
)

type fakeResolver struct {
	tenant store.Tenant
	ok     bool
	err    error
}

func (f fakeResolver) ByInboundAddress(context.Context, string) (store.Tenant, bool, error) {
	return f.tenant, f.ok, f.err
}

type fakeSink struct {
	tenantID string
	raw      []byte
	err      error
}

func (f *fakeSink) Ingest(_ context.Context, tenantID string, raw []byte) error {
	f.tenantID = tenantID
	f.raw = raw
	return f.err
}

func TestBackendRejectsUnknownRecipient(t *testing.T) {
	sink := &fakeSink{}
	backend := NewBackend(fakeResolver{}, sink)
	session, err := backend.NewSession(nil)
	if err != nil {
		t.Fatal(err)
	}
	err = session.Rcpt("unknown@in.example.com", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("Rcpt() error = %v, want 550", err)
	}
}

func TestBackendRoutesKnownRecipient(t *testing.T) {
	sink := &fakeSink{}
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, sink)
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: a@example.com\r\n\r\nbody")
	if err := session.Data(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if sink.tenantID != "tenant-1" || string(sink.raw) != string(raw) {
		t.Fatalf("sink tenant=%q raw=%q", sink.tenantID, sink.raw)
	}
}

func TestBackendAcceptsKnownSuspendedRecipient(t *testing.T) {
	sink := &fakeSink{}
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1", Status: domain.TenantSuspended}, ok: true}, sink)
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatalf("suspended Rcpt() error = %v", err)
	}
	if err := session.Data(strings.NewReader("raw")); err != nil {
		t.Fatalf("suspended Data() error = %v", err)
	}
	if sink.tenantID != "tenant-1" {
		t.Fatalf("suspended sink tenant = %q", sink.tenantID)
	}
}

func TestBackendResetClearsTenant(t *testing.T) {
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{})
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	session.Reset()
	if err := session.Data(strings.NewReader("raw")); err == nil {
		t.Fatal("Data() succeeded without a recipient after Reset")
	}
}

func TestBackendRejectsOversizedMessage(t *testing.T) {
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{})
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	err := session.Data(strings.NewReader(strings.Repeat("x", (1<<20)+1)))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("Data() error = %v, want 552", err)
	}
}

func TestBackendMapsReviewQuotaToPermanentFailure(t *testing.T) {
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{err: store.ErrReviewQuotaExceeded})
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	err := session.Data(strings.NewReader("raw"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("Data() error = %v, want 552", err)
	}
}

func TestBackendReturnsTemporaryErrorForSinkFailure(t *testing.T) {
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{err: errors.New("database down")})
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	err := session.Data(strings.NewReader("raw"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("Data() error = %v, want 451", err)
	}
}

type errorReader struct{ err error }

func (r errorReader) Read([]byte) (int, error) { return 0, r.err }

func TestBackendMapsSMTPDataTooLargeToPermanentFailure(t *testing.T) {
	backend := NewBackend(fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{})
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	err := session.Data(errorReader{err: smtp.ErrDataTooLarge})
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("Data() error = %v, want 552", err)
	}
}

func TestBackendRateLimitsTenantIngress(t *testing.T) {
	backend := newBackendWithLimits(context.Background(), fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{}, 2, 10)
	for i := 0; i < 2; i++ {
		session, _ := backend.NewSession(nil)
		if err := session.Rcpt("secret@in.example.com", nil); err != nil {
			t.Fatal(err)
		}
		if err := session.Data(strings.NewReader("raw")); err != nil {
			t.Fatalf("message %d rejected unexpectedly: %v", i, err)
		}
	}
	session, _ := backend.NewSession(nil)
	if err := session.Rcpt("secret@in.example.com", nil); err != nil {
		t.Fatal(err)
	}
	err := session.Data(strings.NewReader("raw"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 452 {
		t.Fatalf("rate-limited Data() error = %v, want 452", err)
	}
}

func TestBackendHonorsCanceledRootContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	backend := NewBackendWithContext(ctx, fakeResolver{tenant: store.Tenant{ID: "tenant-1"}, ok: true}, &fakeSink{})
	session, _ := backend.NewSession(nil)
	err := session.Rcpt("secret@in.example.com", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("Rcpt() error = %v, want 451", err)
	}
}

func TestBackendReturnsTemporaryErrorForResolverFailure(t *testing.T) {
	backend := NewBackend(fakeResolver{err: errors.New("database down")}, &fakeSink{})
	session, _ := backend.NewSession(nil)
	err := session.Rcpt("secret@in.example.com", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("Rcpt() error = %v, want 451", err)
	}
}
