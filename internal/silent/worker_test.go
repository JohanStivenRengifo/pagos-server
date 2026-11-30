package silent

import (
	"context"
	"errors"
	"testing"
	"time"

	"pagos/internal/domain"
)

func TestRunOnceProcessesBoundedPagesAndEmitsEachIncident(t *testing.T) {
	repo := &stubSilentRepository{
		pages: map[string][]string{
			"":         {"tenant-a", "tenant-b"},
			"tenant-b": {"tenant-c"},
		},
		silent: map[string]bool{"tenant-a": true, "tenant-b": true, "tenant-c": true},
	}
	emitter := &stubWebhookEmitter{}
	cfg := DefaultConfig()
	cfg.TenantLimit = 2
	cfg.Now = func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) }
	detector, err := New(repo, emitter, cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := detector.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce() error = %v", err)
	}
	if len(repo.afters) != 2 || repo.afters[0] != "" || repo.afters[1] != "tenant-b" {
		t.Fatalf("pagination cursors = %v", repo.afters)
	}
	for _, limit := range repo.limits {
		if limit != 2 {
			t.Fatalf("tenant query limit = %d, want 2", limit)
		}
	}
	if len(emitter.events) != 3 {
		t.Fatalf("emitted events = %+v", emitter.events)
	}
	for _, event := range emitter.events {
		if event.Type != domain.WebhookEventTenantSilent || event.DedupeKey == "" {
			t.Fatalf("emitted event = %+v", event)
		}
	}
}

func TestRunOnceContinuesAfterOneTenantFails(t *testing.T) {
	repo := &stubSilentRepository{
		pages:      map[string][]string{"": {"tenant-a", "tenant-b"}},
		evalErrors: map[string]error{"tenant-a": errors.New("database unavailable")},
		silent:     map[string]bool{"tenant-b": true},
	}
	emitter := &stubWebhookEmitter{}
	detector, err := New(repo, emitter, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	err = detector.RunOnce(context.Background())
	if err == nil {
		t.Fatal("RunOnce() suppressed a tenant evaluation error")
	}
	if len(emitter.events) != 1 || emitter.events[0].TenantID != "tenant-b" {
		t.Fatalf("events after partial failure = %+v", emitter.events)
	}
}

func TestRunReturnsCanceledContextWithoutWaitingForPoll(t *testing.T) {
	detector, err := New(&stubSilentRepository{}, &stubWebhookEmitter{}, Config{
		Policy: domain.DefaultSilentTenantPolicy(), PollInterval: time.Hour, TenantLimit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := detector.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want context.Canceled", err)
	}
}

func TestRunOnceReturnsCancellationDuringCandidatePagination(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	repo := &stubSilentRepository{
		pages:  map[string][]string{"": {"tenant-a", "tenant-b"}},
		onPage: func() { cancel() },
	}
	detector, err := New(repo, &stubWebhookEmitter{}, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := detector.RunOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce() error = %v, want context.Canceled", err)
	}
}

func TestNewRejectsInvalidDetectorConfiguration(t *testing.T) {
	repo := &stubSilentRepository{}
	emitter := &stubWebhookEmitter{}
	valid := DefaultConfig()
	for _, tt := range []struct {
		name   string
		mutate func(*Config)
	}{
		{"zero poll interval", func(c *Config) { c.PollInterval = 0 }},
		{"zero tenant limit", func(c *Config) { c.TenantLimit = 0 }},
		{"excessive tenant limit", func(c *Config) { c.TenantLimit = 1001 }},
		{"invalid policy", func(c *Config) { c.Policy.SilenceHours = 0 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := valid
			tt.mutate(&cfg)
			if _, err := New(repo, emitter, cfg); err == nil {
				t.Fatal("New() accepted invalid detector configuration")
			}
		})
	}
}

type stubSilentRepository struct {
	pages      map[string][]string
	afters     []string
	limits     []int
	silent     map[string]bool
	evalErrors map[string]error
	onPage     func()
}

func (r *stubSilentRepository) SilentTenantIDs(_ context.Context, after string, limit int) ([]string, error) {
	r.afters = append(r.afters, after)
	r.limits = append(r.limits, limit)
	if r.onPage != nil {
		r.onPage()
	}
	return r.pages[after], nil
}

func (r *stubSilentRepository) EvaluateSilentTenant(_ context.Context, tenantID string, _ domain.SilentTenantPolicy, _ time.Time) (domain.SilentTenantEvaluation, error) {
	if err := r.evalErrors[tenantID]; err != nil {
		return domain.SilentTenantEvaluation{}, err
	}
	evaluation := domain.SilentTenantEvaluation{TenantID: tenantID, Eligible: true, Silent: r.silent[tenantID]}
	if evaluation.Silent {
		evaluation.Reason = domain.SilentTenantReasonSilence
		evaluation.IncidentNumber = 1
		evaluation.Event = &domain.NewWebhookEvent{
			TenantID: tenantID, Type: domain.WebhookEventTenantSilent,
			DedupeKey: "incident:" + tenantID, Payload: []byte(`{}`),
		}
	}
	return evaluation, nil
}

func (r *stubSilentRepository) SilentTenantMetrics(context.Context) (domain.SilentTenantMetrics, error) {
	return domain.SilentTenantMetrics{}, nil
}

type stubWebhookEmitter struct {
	events []domain.NewWebhookEvent
}

func (e *stubWebhookEmitter) EmitWebhookEvent(_ context.Context, input domain.NewWebhookEvent) (domain.WebhookEvent, bool, error) {
	e.events = append(e.events, input)
	return domain.WebhookEvent{TenantID: input.TenantID, Type: input.Type}, true, nil
}
