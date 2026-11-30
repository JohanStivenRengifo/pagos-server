package silent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"pagos/internal/domain"
)

type Config struct {
	Policy       domain.SilentTenantPolicy
	PollInterval time.Duration
	TenantLimit  int
	Now          func() time.Time
}

func DefaultConfig() Config {
	return Config{
		Policy:       domain.DefaultSilentTenantPolicy(),
		PollInterval: 5 * time.Minute,
		TenantLimit:  100,
		Now:          time.Now,
	}
}

type Detector struct {
	repo    domain.SilentTenantRepository
	emitter domain.WebhookEventEmitter
	config  Config
}

func New(repo domain.SilentTenantRepository, emitter domain.WebhookEventEmitter, config Config) (*Detector, error) {
	if repo == nil || emitter == nil {
		return nil, errors.New("silent tenant detector requires a repository and webhook emitter")
	}
	if err := config.Policy.Validate(); err != nil {
		return nil, err
	}
	if config.PollInterval <= 0 || config.TenantLimit < 1 || config.TenantLimit > 1000 {
		return nil, errors.New("invalid silent tenant detector timing or batch configuration")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Detector{repo: repo, emitter: emitter, config: config}, nil
}

func (d *Detector) Policy() domain.SilentTenantPolicy { return d.config.Policy }

func (d *Detector) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ticker := time.NewTicker(d.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := d.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Default().Error("silent tenant detector cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (d *Detector) RunOnce(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var cycleErrors []error
	after := ""
	for {
		tenantIDs, err := d.repo.SilentTenantIDs(ctx, after, d.config.TenantLimit)
		if err != nil {
			cycleErrors = append(cycleErrors, fmt.Errorf("enumerate silent tenant candidates: %w", err))
			break
		}
		for _, tenantID := range tenantIDs {
			if err := ctx.Err(); err != nil {
				cycleErrors = append(cycleErrors, err)
				return errors.Join(cycleErrors...)
			}
			evaluation, err := d.repo.EvaluateSilentTenant(ctx, tenantID, d.config.Policy, d.config.Now())
			if err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("evaluate silent tenant %s: %w", tenantID, err))
				continue
			}
			if !evaluation.Eligible || evaluation.Event == nil {
				continue
			}
			if _, _, err := d.emitter.EmitWebhookEvent(ctx, *evaluation.Event); err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("emit tenant.silent for %s: %w", tenantID, err))
			}
		}
		if len(tenantIDs) < d.config.TenantLimit {
			break
		}
		after = tenantIDs[len(tenantIDs)-1]
	}
	return errors.Join(cycleErrors...)
}
