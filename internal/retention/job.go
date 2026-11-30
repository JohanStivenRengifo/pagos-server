package retention

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"pagos/internal/domain"
)

type Config struct {
	PollInterval time.Duration
	BatchSize    int
	TenantLimit  int
	Now          func() time.Time
}

type Job struct {
	repo   domain.RetentionRepository
	config Config
}

func NewJob(repo domain.RetentionRepository, config Config) (*Job, error) {
	if repo == nil {
		return nil, errors.New("retention job requires a repository")
	}
	if config.PollInterval <= 0 || config.BatchSize < 1 || config.BatchSize > 1000 || config.TenantLimit < 1 || config.TenantLimit > 1000 {
		return nil, errors.New("invalid retention job timing or batch configuration")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Job{repo: repo, config: config}, nil
}

func (j *Job) Run(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ticker := time.NewTicker(j.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := j.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Default().Error("raw-mail retention cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (j *Job) RunOnce(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var cycleErrors []error
	after := ""
	now := j.config.Now().UTC()
	for {
		tenantIDs, err := j.repo.RetentionTenantIDs(ctx, after, j.config.TenantLimit)
		if err != nil {
			cycleErrors = append(cycleErrors, fmt.Errorf("enumerate retention tenants: %w", err))
			break
		}
		for _, tenantID := range tenantIDs {
			if err := ctx.Err(); err != nil {
				cycleErrors = append(cycleErrors, err)
				return errors.Join(cycleErrors...)
			}
			if _, err := j.repo.RotateRawMailKeys(ctx, tenantID, j.config.BatchSize); err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("rotate raw mail for tenant %s: %w", tenantID, err))
			}
			if _, err := j.repo.PurgeRawMail(ctx, tenantID, now, j.config.BatchSize); err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("purge raw mail for tenant %s: %w", tenantID, err))
			}
			if _, err := j.repo.PurgeParsedData(ctx, tenantID, now, j.config.BatchSize); err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("purge parsed data for tenant %s: %w", tenantID, err))
			}
		}
		if len(tenantIDs) < j.config.TenantLimit {
			break
		}
		after = tenantIDs[len(tenantIDs)-1]
	}
	return errors.Join(cycleErrors...)
}
