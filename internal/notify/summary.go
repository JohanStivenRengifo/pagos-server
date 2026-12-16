package notify

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"pagos/internal/domain"
)

// SummaryStore enumerates businesses and reads their day for the daily mail.
type SummaryStore interface {
	ActiveTenantIDs(ctx context.Context, after string, limit int) ([]string, error)
	NotificationSettings(ctx context.Context, tenantID string) (domain.NotificationSettings, error)
	DailySummaryStats(ctx context.Context, tenantID string, dayStart, dayEnd time.Time) (domain.DailySummary, error)
	DailySummaryPending(ctx context.Context, tenantID string, dayStart time.Time) (bool, error)
	MarkDailySummarySent(ctx context.Context, tenantID string, dayStart time.Time) error
}

type SummaryConfig struct {
	PollInterval time.Duration
	TenantLimit  int
	Now          func() time.Time
}

func DefaultSummaryConfig() SummaryConfig {
	return SummaryConfig{PollInterval: time.Minute, TenantLimit: 100, Now: time.Now}
}

type SummaryWorker struct {
	store   SummaryStore
	service *Service
	config  SummaryConfig
}

func NewSummaryWorker(store SummaryStore, service *Service, config SummaryConfig) (*SummaryWorker, error) {
	if store == nil || service == nil {
		return nil, errors.New("daily summary worker requires a store and notification service")
	}
	if config.PollInterval <= 0 || config.TenantLimit < 1 || config.TenantLimit > 1000 {
		return nil, errors.New("invalid daily summary worker configuration")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &SummaryWorker{store: store, service: service, config: config}, nil
}

func (w *SummaryWorker) Run(ctx context.Context) error {
	ticker := time.NewTicker(w.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := w.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Default().Error("daily summary cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// RunOnce sends the summary for every business whose configured hour has
// arrived. The per-day marker is written only after a complete fan-out, so a
// partial failure retries the missing recipients (notification rows dedupe).
func (w *SummaryWorker) RunOnce(ctx context.Context) error {
	now := w.config.Now()
	local := now.In(BogotaLocation())
	dayStart, dayEnd := DayBounds(now)
	var cycleErrors []error
	after := ""
	for {
		tenantIDs, err := w.store.ActiveTenantIDs(ctx, after, w.config.TenantLimit)
		if err != nil {
			cycleErrors = append(cycleErrors, err)
			break
		}
		for _, tenantID := range tenantIDs {
			if ctx.Err() != nil {
				return errors.Join(append(cycleErrors, ctx.Err())...)
			}
			settings, err := w.store.NotificationSettings(ctx, tenantID)
			if err != nil {
				cycleErrors = append(cycleErrors, err)
				continue
			}
			if local.Hour() < settings.DailySummaryHour {
				continue
			}
			pending, err := w.store.DailySummaryPending(ctx, tenantID, dayStart)
			if err != nil {
				cycleErrors = append(cycleErrors, err)
				continue
			}
			if !pending {
				continue
			}
			summary, err := w.store.DailySummaryStats(ctx, tenantID, dayStart, dayEnd)
			if err != nil {
				cycleErrors = append(cycleErrors, err)
				continue
			}
			if _, err := w.service.SendDailySummary(ctx, tenantID, summary); err != nil {
				cycleErrors = append(cycleErrors, err)
				continue
			}
			if err := w.store.MarkDailySummarySent(ctx, tenantID, dayStart); err != nil {
				cycleErrors = append(cycleErrors, err)
			}
		}
		if len(tenantIDs) < w.config.TenantLimit {
			break
		}
		after = tenantIDs[len(tenantIDs)-1]
	}
	return errors.Join(cycleErrors...)
}
