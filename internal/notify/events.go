package notify

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"pagos/internal/domain"
)

// EventStore is the queue of notification events written inside business
// transactions (for example when a cobro enters review).
type EventStore interface {
	ClaimPendingNotificationEvents(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]domain.NotificationEventRecord, error)
	MarkNotificationEventProcessed(ctx context.Context, id string, now time.Time) error
	MarkNotificationEventFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error
}

type EventWorkerConfig struct {
	PollInterval time.Duration
	BatchSize    int
	Lease        time.Duration
	MaxAttempts  int
	Now          func() time.Time
	Backoff      func(attempt int) time.Duration
}

func DefaultEventWorkerConfig() EventWorkerConfig {
	return EventWorkerConfig{
		PollInterval: 10 * time.Second, BatchSize: 20, Lease: time.Minute, MaxAttempts: 5,
		Now: time.Now,
		Backoff: func(attempt int) time.Duration {
			delay := time.Duration(attempt*attempt) * 10 * time.Second
			if delay < 10*time.Second {
				delay = 10 * time.Second
			}
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			return delay
		},
	}
}

// EventWorker turns queued events into per-person, per-channel notifications.
type EventWorker struct {
	store   EventStore
	service *Service
	config  EventWorkerConfig
}

func NewEventWorker(store EventStore, service *Service, config EventWorkerConfig) (*EventWorker, error) {
	if store == nil || service == nil {
		return nil, errors.New("notification event worker requires a store and service")
	}
	if config.PollInterval <= 0 || config.BatchSize < 1 || config.BatchSize > 100 ||
		config.Lease <= 0 || config.MaxAttempts < 1 {
		return nil, errors.New("invalid notification event worker configuration")
	}
	defaults := DefaultEventWorkerConfig()
	if config.Now == nil {
		config.Now = defaults.Now
	}
	if config.Backoff == nil {
		config.Backoff = defaults.Backoff
	}
	return &EventWorker{store: store, service: service, config: config}, nil
}

func (w *EventWorker) Run(ctx context.Context) error {
	ticker := time.NewTicker(w.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := w.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Default().Error("notification event cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (w *EventWorker) RunOnce(ctx context.Context) error {
	now := w.config.Now().UTC()
	events, err := w.store.ClaimPendingNotificationEvents(ctx, now, w.config.Lease, w.config.BatchSize)
	if err != nil {
		return err
	}
	var cycleErrors []error
	for _, event := range events {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := w.service.Notify(ctx, NotifyInput{
			TenantID: event.TenantID, Event: event.Event, DedupeKey: event.DedupeKey,
			Title: event.Title, Body: event.Body, LinkPath: event.LinkPath,
			TelegramBody: event.TelegramBody, EmailSubject: event.EmailSubject,
		})
		if err != nil {
			dead := event.Attempts >= w.config.MaxAttempts
			if markErr := w.store.MarkNotificationEventFailed(ctx, event.ID, now, now.Add(w.config.Backoff(event.Attempts)), err.Error(), dead); markErr != nil {
				cycleErrors = append(cycleErrors, markErr)
			}
			continue
		}
		if err := w.store.MarkNotificationEventProcessed(ctx, event.ID, now); err != nil {
			cycleErrors = append(cycleErrors, err)
		}
	}
	return errors.Join(cycleErrors...)
}
