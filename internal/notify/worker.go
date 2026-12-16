package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"pagos/internal/domain"
)

// OutboxStore is the persistence the Telegram delivery worker needs.
type OutboxStore interface {
	ClaimPendingTelegram(ctx context.Context, now time.Time, lease time.Duration, limit int) ([]domain.TelegramOutboxMessage, error)
	MarkTelegramSent(ctx context.Context, id string, now time.Time) error
	MarkTelegramFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error
	ReleaseTelegramMessage(ctx context.Context, id string, nextAttemptAt time.Time) error
	ReserveNotificationRateSlot(ctx context.Context, bucket string, limit int, window time.Duration, now time.Time) (bool, error)
}

// Telegram's documented limits are about 30 messages per second overall and
// one per second per chat. Both are configurable and enforced through the
// database-backed fixed windows.
type WorkerConfig struct {
	PollInterval time.Duration
	BatchSize    int
	Lease        time.Duration
	GlobalLimit  int
	GlobalWindow time.Duration
	ChatLimit    int
	ChatWindow   time.Duration
	MaxAttempts  int
	Now          func() time.Time
	Backoff      func(attempt int) time.Duration
}

func DefaultWorkerConfig() WorkerConfig {
	return WorkerConfig{
		PollInterval: 2 * time.Second, BatchSize: 20, Lease: time.Minute,
		GlobalLimit: 30, GlobalWindow: time.Second,
		ChatLimit: 1, ChatWindow: time.Second,
		MaxAttempts: 5,
	}
}

type Worker struct {
	store  OutboxStore
	sender TelegramSender
	config WorkerConfig
}

func NewWorker(store OutboxStore, sender TelegramSender, config WorkerConfig) (*Worker, error) {
	if store == nil || sender == nil {
		return nil, errors.New("telegram worker requires a store and sender")
	}
	if config.PollInterval <= 0 || config.BatchSize < 1 || config.BatchSize > 100 ||
		config.Lease <= 0 || config.GlobalLimit < 1 || config.GlobalWindow <= 0 ||
		config.ChatLimit < 1 || config.ChatWindow <= 0 || config.MaxAttempts < 1 {
		return nil, errors.New("invalid telegram worker configuration")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Backoff == nil {
		config.Backoff = func(attempt int) time.Duration {
			delay := time.Duration(attempt*attempt) * 5 * time.Second
			if delay < 5*time.Second {
				delay = 5 * time.Second
			}
			if delay > 5*time.Minute {
				delay = 5 * time.Minute
			}
			return delay
		}
	}
	return &Worker{store: store, sender: sender, config: config}, nil
}

func (w *Worker) Run(ctx context.Context) error {
	ticker := time.NewTicker(w.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := w.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Default().Error("telegram worker cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (w *Worker) RunOnce(ctx context.Context) error {
	now := w.config.Now().UTC()
	claims, err := w.store.ClaimPendingTelegram(ctx, now, w.config.Lease, w.config.BatchSize)
	if err != nil {
		return err
	}
	var cycleErrors []error
	for _, message := range claims {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		chatAllowed, err := w.store.ReserveNotificationRateSlot(ctx,
			fmt.Sprintf("telegram:chat:%d", message.ChatID), w.config.ChatLimit, w.config.ChatWindow, now)
		if err != nil {
			cycleErrors = append(cycleErrors, err)
			continue
		}
		globalAllowed := true
		if chatAllowed {
			globalAllowed, err = w.store.ReserveNotificationRateSlot(ctx, "telegram:global", w.config.GlobalLimit, w.config.GlobalWindow, now)
			if err != nil {
				cycleErrors = append(cycleErrors, err)
				continue
			}
		}
		if !chatAllowed || !globalAllowed {
			if err := w.store.ReleaseTelegramMessage(ctx, message.ID, now.Add(w.config.ChatWindow)); err != nil {
				cycleErrors = append(cycleErrors, err)
			}
			continue
		}

		_, sendErr := w.sender.SendMessage(ctx, message.ChatID, message.Body)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if sendErr == nil {
			if err := w.store.MarkTelegramSent(ctx, message.ID, now); err != nil {
				cycleErrors = append(cycleErrors, err)
			}
			continue
		}
		delay := w.config.Backoff(message.Attempts)
		permanent := false
		var apiErr *TelegramAPIError
		if errors.As(sendErr, &apiErr) {
			if apiErr.RetryAfter > delay {
				delay = apiErr.RetryAfter
			}
			permanent = !apiErr.Transient()
		}
		dead := permanent || message.Attempts >= message.MaxAttempts || message.Attempts >= w.config.MaxAttempts
		if err := w.store.MarkTelegramFailed(ctx, message.ID, now, now.Add(delay), sendErr.Error(), dead); err != nil {
			cycleErrors = append(cycleErrors, err)
		}
	}
	return errors.Join(cycleErrors...)
}
