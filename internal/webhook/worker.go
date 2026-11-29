package webhook

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"pagos/internal/domain"
)

type Config struct {
	RetryPolicy  domain.RetryPolicy
	PollInterval time.Duration
	BatchSize    int
	TenantLimit  int
	Lease        time.Duration
	Now          func() time.Time
	Jitter       func() float64
}

func DefaultConfig() Config {
	return Config{
		RetryPolicy:  domain.RetryPolicy{MaxAttempts: 5, InitialBackoff: time.Second, MaxBackoff: time.Minute},
		PollInterval: time.Second,
		BatchSize:    50,
		TenantLimit:  100,
		Lease:        2 * time.Minute,
	}
}

type Worker struct {
	repo   domain.WebhookWorkerRepository
	sender Sender
	config Config
}

func New(repo domain.WebhookWorkerRepository, sender Sender, config Config) (*Worker, error) {
	if repo == nil || sender == nil {
		return nil, errors.New("webhook worker requires a repository and sender")
	}
	if err := config.RetryPolicy.Validate(); err != nil {
		return nil, err
	}
	if config.PollInterval <= 0 || config.BatchSize < 1 || config.BatchSize > 1000 ||
		config.TenantLimit < 1 || config.TenantLimit > 1000 || config.Lease <= 0 {
		return nil, errors.New("invalid webhook worker timing or batch configuration")
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.Jitter == nil {
		config.Jitter = randomJitter
	}
	return &Worker{repo: repo, sender: sender, config: config}, nil
}

func (w *Worker) Run(ctx context.Context) error {
	ticker := time.NewTicker(w.config.PollInterval)
	defer ticker.Stop()
	for {
		if err := w.RunOnce(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			slog.Default().Error("webhook worker cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (w *Worker) RunOnce(ctx context.Context) error {
	var cycleErrors []error
	after := ""
	for {
		tenantIDs, err := w.repo.ActiveTenantIDs(ctx, after, w.config.TenantLimit)
		if err != nil {
			cycleErrors = append(cycleErrors, fmt.Errorf("enumerate active webhook tenants: %w", err))
			break
		}
		if len(tenantIDs) == 0 {
			break
		}
		for _, tenantID := range tenantIDs {
			if _, err := w.repo.ReconcileWebhookAggregates(ctx, tenantID, w.config.BatchSize); err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("reconcile webhook aggregates for tenant %s: %w", tenantID, err))
				continue
			}
			claims, err := w.repo.ClaimWebhookDeliveries(ctx, tenantID, w.config.Now(), w.config.Lease, w.config.BatchSize)
			if err != nil {
				cycleErrors = append(cycleErrors, fmt.Errorf("claim webhook deliveries for tenant %s: %w", tenantID, err))
				continue
			}
			for _, claim := range claims {
				if err := w.deliver(ctx, claim); err != nil {
					cycleErrors = append(cycleErrors, err)
					if ctx.Err() != nil {
						return errors.Join(cycleErrors...)
					}
				}
			}
		}
		if len(tenantIDs) < w.config.TenantLimit {
			break
		}
		after = tenantIDs[len(tenantIDs)-1]
	}
	return errors.Join(cycleErrors...)
}

func (w *Worker) deliver(ctx context.Context, claim domain.ClaimedWebhookDelivery) error {
	occurredAt := claim.OccurredAt.UTC()
	body, err := json.Marshal(domain.WebhookEvent{
		EventID: claim.EventID, TenantID: claim.TenantID, Type: claim.Type,
		OccurredAt: occurredAt, Payload: claim.Payload,
	})
	attempt := claim.Attempts + 1
	if err != nil {
		return w.complete(ctx, claim, attempt, true, time.Time{}, fmt.Errorf("encode webhook envelope: %w", err))
	}

	request := OutboundWebhook{
		Event: domain.WebhookEvent{
			EventID: claim.EventID, TenantID: claim.TenantID, Type: claim.Type,
			OccurredAt: occurredAt, Payload: claim.Payload,
		},
		URL: claim.URL, Secret: claim.Secret, Body: body,
	}
	// No request construction or database work may occur between this status check and Send.
	status, found, err := w.repo.TenantStatus(ctx, claim.TenantID)
	if err != nil {
		return fmt.Errorf("recheck webhook tenant %s: %w", claim.TenantID, err)
	}
	if !found || status != domain.TenantActive {
		return w.release(ctx, claim)
	}

	result, sendErr := w.sender.Send(ctx, request)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if sendErr == nil && result.StatusCode >= 200 && result.StatusCode < 300 {
		return w.complete(ctx, claim, attempt, false, time.Time{}, nil)
	}

	permanent := sendErr == nil && !transientHTTPStatus(result.StatusCode)
	deliveryErr := sendErr
	if deliveryErr == nil {
		deliveryErr = fmt.Errorf("receiver returned HTTP %d", result.StatusCode)
	}
	delay := w.config.RetryPolicy.Delay(attempt, w.config.Jitter())
	if result.RetryAfter > delay {
		delay = result.RetryAfter
		if delay > w.config.RetryPolicy.MaxBackoff {
			delay = w.config.RetryPolicy.MaxBackoff
		}
	}
	return w.complete(ctx, claim, attempt, permanent, w.config.Now().Add(delay), deliveryErr)
}

func (w *Worker) complete(ctx context.Context, claim domain.ClaimedWebhookDelivery, attempt int, permanent bool, next time.Time, err error) error {
	if err != nil {
		err = errors.New(strings.ReplaceAll(err.Error(), claim.Secret, "[redacted]"))
	}
	if err := w.repo.CompleteWebhookDelivery(ctx, domain.WebhookDeliveryResult{
		DeliveryID: claim.DeliveryID, TenantID: claim.TenantID, Attempt: attempt,
		MaxAttempts: w.config.RetryPolicy.MaxAttempts, Permanent: permanent, NextAttemptAt: next, Err: err,
	}); err != nil {
		return fmt.Errorf("record webhook delivery %s: %w", claim.DeliveryID, err)
	}
	return nil
}

func (w *Worker) release(ctx context.Context, claim domain.ClaimedWebhookDelivery) error {
	if err := w.repo.ReleaseWebhookDeliveries(ctx, claim.TenantID, []string{claim.DeliveryID}, w.config.Now().Add(w.config.PollInterval)); err != nil {
		return fmt.Errorf("pause webhook delivery %s: %w", claim.DeliveryID, err)
	}
	return nil
}
