package mail

import (
	"context"
	"log/slog"
	"time"

	"pagos/internal/domain"
)

type OutboxStore interface {
	ClaimPendingMail(ctx context.Context, now time.Time, limit int) ([]domain.MailOutboxMessage, error)
	MarkMailSent(ctx context.Context, id string, now time.Time) error
	MarkMailFailed(ctx context.Context, id string, now time.Time, nextAttemptAt time.Time, lastError string, dead bool) error
}

type Worker struct {
	store   OutboxStore
	mailer  domain.Mailer
	poll    time.Duration
	batch   int
	now     func() time.Time
	backoff func(attempt int) time.Duration
}

func NewWorker(store OutboxStore, mailer domain.Mailer) *Worker {
	return &Worker{
		store: store, mailer: mailer, poll: 2 * time.Second, batch: 20, now: time.Now,
		backoff: func(attempt int) time.Duration {
			d := time.Duration(attempt*attempt) * 5 * time.Second
			if d < 5*time.Second { d = 5 * time.Second }
			if d > 5*time.Minute { d = 5 * time.Minute }
			return d
		},
	}
}

func (w *Worker) Run(ctx context.Context) error {
	ticker := time.NewTicker(w.poll)
	defer ticker.Stop()
	for {
		if err := w.RunOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Default().Error("mail outbox cycle failed", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (w *Worker) RunOnce(ctx context.Context) error {
	if w.mailer == nil || w.store == nil { return nil }
	msgs, err := w.store.ClaimPendingMail(ctx, w.now().UTC(), w.batch)
	if err != nil { return err }
	for _, m := range msgs {
		sendErr := w.mailer.Send(ctx, domain.MailMessage{To: m.ToEmail, Subject: m.Subject, TextBody: m.BodyText, HTMLBody: m.BodyHTML})
		now := w.now().UTC()
		if sendErr == nil {
			_ = w.store.MarkMailSent(ctx, m.ID, now)
			continue
		}
		dead := m.Attempts >= m.MaxAttempts
		next := now.Add(w.backoff(m.Attempts))
		_ = w.store.MarkMailFailed(ctx, m.ID, now, next, sendErr.Error(), dead)
	}
	return nil
}
