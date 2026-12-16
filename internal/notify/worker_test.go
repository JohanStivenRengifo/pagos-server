package notify

import (
	"context"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
)

type failedTelegram struct {
	id      string
	next    time.Time
	lastErr string
	dead    bool
}

type fakeOutboxStore struct {
	OutboxStore
	claims      []domain.TelegramOutboxMessage
	sent        []string
	failed      []failedTelegram
	released    []time.Time
	allowChat   bool
	allowGlobal bool
}

func (f *fakeOutboxStore) ClaimPendingTelegram(context.Context, time.Time, time.Duration, int) ([]domain.TelegramOutboxMessage, error) {
	claims := f.claims
	f.claims = nil
	return claims, nil
}

func (f *fakeOutboxStore) MarkTelegramSent(_ context.Context, id string, _ time.Time) error {
	f.sent = append(f.sent, id)
	return nil
}

func (f *fakeOutboxStore) MarkTelegramFailed(_ context.Context, id string, _ time.Time, next time.Time, lastError string, dead bool) error {
	f.failed = append(f.failed, failedTelegram{id: id, next: next, lastErr: lastError, dead: dead})
	return nil
}

func (f *fakeOutboxStore) ReleaseTelegramMessage(_ context.Context, _ string, next time.Time) error {
	f.released = append(f.released, next)
	return nil
}

func (f *fakeOutboxStore) ReserveNotificationRateSlot(_ context.Context, bucket string, _ int, _ time.Duration, _ time.Time) (bool, error) {
	if strings.HasPrefix(bucket, "telegram:chat:") {
		return f.allowChat, nil
	}
	return f.allowGlobal, nil
}

type errorSender struct{ err error }

func (s errorSender) SendMessage(context.Context, int64, string) (int64, error) { return 0, s.err }

func telegramWorker(t *testing.T, store *fakeOutboxStore, sender TelegramSender) *Worker {
	t.Helper()
	worker, err := NewWorker(store, sender, WorkerConfig{
		PollInterval: time.Second, BatchSize: 10, Lease: time.Minute,
		GlobalLimit: 30, GlobalWindow: time.Second, ChatLimit: 1, ChatWindow: time.Second,
		MaxAttempts: 5,
		Now:         func() time.Time { return time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestTelegramWorkerSendsClaimedMessage(t *testing.T) {
	store := &fakeOutboxStore{
		claims:    []domain.TelegramOutboxMessage{{ID: "m1", ChatID: 7, Body: "hola", Attempts: 1, MaxAttempts: 5}},
		allowChat: true, allowGlobal: true,
	}
	sender := &fakeSender{}
	if err := telegramWorker(t, store, sender).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.sent) != 1 || store.sent[0] != "m1" || len(sender.messages()) != 1 {
		t.Fatalf("sent=%v messages=%v", store.sent, sender.messages())
	}
}

func TestTelegramWorkerReleasesWhenRateLimited(t *testing.T) {
	store := &fakeOutboxStore{
		claims:    []domain.TelegramOutboxMessage{{ID: "m1", ChatID: 7, Body: "hola", Attempts: 1, MaxAttempts: 5}},
		allowChat: false, allowGlobal: true,
	}
	sender := &fakeSender{}
	if err := telegramWorker(t, store, sender).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.released) != 1 || len(sender.messages()) != 0 || len(store.failed) != 0 {
		t.Fatalf("released=%v sent=%v failed=%v", store.released, sender.messages(), store.failed)
	}
}

func TestTelegramWorkerHonoursRetryAfter(t *testing.T) {
	store := &fakeOutboxStore{
		claims:    []domain.TelegramOutboxMessage{{ID: "m1", ChatID: 7, Body: "hola", Attempts: 1, MaxAttempts: 5}},
		allowChat: true, allowGlobal: true,
	}
	sender := errorSender{err: &TelegramAPIError{Code: 429, Description: "Too Many Requests", RetryAfter: 9 * time.Second}}
	if err := telegramWorker(t, store, sender).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.failed) != 1 || store.failed[0].dead {
		t.Fatalf("failed = %+v, want a retry", store.failed)
	}
	want := time.Date(2026, 12, 16, 15, 0, 9, 0, time.UTC)
	if !store.failed[0].next.Equal(want) {
		t.Fatalf("next attempt = %v, want %v", store.failed[0].next, want)
	}
}

func TestTelegramWorkerDeadLettersPermanentFailure(t *testing.T) {
	store := &fakeOutboxStore{
		claims:    []domain.TelegramOutboxMessage{{ID: "m1", ChatID: 7, Body: "hola", Attempts: 1, MaxAttempts: 5}},
		allowChat: true, allowGlobal: true,
	}
	sender := errorSender{err: &TelegramAPIError{Code: 403, Description: "bot was blocked by the user"}}
	if err := telegramWorker(t, store, sender).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.failed) != 1 || !store.failed[0].dead {
		t.Fatalf("failed = %+v, want dead letter", store.failed)
	}
}

func TestTelegramWorkerDeadLettersAfterMaxAttempts(t *testing.T) {
	store := &fakeOutboxStore{
		claims:    []domain.TelegramOutboxMessage{{ID: "m1", ChatID: 7, Body: "hola", Attempts: 5, MaxAttempts: 5}},
		allowChat: true, allowGlobal: true,
	}
	sender := errorSender{err: &TelegramAPIError{Code: 500, Description: "server error"}}
	if err := telegramWorker(t, store, sender).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.failed) != 1 || !store.failed[0].dead {
		t.Fatalf("failed = %+v, want dead letter after max attempts", store.failed)
	}
}
