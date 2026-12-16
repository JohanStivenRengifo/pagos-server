package notify

import (
	"context"
	"errors"
	"testing"
	"time"

	"pagos/internal/domain"
)

type failedEvent struct {
	id      string
	next    time.Time
	lastErr string
	dead    bool
}

type fakeEventStore struct {
	EventStore
	claims    []domain.NotificationEventRecord
	processed []string
	failed    []failedEvent
}

func (f *fakeEventStore) ClaimPendingNotificationEvents(context.Context, time.Time, time.Duration, int) ([]domain.NotificationEventRecord, error) {
	claims := f.claims
	f.claims = nil
	return claims, nil
}

func (f *fakeEventStore) MarkNotificationEventProcessed(_ context.Context, id string, _ time.Time) error {
	f.processed = append(f.processed, id)
	return nil
}

func (f *fakeEventStore) MarkNotificationEventFailed(_ context.Context, id string, _ time.Time, next time.Time, lastError string, dead bool) error {
	f.failed = append(f.failed, failedEvent{id: id, next: next, lastErr: lastError, dead: dead})
	return nil
}

func reviewEvent(attempts int) domain.NotificationEventRecord {
	return domain.NotificationEventRecord{
		ID: "event-1", TenantID: "tenant-1", Event: domain.NotificationEventReviewRequired,
		DedupeKey: "payment_intent:intent-1:review_required", Title: "Cobro requiere revisión",
		Body: "Un cobro entró a la bandeja de revisión.", LinkPath: "/review", Attempts: attempts,
	}
}

func eventWorker(t *testing.T, store *fakeEventStore, repo *fakeRepo) *EventWorker {
	t.Helper()
	worker, err := NewEventWorker(store, NewService(repo, &fakeSender{}, Config{}), EventWorkerConfig{
		PollInterval: time.Second, BatchSize: 10, Lease: time.Minute, MaxAttempts: 5,
		Now: func() time.Time { return time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestEventWorkerFansOutAndMarksProcessed(t *testing.T) {
	store := &fakeEventStore{claims: []domain.NotificationEventRecord{reviewEvent(1)}}
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	if err := eventWorker(t, store, repo).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.processed) != 1 || store.processed[0] != "event-1" || len(store.failed) != 0 {
		t.Fatalf("processed=%v failed=%v", store.processed, store.failed)
	}
	channels := map[domain.NotificationChannel]bool{}
	for _, n := range repo.notifications {
		channels[n.Channel] = true
	}
	if len(channels) != 3 || !channels[domain.NotificationChannelPanel] || !channels[domain.NotificationChannelTelegram] || !channels[domain.NotificationChannelEmail] {
		t.Fatalf("delivered channels = %v, want panel, telegram and mail for an OWNER", channels)
	}
}

func TestEventWorkerRetriesFailedFanOut(t *testing.T) {
	store := &fakeEventStore{claims: []domain.NotificationEventRecord{reviewEvent(1)}}
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	repo.telegramErr = errors.New("telegram outbox down")
	if err := eventWorker(t, store, repo).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.processed) != 0 || len(store.failed) != 1 || store.failed[0].dead {
		t.Fatalf("processed=%v failed=%+v, want one retriable failure", store.processed, store.failed)
	}
	if !store.failed[0].next.After(time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)) {
		t.Fatalf("next attempt = %v, want a backoff", store.failed[0].next)
	}
}

func TestEventWorkerRetiresAfterMaxAttempts(t *testing.T) {
	store := &fakeEventStore{claims: []domain.NotificationEventRecord{reviewEvent(5)}}
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Role: domain.RoleOwner}}
	repo.mailErr = errors.New("mail outbox down")
	if err := eventWorker(t, store, repo).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.failed) != 1 || !store.failed[0].dead {
		t.Fatalf("failed = %+v, want a dead letter after max attempts", store.failed)
	}
}
