package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"pagos/internal/domain"
)

type fakeSummaryStore struct {
	SummaryStore
	tenants    []string
	hour       int
	statsCalls int
	sentOn     *time.Time
	marked     []time.Time
	summary    domain.DailySummary
}

func (f *fakeSummaryStore) ActiveTenantIDs(context.Context, string, int) ([]string, error) {
	return f.tenants, nil
}

func (f *fakeSummaryStore) NotificationSettings(context.Context, string) (domain.NotificationSettings, error) {
	return domain.NotificationSettings{DailySummaryHour: f.hour}, nil
}

func (f *fakeSummaryStore) DailySummaryStats(_ context.Context, _ string, dayStart, _ time.Time) (domain.DailySummary, error) {
	f.statsCalls++
	summary := f.summary
	summary.Date = dayStart
	return summary, nil
}

func (f *fakeSummaryStore) DailySummaryPending(_ context.Context, _ string, dayStart time.Time) (bool, error) {
	return f.sentOn == nil || !f.sentOn.Equal(dayStart), nil
}

func (f *fakeSummaryStore) MarkDailySummarySent(_ context.Context, _ string, day time.Time) error {
	f.marked = append(f.marked, day)
	f.sentOn = &day
	return nil
}

func summaryWorkerAt(t *testing.T, store *fakeSummaryStore, service *Service, at time.Time) *SummaryWorker {
	t.Helper()
	worker, err := NewSummaryWorker(store, service, SummaryConfig{
		PollInterval: time.Minute, TenantLimit: 10, Now: func() time.Time { return at },
	})
	if err != nil {
		t.Fatal(err)
	}
	return worker
}

func TestSummaryWorkerWaitsForConfiguredHour(t *testing.T) {
	store := &fakeSummaryStore{tenants: []string{"tenant-1"}, hour: 18}
	service := NewService(newFakeRepo(), &fakeSender{}, Config{})
	// 15:00 in Bogota, before the 18:00 configured hour.
	early := time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC)
	if err := summaryWorkerAt(t, store, service, early).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.statsCalls != 0 {
		t.Fatalf("stats computed before the configured hour: %d", store.statsCalls)
	}
	// 18:30 in Bogota.
	due := time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC)
	if err := summaryWorkerAt(t, store, service, due).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.statsCalls != 1 {
		t.Fatalf("stats calls = %d, want 1 at the configured hour", store.statsCalls)
	}
}

func TestSummaryWorkerDoesNotRepeatTheDay(t *testing.T) {
	due := time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC)
	dayStart, _ := DayBounds(due)
	store := &fakeSummaryStore{tenants: []string{"tenant-1"}, hour: 18, sentOn: &dayStart}
	service := NewService(newFakeRepo(), &fakeSender{}, Config{})
	if err := summaryWorkerAt(t, store, service, due).RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.statsCalls != 0 {
		t.Fatalf("already-notified day recomputed stats %d times", store.statsCalls)
	}
}

func TestSummaryWorkerMarksTheDayOnlyAfterSuccessfulFanOut(t *testing.T) {
	due := time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC)
	store := &fakeSummaryStore{tenants: []string{"tenant-1"}, hour: 18}
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.mailErr = errors.New("mail outbox down")
	service := NewService(repo, &fakeSender{}, Config{})
	worker := summaryWorkerAt(t, store, service, due)
	if err := worker.RunOnce(context.Background()); err == nil {
		t.Fatal("partial fan-out error was swallowed")
	}
	if len(store.marked) != 0 {
		t.Fatalf("marked %v after a failed fan-out", store.marked)
	}
	repo.mailErr = nil
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.marked) != 1 {
		t.Fatalf("marked = %v, want the day after a complete fan-out", store.marked)
	}
	if err := worker.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.statsCalls != 2 {
		t.Fatalf("stats calls = %d, want no recomputation after the day is marked", store.statsCalls)
	}
}

func TestSendDailySummaryDeliversOncePerChannelAndDay(t *testing.T) {
	repo := newFakeRepo()
	repo.recipients = []domain.NotificationRecipient{{UserID: "user-1", Email: "owner@example.com", Role: domain.RoleOwner}}
	repo.telegramLinks["user:user-1"] = domain.TelegramLink{UserID: "user-1", ChatID: 55}
	service := NewService(repo, &fakeSender{}, Config{})
	summary := domain.DailySummary{
		Date:      time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		PaidCount: 2, PaidTotal: 5003700, ReviewCount: 1, ExpiredCount: 3, PendingCount: 4,
	}
	created, err := service.SendDailySummary(context.Background(), "tenant-1", summary)
	if err != nil || created != 3 {
		t.Fatalf("SendDailySummary() created=%d error=%v, want panel+telegram+mail", created, err)
	}
	if len(repo.mails) != 1 || !strings.Contains(repo.mails[0].BodyText, "Pagados: 2 ($50.037)") {
		t.Fatalf("mails = %+v", repo.mails)
	}
	created, err = service.SendDailySummary(context.Background(), "tenant-1", summary)
	if err != nil || created != 0 || len(repo.mails) != 1 || repo.telegramQueued != 1 {
		t.Fatalf("retry created=%d mails=%d telegram=%d error=%v, want no duplicates", created, len(repo.mails), repo.telegramQueued, err)
	}
}

func TestSummaryTextListsEveryBucket(t *testing.T) {
	text := SummaryText(domain.DailySummary{
		Date:      time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		PaidCount: 2, PaidTotal: 5003700, ReviewCount: 1, ExpiredCount: 3, PendingCount: 4,
	})
	for _, want := range []string{"Resumen diario 16/12/2026", "Pagados: 2 ($50.037)", "En revisión: 1", "Vencidos: 3", "Pendientes: 4", "Total cobrado: $50.037"} {
		if !strings.Contains(text, want) {
			t.Fatalf("summary text %q missing %q", text, want)
		}
	}
}
