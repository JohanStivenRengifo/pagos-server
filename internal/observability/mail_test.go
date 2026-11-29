package observability

import (
	"sync"
	"testing"
)

func TestMailMetricsCountsOutcomesByDomain(t *testing.T) {
	metrics := NewMailMetrics()
	metrics.Observe("notificacionesbancolombia.com", OutcomeAccepted)
	metrics.Observe("notificacionesbancolombia.com", OutcomeAccepted)
	metrics.Observe("attacker.example", OutcomeRejected)
	metrics.Observe("notificacionesbancolombia.com", OutcomeBodyModified)

	snapshot := metrics.Snapshot()
	if snapshot.Totals[OutcomeAccepted] != 2 || snapshot.Totals[OutcomeRejected] != 1 || snapshot.Totals[OutcomeBodyModified] != 1 {
		t.Fatalf("unexpected totals: %+v", snapshot.Totals)
	}
	if snapshot.ByDomain["notificacionesbancolombia.com"][OutcomeAccepted] != 2 {
		t.Fatalf("unexpected domain counts: %+v", snapshot.ByDomain)
	}
}

func TestMailMetricsConcurrentObserves(t *testing.T) {
	metrics := NewMailMetrics()
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			metrics.Observe("example.com", OutcomeRejected)
		}()
	}
	wg.Wait()
	if got := metrics.Snapshot().Totals[OutcomeRejected]; got != 20 {
		t.Fatalf("rejected count = %d, want 20", got)
	}
}
