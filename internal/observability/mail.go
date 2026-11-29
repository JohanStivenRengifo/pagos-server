package observability

import "sync"

type Outcome string

const (
	OutcomeAccepted     Outcome = "accepted"
	OutcomeRejected     Outcome = "rejected"
	OutcomeBodyModified Outcome = "body_modified"
)

type Snapshot struct {
	Totals   map[Outcome]uint64
	ByDomain map[string]map[Outcome]uint64
}

type MailMetrics struct {
	mu       sync.Mutex
	totals   map[Outcome]uint64
	byDomain map[string]map[Outcome]uint64
}

func NewMailMetrics() *MailMetrics {
	return &MailMetrics{
		totals:   make(map[Outcome]uint64),
		byDomain: make(map[string]map[Outcome]uint64),
	}
}

func (m *MailMetrics) Observe(domain string, outcome Outcome) {
	if domain == "" {
		domain = "unknown"
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.totals[outcome]++
	if m.byDomain[domain] == nil {
		m.byDomain[domain] = make(map[Outcome]uint64)
	}
	m.byDomain[domain][outcome]++
}

func (m *MailMetrics) Snapshot() Snapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := Snapshot{
		Totals:   make(map[Outcome]uint64, len(m.totals)),
		ByDomain: make(map[string]map[Outcome]uint64, len(m.byDomain)),
	}
	for outcome, count := range m.totals {
		result.Totals[outcome] = count
	}
	for domain, counts := range m.byDomain {
		result.ByDomain[domain] = make(map[Outcome]uint64, len(counts))
		for outcome, count := range counts {
			result.ByDomain[domain][outcome] = count
		}
	}
	return result
}
