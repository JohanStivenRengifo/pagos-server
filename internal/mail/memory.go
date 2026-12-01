package mail

import (
	"context"
	"sync"

	"pagos/internal/domain"
)

type MemoryMailer struct {
	mu       sync.Mutex
	Messages []domain.MailMessage
	Err      error
}

func (m *MemoryMailer) Send(_ context.Context, msg domain.MailMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	m.Messages = append(m.Messages, msg)
	return nil
}

func (m *MemoryMailer) All() []domain.MailMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.MailMessage, len(m.Messages))
	copy(out, m.Messages)
	return out
}
