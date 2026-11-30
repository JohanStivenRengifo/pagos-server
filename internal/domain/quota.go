package domain

import (
	"context"
	"time"
)

type APIRateLimitDecision struct {
	Limit     int
	Remaining int
	ResetAt   time.Time
	Allowed   bool
}

type APIQuotaRepository interface {
	ConsumeAPIRateLimit(ctx context.Context, tenantID string, limit int, window time.Duration, now time.Time) (APIRateLimitDecision, error)
}
