package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

var _ domain.APIQuotaRepository = (*Store)(nil)

func (s *Store) ConsumeAPIRateLimit(ctx context.Context, tenantID string, limit int, window time.Duration, now time.Time) (domain.APIRateLimitDecision, error) {
	if limit < 1 || limit > 1000000 {
		return domain.APIRateLimitDecision{}, fmt.Errorf("%w: invalid API rate limit", ErrInvalidInput)
	}
	if window < time.Second || window > 24*time.Hour || window%time.Second != 0 {
		return domain.APIRateLimitDecision{}, fmt.Errorf("%w: invalid API rate window", ErrInvalidInput)
	}
	now = now.UTC()
	var decision domain.APIRateLimitDecision
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var windowStart time.Time
		var used int64
		if err := tx.QueryRow(ctx, `
			INSERT INTO tenant_api_rate_windows AS rate (tenant_id, window_start, request_count)
			VALUES ($1, $2, 1)
			ON CONFLICT (tenant_id) DO UPDATE SET
				window_start = CASE
					WHEN $2 >= rate.window_start + ($3::double precision * interval '1 second') THEN $2
					ELSE rate.window_start
				END,
				request_count = CASE
					WHEN $2 >= rate.window_start + ($3::double precision * interval '1 second') THEN 1
					ELSE rate.request_count + 1
				END
			RETURNING window_start, request_count`,
			tenantID, now, int64(window/time.Second),
		).Scan(&windowStart, &used); err != nil {
			return err
		}
		remaining := limit - int(used)
		if remaining < 0 {
			remaining = 0
		}
		decision = domain.APIRateLimitDecision{
			Limit: limit, Remaining: remaining, ResetAt: windowStart.Add(window), Allowed: used <= int64(limit),
		}
		return nil
	})
	return decision, err
}
