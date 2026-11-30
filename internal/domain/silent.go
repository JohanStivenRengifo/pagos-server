package domain

import (
	"context"
	"errors"
	"math"
	"time"
)

type SilentTenantReason string

const (
	SilentTenantReasonSilence          SilentTenantReason = "SILENCE"
	SilentTenantReasonParseFailureRate SilentTenantReason = "PARSE_FAILURE_RATE"
)

type SilentTenantPolicy struct {
	SilenceHours        int64   `json:"silence_hours"`
	ParseFailurePercent float64 `json:"parse_failure_percent"`
	MinParseAttempts    int     `json:"min_parse_attempts"`
}

func DefaultSilentTenantPolicy() SilentTenantPolicy {
	return SilentTenantPolicy{
		SilenceHours:        24,
		ParseFailurePercent: 20,
		MinParseAttempts:    20,
	}
}

func (p SilentTenantPolicy) Validate() error {
	if p.SilenceHours < 1 || p.SilenceHours > 8760 {
		return errors.New("silent-tenant silence hours must be between 1 and 8760")
	}
	if math.IsNaN(p.ParseFailurePercent) || math.IsInf(p.ParseFailurePercent, 0) ||
		p.ParseFailurePercent <= 0 || p.ParseFailurePercent > 100 {
		return errors.New("silent-tenant parse failure percent must be greater than 0 and at most 100")
	}
	if p.MinParseAttempts < 1 {
		return errors.New("silent-tenant minimum parse attempts must be positive")
	}
	return nil
}

type SilentTenantEvaluation struct {
	TenantID       string
	Eligible       bool
	Silent         bool
	Reason         SilentTenantReason
	IncidentNumber int64
	LastParsedAt   *time.Time
	ParseAttempts  int
	ParseFailures  int
	Event          *NewWebhookEvent
}

type SilentTenantMetrics struct {
	Evaluations     int64      `json:"evaluations"`
	IncidentsOpened int64      `json:"incidents_opened"`
	Recoveries      int64      `json:"recoveries"`
	SilentTenants   int64      `json:"silent_tenants"`
	LastEvaluatedAt *time.Time `json:"last_evaluated_at,omitempty"`
}

type SilentTenantRepository interface {
	SilentTenantIDs(ctx context.Context, after string, limit int) ([]string, error)
	EvaluateSilentTenant(ctx context.Context, tenantID string, policy SilentTenantPolicy, now time.Time) (SilentTenantEvaluation, error)
	SilentTenantMetrics(ctx context.Context) (SilentTenantMetrics, error)
}

type WebhookEventEmitter interface {
	EmitWebhookEvent(ctx context.Context, input NewWebhookEvent) (WebhookEvent, bool, error)
}
