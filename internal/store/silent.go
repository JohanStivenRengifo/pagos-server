package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"pagos/internal/domain"
)

const parsedSilentInbound = `
	status IN ('MATCHED', 'LATE_MATCHED', 'UNMATCHED', 'ACCOUNT_UNVERIFIED', 'ACCOUNT_VERIFIED')
	OR (parser_version <> '' AND status IN ('REVIEW', 'IGNORED', 'REJECTED_FOREIGN_ACCOUNT'))`

var _ domain.SilentTenantRepository = (*Store)(nil)

func (s *Store) SilentTenantIDs(ctx context.Context, after string, limit int) ([]string, error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT t.id::text
		FROM tenants t
		WHERE t.status='ACTIVE' AND ($2='' OR t.id>$2::uuid)
		  AND EXISTS (
			SELECT 1 FROM inbound_messages m
			WHERE m.tenant_id=t.id AND m.source='bancolombia' AND (`+parsedSilentInbound+`)
		  )
		ORDER BY t.id LIMIT $1`, limit, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *Store) EvaluateSilentTenant(ctx context.Context, tenantID string, policy domain.SilentTenantPolicy, now time.Time) (domain.SilentTenantEvaluation, error) {
	if err := policy.Validate(); err != nil {
		return domain.SilentTenantEvaluation{}, err
	}
	now = now.UTC()
	evaluation := domain.SilentTenantEvaluation{TenantID: tenantID}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var status domain.TenantStatus
		if err := tx.QueryRow(ctx, `SELECT status FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&status); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			return err
		}
		if status != domain.TenantActive {
			return nil
		}

		var historical, attempts, failures int64
		var lastParsedAt *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT
				count(*) FILTER (WHERE `+parsedSilentInbound+`),
				max(received_at) FILTER (WHERE `+parsedSilentInbound+`),
				count(*) FILTER (WHERE received_at >= $2 AND (status='PARSE_FAILED' OR (`+parsedSilentInbound+`))),
				count(*) FILTER (WHERE received_at >= $2 AND status='PARSE_FAILED')
			FROM inbound_messages
			WHERE tenant_id=$1 AND source='bancolombia'`,
			tenantID, now.Add(-time.Duration(policy.SilenceHours)*time.Hour),
		).Scan(&historical, &lastParsedAt, &attempts, &failures); err != nil {
			return err
		}
		if historical == 0 {
			return nil
		}
		if lastParsedAt != nil {
			parsedAtUTC := lastParsedAt.UTC()
			lastParsedAt = &parsedAtUTC
		}

		evaluation.Eligible = true
		evaluation.LastParsedAt = lastParsedAt
		evaluation.ParseAttempts = int(attempts)
		evaluation.ParseFailures = int(failures)
		cutoff := now.Add(-time.Duration(policy.SilenceHours) * time.Hour)
		silent := lastParsedAt == nil || !lastParsedAt.After(cutoff)
		failureRate := float64(0)
		if attempts > 0 {
			failureRate = float64(failures) * 100 / float64(attempts)
		}
		highFailureRate := attempts >= int64(policy.MinParseAttempts) &&
			float64(failures)*100 > policy.ParseFailurePercent*float64(attempts)
		if highFailureRate {
			silent = true
			evaluation.Reason = domain.SilentTenantReasonParseFailureRate
		} else if silent {
			evaluation.Reason = domain.SilentTenantReasonSilence
		}

		if _, err := tx.Exec(ctx, `INSERT INTO tenant_silent_state (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`, tenantID); err != nil {
			return err
		}
		var active bool
		var incidentNumber int64
		var startedAt, recoveredAt *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT incident_active, incident_number, incident_started_at, recovered_at
			FROM tenant_silent_state WHERE tenant_id=$1 FOR UPDATE`, tenantID,
		).Scan(&active, &incidentNumber, &startedAt, &recoveredAt); err != nil {
			return err
		}

		opened, recovered := int64(0), int64(0)
		silentDelta := int64(0)
		if silent && !active {
			incidentNumber++
			active = true
			startedAt = &now
			recoveredAt = nil
			opened = 1
			silentDelta = 1
		} else if !silent && active {
			active = false
			recoveredAt = &now
			recovered = 1
			silentDelta = -1
		}
		reason := ""
		if silent {
			reason = string(evaluation.Reason)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE tenant_silent_state
			SET incident_active=$2, incident_number=$3, reason=$4,
				incident_started_at=$5, recovered_at=$6, last_evaluated_at=$7,
				last_parsed_at=$8, parse_attempts=$9, parse_failures=$10,
				evaluations=evaluations+1
			WHERE tenant_id=$1`, tenantID, active, incidentNumber, reason, startedAt, recoveredAt,
			now, lastParsedAt, attempts, failures,
		); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE silent_tenant_metrics
			SET evaluations=evaluations+1, incidents_opened=incidents_opened+$1,
				recoveries=recoveries+$2, silent_tenants=silent_tenants+$3,
				last_evaluated_at=$4
			WHERE singleton`, opened, recovered, silentDelta, now,
		); err != nil {
			return err
		}

		evaluation.Silent = silent
		evaluation.IncidentNumber = incidentNumber
		if silent {
			payload, err := json.Marshal(struct {
				IncidentNumber      int64      `json:"incident_number"`
				Reason              string     `json:"reason"`
				SilenceHours        int64      `json:"silence_hours"`
				ParseFailurePercent float64    `json:"parse_failure_percent"`
				MinParseAttempts    int        `json:"min_parse_attempts"`
				LastParsedAt        *time.Time `json:"last_parsed_at"`
				ParseAttempts       int        `json:"parse_attempts"`
				ParseFailures       int        `json:"parse_failures"`
				ParseFailureRate    float64    `json:"parse_failure_rate"`
			}{
				IncidentNumber: incidentNumber, Reason: reason,
				SilenceHours: policy.SilenceHours, ParseFailurePercent: policy.ParseFailurePercent,
				MinParseAttempts: policy.MinParseAttempts, LastParsedAt: lastParsedAt,
				ParseAttempts: int(attempts), ParseFailures: int(failures), ParseFailureRate: failureRate,
			})
			if err != nil {
				return fmt.Errorf("encode silent tenant event: %w", err)
			}
			evaluation.Event = &domain.NewWebhookEvent{
				TenantID: tenantID, Type: domain.WebhookEventTenantSilent,
				DedupeKey: fmt.Sprintf("tenant-silent:%s:%d", tenantID, incidentNumber),
				Payload:   payload,
			}
		}
		return nil
	})
	return evaluation, err
}

func (s *Store) SilentTenantMetrics(ctx context.Context) (domain.SilentTenantMetrics, error) {
	var metrics domain.SilentTenantMetrics
	err := s.pool.QueryRow(ctx, `
		SELECT evaluations, incidents_opened, recoveries, silent_tenants, last_evaluated_at
		FROM silent_tenant_metrics WHERE singleton`,
	).Scan(&metrics.Evaluations, &metrics.IncidentsOpened, &metrics.Recoveries,
		&metrics.SilentTenants, &metrics.LastEvaluatedAt)
	if metrics.LastEvaluatedAt != nil {
		evaluatedAtUTC := metrics.LastEvaluatedAt.UTC()
		metrics.LastEvaluatedAt = &evaluatedAtUTC
	}
	return metrics, err
}
