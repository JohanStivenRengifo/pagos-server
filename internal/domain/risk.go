package domain

import (
	"fmt"
	"strings"
	"time"
)

type RiskRuleID string

const (
	RiskRuleAmountMismatch    RiskRuleID = "AMOUNT_MISMATCH"
	RiskRulePayerMismatch     RiskRuleID = "PAYER_MISMATCH"
	RiskRuleRepeatedNotFound  RiskRuleID = "REPEATED_NOT_FOUND"
	RiskRuleAnomalousVelocity RiskRuleID = "ANOMALOUS_VELOCITY"
	RiskRuleSelfTransfer      RiskRuleID = "SELF_TRANSFER"
	RiskRuleReceiptReused     RiskRuleID = "RECEIPT_REUSED"
)

var riskRuleOrder = []RiskRuleID{
	RiskRuleAmountMismatch,
	RiskRulePayerMismatch,
	RiskRuleRepeatedNotFound,
	RiskRuleAnomalousVelocity,
	RiskRuleSelfTransfer,
	RiskRuleReceiptReused,
}

type RiskPolicy struct {
	ReviewThreshold int
	NotFoundCount   int
	VelocityCount   int
	VelocityWindow  time.Duration
	Weights         map[RiskRuleID]int
}

type RiskSignals struct {
	AmountMismatch    bool
	PayerMismatch     bool
	NotFoundCount     int
	VerificationCount int
	SelfTransfer      bool
	ReceiptReused     bool
}

type TriggeredRiskRule struct {
	RuleID      RiskRuleID `json:"rule_id"`
	Weight      int        `json:"weight"`
	Explanation string     `json:"explanation"`
}

type RiskAssessment struct {
	ID                    string              `json:"id"`
	PaymentIntentID       string              `json:"payment_intent_id"`
	VerificationRequestID string              `json:"verification_request_id"`
	Score                 int                 `json:"score"`
	Threshold             int                 `json:"threshold"`
	ReviewRequired        bool                `json:"review_required"`
	TriggeredRules        []TriggeredRiskRule `json:"triggered_rules"`
	Explanation           string              `json:"explanation"`
	CreatedAt             time.Time           `json:"created_at"`
}

func DefaultRiskPolicy() RiskPolicy {
	return RiskPolicy{
		ReviewThreshold: 50,
		NotFoundCount:   3,
		VelocityCount:   10,
		VelocityWindow:  time.Minute,
		Weights: map[RiskRuleID]int{
			RiskRuleAmountMismatch:    30,
			RiskRulePayerMismatch:     25,
			RiskRuleRepeatedNotFound:  20,
			RiskRuleAnomalousVelocity: 25,
			RiskRuleSelfTransfer:      40,
			RiskRuleReceiptReused:     35,
		},
	}
}

func (p RiskPolicy) Valid() bool {
	if p.ReviewThreshold < 1 || p.ReviewThreshold > 100 || p.NotFoundCount < 2 || p.NotFoundCount > 100 ||
		p.VelocityCount < 2 || p.VelocityCount > 1000 || p.VelocityWindow < time.Second || p.VelocityWindow > 24*time.Hour ||
		len(p.Weights) != len(riskRuleOrder) {
		return false
	}
	for _, ruleID := range riskRuleOrder {
		weight, ok := p.Weights[ruleID]
		if !ok || weight < 0 || weight > 100 {
			return false
		}
	}
	return true
}

func EvaluateRisk(signals RiskSignals, policy RiskPolicy) RiskAssessment {
	assessment := RiskAssessment{
		Threshold:      policy.ReviewThreshold,
		TriggeredRules: []TriggeredRiskRule{},
	}
	triggered := map[RiskRuleID]bool{
		RiskRuleAmountMismatch:    signals.AmountMismatch,
		RiskRulePayerMismatch:     signals.PayerMismatch,
		RiskRuleRepeatedNotFound:  signals.NotFoundCount >= policy.NotFoundCount,
		RiskRuleAnomalousVelocity: signals.VerificationCount >= policy.VelocityCount,
		RiskRuleSelfTransfer:      signals.SelfTransfer,
		RiskRuleReceiptReused:     signals.ReceiptReused,
	}
	for _, ruleID := range riskRuleOrder {
		if !triggered[ruleID] {
			continue
		}
		weight := policy.Weights[ruleID]
		assessment.Score += weight
		assessment.TriggeredRules = append(assessment.TriggeredRules, TriggeredRiskRule{
			RuleID: ruleID, Weight: weight, Explanation: riskRuleExplanation(ruleID, signals, policy),
		})
	}
	assessment.ReviewRequired = assessment.Score >= assessment.Threshold
	parts := make([]string, 0, len(assessment.TriggeredRules))
	for _, rule := range assessment.TriggeredRules {
		parts = append(parts, fmt.Sprintf("%s(weight=%d): %s", rule.RuleID, rule.Weight, rule.Explanation))
	}
	if len(parts) == 0 {
		parts = append(parts, "No risk rules triggered")
	}
	parts = append(parts, fmt.Sprintf("score=%d; review_threshold=%d; review_required=%t", assessment.Score, assessment.Threshold, assessment.ReviewRequired))
	assessment.Explanation = strings.Join(parts, "; ")
	return assessment
}

func riskRuleExplanation(ruleID RiskRuleID, signals RiskSignals, policy RiskPolicy) string {
	switch ruleID {
	case RiskRuleAmountMismatch:
		return "declared amount does not match the payment intent"
	case RiskRulePayerMismatch:
		return "authentic transfer payer does not match the declared payer"
	case RiskRuleRepeatedNotFound:
		return fmt.Sprintf("NOT_FOUND count %d reached repeat threshold %d", signals.NotFoundCount, policy.NotFoundCount)
	case RiskRuleAnomalousVelocity:
		return fmt.Sprintf("verification count %d in %s reached velocity threshold %d", signals.VerificationCount, policy.VelocityWindow, policy.VelocityCount)
	case RiskRuleSelfTransfer:
		return "authentic transfer appears to originate from the tenant or one of its members"
	case RiskRuleReceiptReused:
		return "receipt hash was already used for another payment intent"
	default:
		return "risk rule triggered"
	}
}
