package domain

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestEvaluateRiskUsesConfiguredWeightsAndThreshold(t *testing.T) {
	policy := DefaultRiskPolicy()
	policy.ReviewThreshold = 40
	policy.Weights[RiskRuleAmountMismatch] = 15
	policy.Weights[RiskRulePayerMismatch] = 25
	policy.Weights[RiskRuleReceiptReused] = 50

	got := EvaluateRisk(RiskSignals{
		AmountMismatch: true,
		PayerMismatch:  true,
		ReceiptReused:  true,
	}, policy)

	if got.Score != 90 || got.Threshold != 40 || !got.ReviewRequired {
		t.Fatalf("assessment = %+v, want score 90 threshold 40 and review", got)
	}
	wantRules := []RiskRuleID{RiskRuleAmountMismatch, RiskRulePayerMismatch, RiskRuleReceiptReused}
	if len(got.TriggeredRules) != len(wantRules) {
		t.Fatalf("triggered rules = %+v", got.TriggeredRules)
	}
	for i, want := range wantRules {
		if got.TriggeredRules[i].RuleID != want || got.TriggeredRules[i].Weight != policy.Weights[want] || got.TriggeredRules[i].Explanation == "" {
			t.Errorf("rule %d = %+v, want %s with configured weight and explanation", i, got.TriggeredRules[i], want)
		}
	}
	if !strings.Contains(got.Explanation, "AMOUNT_MISMATCH") || !strings.Contains(got.Explanation, "90") || !strings.Contains(got.Explanation, "40") {
		t.Fatalf("explanation does not describe persisted score and threshold: %q", got.Explanation)
	}
}

func TestEvaluateRiskTriggersEveryConfiguredRule(t *testing.T) {
	policy := DefaultRiskPolicy()
	policy.NotFoundCount = 3
	policy.VelocityCount = 5
	policy.VelocityWindow = time.Minute
	got := EvaluateRisk(RiskSignals{
		AmountMismatch:    true,
		PayerMismatch:     true,
		NotFoundCount:     3,
		VerificationCount: 5,
		SelfTransfer:      true,
		ReceiptReused:     true,
	}, policy)

	want := []RiskRuleID{
		RiskRuleAmountMismatch,
		RiskRulePayerMismatch,
		RiskRuleRepeatedNotFound,
		RiskRuleAnomalousVelocity,
		RiskRuleSelfTransfer,
		RiskRuleReceiptReused,
	}
	gotIDs := make([]RiskRuleID, len(got.TriggeredRules))
	for i, rule := range got.TriggeredRules {
		gotIDs[i] = rule.RuleID
	}
	if !reflect.DeepEqual(gotIDs, want) {
		t.Fatalf("triggered rule IDs = %v, want %v", gotIDs, want)
	}
}

func TestEvaluateRiskTreatsThresholdAsInclusiveAndZeroWeightAsDisabled(t *testing.T) {
	policy := DefaultRiskPolicy()
	policy.ReviewThreshold = 30
	policy.Weights[RiskRuleAmountMismatch] = 30
	policy.Weights[RiskRuleSelfTransfer] = 0

	got := EvaluateRisk(RiskSignals{AmountMismatch: true, SelfTransfer: true}, policy)
	if got.Score != 30 || !got.ReviewRequired {
		t.Fatalf("inclusive threshold assessment = %+v", got)
	}
	if len(got.TriggeredRules) != 2 || got.TriggeredRules[1].Weight != 0 {
		t.Fatalf("zero-weight triggered rule was not preserved: %+v", got.TriggeredRules)
	}
}

func TestDefaultRiskPolicyIsValidAndComplete(t *testing.T) {
	policy := DefaultRiskPolicy()
	if !policy.Valid() {
		t.Fatalf("default policy is invalid: %+v", policy)
	}
	if len(policy.Weights) != 6 {
		t.Fatalf("default policy has %d weights, want 6", len(policy.Weights))
	}
}

func TestRiskPolicyRejectsInvalidConfiguration(t *testing.T) {
	tests := map[string]func(*RiskPolicy){
		"threshold":       func(p *RiskPolicy) { p.ReviewThreshold = 0 },
		"repeat count":    func(p *RiskPolicy) { p.NotFoundCount = 1 },
		"velocity count":  func(p *RiskPolicy) { p.VelocityCount = 0 },
		"velocity window": func(p *RiskPolicy) { p.VelocityWindow = 0 },
		"negative weight": func(p *RiskPolicy) { p.Weights[RiskRuleAmountMismatch] = -1 },
		"large weight":    func(p *RiskPolicy) { p.Weights[RiskRuleAmountMismatch] = 101 },
		"missing weight":  func(p *RiskPolicy) { delete(p.Weights, RiskRuleAmountMismatch) },
		"unknown weight":  func(p *RiskPolicy) { p.Weights[RiskRuleID("UNKNOWN")] = 10 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			policy := DefaultRiskPolicy()
			mutate(&policy)
			if policy.Valid() {
				t.Fatalf("invalid policy accepted: %+v", policy)
			}
		})
	}
}
