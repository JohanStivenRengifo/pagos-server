package domain

import (
	"math"
	"testing"
)

func TestSilentTenantPolicyRejectsUnboundedOrInvalidThresholds(t *testing.T) {
	valid := DefaultSilentTenantPolicy()
	if err := valid.Validate(); err != nil {
		t.Fatalf("default policy rejected: %v", err)
	}

	for _, tt := range []struct {
		name   string
		mutate func(*SilentTenantPolicy)
	}{
		{"zero silence hours", func(p *SilentTenantPolicy) { p.SilenceHours = 0 }},
		{"excessive silence hours", func(p *SilentTenantPolicy) { p.SilenceHours = 8761 }},
		{"zero failure percent", func(p *SilentTenantPolicy) { p.ParseFailurePercent = 0 }},
		{"failure percent above 100", func(p *SilentTenantPolicy) { p.ParseFailurePercent = 100.1 }},
		{"nan failure percent", func(p *SilentTenantPolicy) { p.ParseFailurePercent = math.NaN() }},
		{"infinite failure percent", func(p *SilentTenantPolicy) { p.ParseFailurePercent = math.Inf(1) }},
		{"zero minimum attempts", func(p *SilentTenantPolicy) { p.MinParseAttempts = 0 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			policy := valid
			tt.mutate(&policy)
			if err := policy.Validate(); err == nil {
				t.Fatal("Validate() accepted an invalid silent-tenant policy")
			}
		})
	}
}
