//go:build engine

package engine

import (
	"context"
	"testing"

	"github.com/chins-xing/asscor/internal/config"
	"github.com/chins-xing/asscor/internal/model"
)

// TestAssessmentSemanticsInvariants is the U-03/U-04/U-06 property test:
// every combination of check outcomes must produce a score in [0,100], a
// decision that agrees with the threshold rule, and no semantic violations.
func TestAssessmentSemanticsInvariants(t *testing.T) {
	a := NewAssessor(config.Default())
	cases := []struct {
		name   string
		checks []model.CheckResult
	}{
		{"all_pass", []model.CheckResult{
			{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: true},
			{CheckID: "BC-001", Domain: model.DomainBusinessContinuity, Passed: true},
			{CheckID: "OT-001", Domain: model.DomainOperationTrust, Passed: true},
			{CheckID: "RS-001", Domain: model.DomainResilience, Passed: true},
		}},
		{"mixed", []model.CheckResult{
			{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: false, Delta: -20},
			{CheckID: "BC-001", Domain: model.DomainBusinessContinuity, Passed: true},
			{CheckID: "OT-001", Domain: model.DomainOperationTrust, Passed: false, Delta: -10},
		}},
		{"all_fail", []model.CheckResult{
			{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: false, Delta: -100},
			{CheckID: "BC-001", Domain: model.DomainBusinessContinuity, Passed: false, Delta: -100},
			{CheckID: "OT-001", Domain: model.DomainOperationTrust, Passed: false, Delta: -100},
			{CheckID: "RS-001", Domain: model.DomainResilience, Passed: false, Delta: -100},
		}},
		{"extreme_delta", []model.CheckResult{
			{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: false, Delta: -10000},
			{CheckID: "OT-001", Domain: model.DomainOperationTrust, Passed: false, Delta: -10000},
		}},
	}

	for _, tc := range cases {
		res := a.AssessFromResultsContext(context.Background(), "sem-"+tc.name, "sem-"+tc.name, tc.checks)
		if res.FinalScore < 0 || res.FinalScore > 100 {
			t.Errorf("%s: final_score = %v, want [0,100]", tc.name, res.FinalScore)
		}
		if v := model.ValidateSemantics(res); len(v) != 0 {
			t.Errorf("%s: semantic violations: %v", tc.name, v)
		}
		// With confidence disabled the interval is degenerate, so the default
		// point rule is the only possible decision.
		wantAccept := res.FinalScore >= res.Threshold
		if res.Acceptable != wantAccept {
			t.Errorf("%s: acceptable=%v, score=%v threshold=%v (decision must follow the rule)",
				tc.name, res.Acceptable, res.FinalScore, res.Threshold)
		}
	}
}

// TestAssessmentScoreIsMonotonic: adding a failing check must not raise the
// score (U-03 property: monotonicity of the score index).
func TestAssessmentScoreIsMonotonic(t *testing.T) {
	a := NewAssessor(config.Default())
	base := []model.CheckResult{
		{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: true},
		{CheckID: "OT-001", Domain: model.DomainOperationTrust, Passed: true},
	}
	worse := append(append([]model.CheckResult{}, base...), model.CheckResult{
		CheckID: "RS-001", Domain: model.DomainResilience, Passed: false, Delta: -30,
	})

	baseResult := a.AssessFromResultsContext(context.Background(), "mono-base", "mono-base", base)
	worseResult := a.AssessFromResultsContext(context.Background(), "mono-worse", "mono-worse", worse)
	if worseResult.FinalScore > baseResult.FinalScore {
		t.Fatalf("score rose after adding a failure: base=%v worse=%v",
			baseResult.FinalScore, worseResult.FinalScore)
	}
}

// TestAssessmentClampsOutOfRangeRiskCoefficients is the U-04 boundary: even a
// misconfigured threat/SPC coefficient above 1 must not push the score above
// 100.
func TestAssessmentClampsOutOfRangeRiskCoefficients(t *testing.T) {
	cfg := config.Default()
	cfg.ThreatCoeff = 5
	a := NewAssessor(cfg)
	res := a.AssessFromResultsContext(context.Background(), "clamp-host", "clamp-host", []model.CheckResult{
		{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: true},
	})
	if res.FinalScore > 100 || res.FinalScore < 0 {
		t.Fatalf("final_score = %v, want [0,100] with threat coefficient 5", res.FinalScore)
	}
	if v := model.ValidateSemantics(res); len(v) != 0 {
		t.Fatalf("semantic violations after clamping: %v", v)
	}
}
