package model

import "testing"

// TestValidateSemanticsAcceptsTypicalResult pins the canonical shapes.
func TestValidateSemanticsAcceptsTypicalResult(t *testing.T) {
	r := &AssessmentResult{
		HostID:                     "h",
		FinalScore:                 72.5,
		Threshold:                  80,
		Acceptable:                 false,
		ScoreLower95:               70,
		ScoreUpper95:               75,
		EvidenceConfidence:         1,
		PrismScore:                 60,
		PrismSemanticState:         "Degraded",
		PrismStableMem:             0.2,
		PrismDegradedMem:           0.6,
		PrismUntrustedMem:          0.1,
		PrismCollapseMem:           0.1,
		PrismInferenceTrend:        "collapsing",
		PrismInferenceConfidence:   0.5,
		PrismInferenceCollapseRisk: 0.4,
	}
	if v := ValidateSemantics(r); len(v) != 0 {
		t.Fatalf("unexpected violations: %v", v)
	}
}

// TestValidateSemanticsFlagsScoreRange is the U-04 range contract.
func TestValidateSemanticsFlagsScoreRange(t *testing.T) {
	for _, score := range []float64{-0.1, 100.1} {
		r := &AssessmentResult{Threshold: 80, FinalScore: score}
		if v := ValidateSemantics(r); len(v) == 0 {
			t.Errorf("score %v must be rejected", score)
		}
	}
	r := &AssessmentResult{Threshold: 0, FinalScore: 50}
	if v := ValidateSemantics(r); len(v) == 0 {
		t.Error("threshold 0 must be rejected")
	}
}

// TestValidateSemanticsFlagsProbabilityRange is the U-06 separation check:
// confidence and probability-like outputs live in [0,1], not [0,100].
func TestValidateSemanticsFlagsProbabilityRange(t *testing.T) {
	r := &AssessmentResult{
		Threshold:          80,
		FinalScore:         50,
		EvidenceConfidence: 1.5,
		PrismSemanticState: "Stable",
		PrismStableMem:     1.2,
	}
	violations := ValidateSemantics(r)
	if len(violations) < 2 {
		t.Fatalf("violations = %v, want confidence and membership violations", violations)
	}
}

// TestValidateSemanticsFlagsDecisionContradiction: Acceptable is a decision,
// so it must not disagree with both possible decision rules.
func TestValidateSemanticsFlagsDecisionContradiction(t *testing.T) {
	r := &AssessmentResult{
		Threshold:    80,
		FinalScore:   50,
		ScoreLower95: 55,
		ScoreUpper95: 60,
		Acceptable:   true,
	}
	if v := ValidateSemantics(r); len(v) == 0 {
		t.Fatal("Acceptable=true below threshold must be rejected")
	}
}

// TestValidateSemanticsNil guards the boundary.
func TestValidateSemanticsNil(t *testing.T) {
	if v := ValidateSemantics(nil); len(v) == 0 {
		t.Fatal("nil result must be rejected")
	}
}
