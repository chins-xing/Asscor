package model

import "fmt"

// SemanticViolation reports one output that breaks the documented SSAM
// semantics (audit U-06).
type SemanticViolation struct {
	Field  string
	Detail string
}

func (v SemanticViolation) String() string {
	return v.Field + ": " + v.Detail
}

// ValidateSemantics enforces the five output categories that must never stand
// in for one another (audit U-06):
//
//	FinalScore        score index in [0,100] (higher is better)
//	Acceptable        decision from the threshold rule — not a score
//	Confidence        statistical confidence in [0,1] — not a score
//	PrismScore        dynamic risk ranking in [0,100] — not an event probability
//	PrismInference*   trend enum + collapse risk in [0,1] (probability-like)
//
// It returns one violation per broken contract; an empty slice means the
// result is semantically consistent. Ranges are part of the public contract
// (audit U-04), so callers may fail closed on violations.
func ValidateSemantics(r *AssessmentResult) []SemanticViolation {
	if r == nil {
		return []SemanticViolation{{Field: "result", Detail: "nil"}}
	}
	var out []SemanticViolation
	add := func(field, detail string) {
		out = append(out, SemanticViolation{Field: field, Detail: detail})
	}
	score := func(field string, v float64) {
		if v < 0 || v > 100 {
			add(field, fmt.Sprintf("%v outside [0,100]", v))
		}
	}
	prob := func(field string, v float64) {
		if v < 0 || v > 1 {
			add(field, fmt.Sprintf("%v outside [0,1]", v))
		}
	}

	score("final_score", r.FinalScore)
	if r.Threshold <= 0 || r.Threshold > 100 {
		add("threshold", fmt.Sprintf("%v outside (0,100]", r.Threshold))
	}
	if r.ScoreLower95 != 0 || r.ScoreUpper95 != 0 {
		score("score_lower95", r.ScoreLower95)
		score("score_upper95", r.ScoreUpper95)
		if r.ScoreLower95 > r.ScoreUpper95 {
			add("score_interval", fmt.Sprintf("lower95 %v > upper95 %v", r.ScoreLower95, r.ScoreUpper95))
		}
	}
	if r.EvidenceConfidence != 0 {
		prob("evidence_confidence", r.EvidenceConfidence)
	}
	if r.PrismScore != 0 {
		score("prism_score", r.PrismScore)
	}
	if r.PrismSemanticState != "" {
		prob("prism_stable_membership", r.PrismStableMem)
		prob("prism_degraded_membership", r.PrismDegradedMem)
		prob("prism_untrusted_membership", r.PrismUntrustedMem)
		prob("prism_collapse_membership", r.PrismCollapseMem)
	}
	if r.PrismInferenceTrend != "" {
		prob("prism_inference_confidence", r.PrismInferenceConfidence)
		prob("prism_inference_collapse_risk", r.PrismInferenceCollapseRisk)
	}

	// The decision may use the point score or the conservative 95% lower
	// bound (accept_by_lower_bound), but it must never contradict both.
	if r.Acceptable {
		if r.FinalScore < r.Threshold && (r.ScoreLower95 == 0 || r.ScoreLower95 < r.Threshold) {
			add("acceptable", fmt.Sprintf("true but score %v and lower95 %v are below threshold %v",
				r.FinalScore, r.ScoreLower95, r.Threshold))
		}
	} else if r.FinalScore >= r.Threshold && r.ScoreLower95 >= r.Threshold {
		add("acceptable", fmt.Sprintf("false but score %v and lower95 %v meet threshold %v",
			r.FinalScore, r.ScoreLower95, r.Threshold))
	}
	return out
}
