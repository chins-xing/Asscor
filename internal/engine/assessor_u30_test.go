//go:build engine

package engine

import (
	"testing"

	"github.com/chins-xing/asscor/internal/config"
	"github.com/chins-xing/asscor/internal/model"
)

// TestAssessFromResultsReturnsIndependentCopy is the U-30 regression: a cache
// hit used to return the cached pointer, so a caller mutating the result (or
// appending to Checks) silently corrupted every later assessment served from
// the cache.
func TestAssessFromResultsReturnsIndependentCopy(t *testing.T) {
	a := NewAssessor(config.Default())
	checks := []model.CheckResult{
		{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: false, Delta: -10, Detail: "open port"},
	}
	const host = "u30-host"

	first := a.AssessFromResults(host, host, checks)
	if first == nil {
		t.Fatal("nil result")
	}
	cachedScore := first.FinalScore
	cachedPassed := first.Checks[0].Passed

	// Mutate everything a caller might touch on the returned object.
	first.FinalScore = 1
	first.Checks[0].Passed = true
	first.Checks = append(first.Checks, model.CheckResult{CheckID: "extra"})
	first.DomainScores.Extra = map[string]float64{"x": 1}
	first.DomainWeightShift = map[string]float64{"y": 2}

	second := a.AssessFromResults(host, host, checks)
	if second == first {
		t.Fatal("cache hit returned the same pointer (U-30)")
	}
	if second.FinalScore != cachedScore {
		t.Errorf("cache hit score = %v, want %v (caller mutation leaked)", second.FinalScore, cachedScore)
	}
	if len(second.Checks) != len(checks) {
		t.Errorf("cache hit checks = %d, want %d (caller append leaked)", len(second.Checks), len(checks))
	}
	if second.Checks[0].Passed != cachedPassed {
		t.Error("cache hit check result changed by caller mutation")
	}
	if second.DomainScores.Extra != nil {
		t.Error("caller wrote DomainScores.Extra into the cache")
	}
	if second.DomainWeightShift != nil {
		t.Error("caller wrote DomainWeightShift into the cache")
	}

	// A mutation on a cache-hit copy must not leak into the next hit either.
	second.Checks[0].Detail = "mutated"
	third := a.AssessFromResults(host, host, checks)
	if third.Checks[0].Detail == "mutated" {
		t.Error("mutation of a cache hit leaked into the cache")
	}
}
