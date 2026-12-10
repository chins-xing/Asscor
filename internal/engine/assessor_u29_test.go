//go:build engine

package engine

import (
	"context"
	"testing"
	"time"

	"github.com/chins-xing/asscor/internal/config"
	"github.com/chins-xing/asscor/internal/model"
)

// TestAssessContextCancelledAbortsBeforeWork is the U-29 regression: a caller
// that cancels its context must get control back immediately, with a result
// that is explicitly marked as cancelled and no checks run.
func TestAssessContextCancelledAbortsBeforeWork(t *testing.T) {
	a := NewAssessor(config.Default())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	res := a.AssessContext(ctx, "cancel-host", "cancel-host")
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("cancelled assessment took %v, want an immediate return", elapsed)
	}
	if res == nil {
		t.Fatal("nil result")
	}
	if res.UncertaintyNote == "" {
		t.Fatal("cancelled assessment must carry an uncertainty note")
	}
	if len(res.Checks) != 0 {
		t.Errorf("checks = %d, want 0 when the context is cancelled", len(res.Checks))
	}
}

// TestAssessFromResultsContextCancelledAbortsBeforeCache pins the second half
// of U-29: cancellation must be honoured even when a warm cache entry exists,
// so a cancelled caller never receives a completed assessment.
func TestAssessFromResultsContextCancelledAbortsBeforeCache(t *testing.T) {
	a := NewAssessor(config.Default())
	checks := []model.CheckResult{
		{CheckID: "AS-001", Domain: model.DomainAttackSurface, Passed: false, Delta: -10},
	}

	live := a.AssessFromResultsContext(context.Background(), "u29-host", "u29-host", checks)
	if live.UncertaintyNote != "" {
		t.Fatalf("live assessment note = %q, want empty", live.UncertaintyNote)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := a.AssessFromResultsContext(ctx, "u29-host", "u29-host", checks)
	if got.UncertaintyNote == "" {
		t.Fatal("cancelled assessment must carry a note even with a warm cache")
	}
	if got.FinalScore != 0 {
		t.Errorf("cancelled result final score = %v, want 0 (no work done)", got.FinalScore)
	}
}
