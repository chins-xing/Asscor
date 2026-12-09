//go:build persistence

package persistence

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chins-xing/asscor/internal/kernel"
)

func TestPersistenceModule(t *testing.T) {
	pm := New(t.TempDir())

	if pm.Info().Name != "persistence" {
		t.Fatalf("expected name 'persistence', got '%s'", pm.Info().Name)
	}

	rec := kernel.AssessmentRecord{
		Timestamp:  time.Now(),
		HostID:     "test-01",
		FinalScore: 85.5,
		Acceptable: true,
	}
	err := pm.Append("test_assessments", rec)
	if err != nil {
		t.Fatalf("append failed: %v", err)
	}

	audit := kernel.AuditEntry{
		Timestamp: time.Now(),
		Actor:     "test",
		Action:    "write",
		Target:    "test",
		Success:   true,
	}
	err = pm.WriteAudit(audit)
	if err != nil {
		t.Fatalf("write audit failed: %v", err)
	}

	pm.mu.Lock()
	for _, w := range pm.writers {
		w.sync()
		w.close()
	}
	pm.mu.Unlock()
}

func TestPersistenceInterface_Completeness(t *testing.T) {
	pm := New(t.TempDir())
	var iface kernel.PersistenceInterface = pm
	_ = iface

	dir := pm.DataDir()
	if dir == "" {
		t.Error("DataDir should not be empty")
	}
}

// TestWriteDashboardReportConcurrentWriters reproduces the lab symptom
// "dashboard rename: ... no such file or directory" (2026-12-10): the writer
// used one fixed ".tmp" name, so concurrent assessments landed on the same
// temp file — one rename consumed it and the other failed with ENOENT. On
// Windows the same race shows up as a sharing violation at open or rename.
func TestWriteDashboardReportConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)

	const workers, rounds = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				rep := &kernel.DashboardReport{
					SchemaVersion: "1.0",
					GeneratedAt:   time.Now(),
					HostID:        fmt.Sprintf("h%d", w),
				}
				for i := 0; i < 50; i++ {
					rep.Checks = append(rep.Checks, kernel.CheckDetail{
						CheckID: fmt.Sprintf("C-%d", i),
						Detail:  strings.Repeat("x", 200),
					})
				}
				if err := pm.WriteDashboardReport(rep); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent WriteDashboardReport: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "latest-assessment.json"))
	if err != nil {
		t.Fatalf("latest-assessment.json: %v", err)
	}
	var got kernel.DashboardReport
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("latest-assessment.json is not valid JSON: %v", err)
	}
	if !strings.HasPrefix(got.HostID, "h") {
		t.Errorf("host_id = %q, want one of the concurrent writers", got.HostID)
	}
}
