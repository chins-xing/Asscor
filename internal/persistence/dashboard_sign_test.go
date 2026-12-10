//go:build persistence && integrity

package persistence

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/chins-xing/asscor/internal/integrity"
	"github.com/chins-xing/asscor/internal/kernel"
)

// TestWriteDashboardReportSignsAndVerifies is the I-1 regression at the
// persistence layer: latest-assessment.json must carry a signature that
// verifies, and a rewritten copy must fail (audit U-19 / O-4).
func TestWriteDashboardReportSignsAndVerifies(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	report := &kernel.DashboardReport{
		SchemaVersion: "1.0",
		GeneratedAt:   time.Date(2026, 12, 10, 21, 0, 0, 0, time.UTC),
		HostID:        "signed-host",
		Hostname:      "signed-host",
		FinalScore:    61.5,
		Threshold:     80,
	}
	if err := pm.WriteDashboardReport(report); err != nil {
		t.Fatalf("WriteDashboardReport: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "latest-assessment.json"))
	if err != nil {
		t.Fatalf("read dashboard: %v", err)
	}
	var doc struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal dashboard: %v", err)
	}
	if len(doc.Signature) != 64 {
		t.Fatalf("signature length = %d, want 64 hex chars", len(doc.Signature))
	}
	if err := integrity.VerifyDocument(raw); err != nil {
		t.Fatalf("VerifyDocument on written dashboard: %v", err)
	}

	tampered := bytes.Replace(raw, []byte(`"final_score":61.5`), []byte(`"final_score":99.9`), 1)
	if bytes.Equal(tampered, raw) {
		t.Fatal("tamper helper did not change the document")
	}
	if err := integrity.VerifyDocument(tampered); err == nil {
		t.Fatal("VerifyDocument accepted a tampered dashboard")
	}
}
