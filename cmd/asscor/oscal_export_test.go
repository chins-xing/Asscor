//go:build engine && oscal

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chins-xing/asscor/internal/kernel"
	"github.com/chins-xing/asscor/internal/model"
	"github.com/chins-xing/asscor/internal/oscal"
)

// mustMarshal marshals v for the fixtures below.
func mustMarshal(t *testing.T, v interface{}) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

// writeJSON marshals v into dir/name and returns the path.
func writeJSON(t *testing.T, dir, name string, v interface{}) string {
	t.Helper()
	data := mustMarshal(t, v)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// TestRunExportFromAssessmentResult proves U-53's reachable path: `asscor
// export oscal` turns an `asscor -json` document into an OSCAL
// assessment-results file whose observations match the input checks.
func TestRunExportFromAssessmentResult(t *testing.T) {
	dir := t.TempDir()
	ts := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)
	result := &model.AssessmentResult{
		HostID:     "host-a",
		Hostname:   "node-a",
		Timestamp:  ts,
		FinalScore: 72.5,
		Acceptable: false,
		Threshold:  80,
		DomainScores: model.DomainScores{
			AttackSurface:      70,
			BusinessContinuity: 80,
			OperationTrust:     65,
			Resilience:         75,
		},
		Checks: []model.CheckResult{
			{CheckID: "CU-001", Domain: model.DomainOperationTrust, Name: "sshd 加固", Passed: false, Delta: 5, Detail: "未启用"},
			{CheckID: "CU-002", Domain: model.DomainResilience, Name: "备份", Passed: true},
		},
	}
	input := writeJSON(t, dir, "result.json", result)
	output := filepath.Join(dir, "oscal.json")

	if rc := runExport([]string{"oscal", "-input", input, "-output", output}); rc != 0 {
		t.Fatalf("runExport rc = %d, want 0", rc)
	}

	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc oscal.OSCALAssessmentResults
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal OSCAL output: %v\n%s", err, raw)
	}
	if !strings.Contains(doc.UUID, "host-a") {
		t.Errorf("document uuid = %q, want it to carry host-a", doc.UUID)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(doc.Results))
	}
	if got := len(doc.Results[0].Observations); got != len(result.Checks) {
		t.Errorf("observations = %d, want %d", got, len(result.Checks))
	}
	if len(doc.Results[0].Findings) < 2 {
		t.Errorf("findings = %d, want overall + per-domain", len(doc.Results[0].Findings))
	}
}

// TestRunExportFromRecord proves the record path keeps per-check observations;
// dropping rec.Checks used to produce an OSCAL document with no observations.
func TestRunExportFromRecord(t *testing.T) {
	dir := t.TempDir()
	rec := &kernel.AssessmentRecord{
		Timestamp:      time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC),
		HostID:         "host-b",
		Hostname:       "node-b",
		FinalScore:     91,
		Threshold:      80,
		Acceptable:     true,
		AttackSurface:  90,
		BusinessCont:   95,
		OperationTrust: 88,
		Resilience:     92,
		KernelSecurity: 85,
		Checks: []kernel.CheckDetail{
			{CheckID: "CU-010", Domain: model.DomainKernelSecurity, Name: "sysctl", Passed: false, Delta: 2, Detail: "未设置"},
			{CheckID: "CU-011", Domain: model.DomainAttackSurface, Name: "端口", Passed: true},
		},
	}
	input := writeJSON(t, dir, "record.json", rec)
	output := filepath.Join(dir, "oscal.json")

	if rc := runExport([]string{"oscal", "-record", input, "-output", output}); rc != 0 {
		t.Fatalf("runExport rc = %d, want 0", rc)
	}

	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc oscal.OSCALAssessmentResults
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal OSCAL output: %v", err)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(doc.Results))
	}
	if got := len(doc.Results[0].Observations); got != len(rec.Checks) {
		t.Errorf("observations = %d, want %d (record checks must reach OSCAL)", got, len(rec.Checks))
	}
	foundKernelDomain := false
	for _, f := range doc.Results[0].Findings {
		for _, p := range f.Props {
			if p.Name == "domain" && p.Value == model.DomainKernelSecurity {
				foundKernelDomain = true
			}
		}
	}
	if !foundKernelDomain {
		t.Error("kernel_security domain finding missing from record export")
	}
}

// TestRunExportXML covers the second output format.
func TestRunExportXML(t *testing.T) {
	dir := t.TempDir()
	result := &model.AssessmentResult{
		HostID:     "host-c",
		Hostname:   "node-c",
		Timestamp:  time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC),
		FinalScore: 60,
		Threshold:  80,
	}
	input := writeJSON(t, dir, "result.json", result)
	output := filepath.Join(dir, "oscal.xml")

	if rc := runExport([]string{"oscal", "-input", input, "-format", "xml", "-output", output}); rc != 0 {
		t.Fatalf("runExport rc = %d, want 0", rc)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	text := string(raw)
	if !strings.HasPrefix(text, "<?xml") || !strings.Contains(text, "assessment-results") {
		t.Errorf("output is not an OSCAL XML assessment-results document:\n%s", text)
	}
}

// TestRunExportRejectsBadUsage pins the fail-closed argument handling: the
// subcommand name is required and exactly one input source must be given.
func TestRunExportRejectsBadUsage(t *testing.T) {
	if rc := runExport(nil); rc != 2 {
		t.Errorf("runExport(nil) rc = %d, want 2", rc)
	}
	if rc := runExport([]string{"oscal"}); rc != 2 {
		t.Errorf("runExport without input rc = %d, want 2", rc)
	}
	dir := t.TempDir()
	in := writeJSON(t, dir, "r.json", &model.AssessmentResult{HostID: "h", Timestamp: time.Now()})
	if rc := runExport([]string{"oscal", "-input", in, "-record", in}); rc != 2 {
		t.Errorf("runExport with both inputs rc = %d, want 2", rc)
	}
}

// TestRunExportToleratesUTF8BOM covers Windows-editor output: a UTF-8 BOM on
// the JSON document must not turn into "invalid character 'ï'".
func TestRunExportToleratesUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	result := &model.AssessmentResult{
		HostID:    "host-bom",
		Timestamp: time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC),
	}
	input := filepath.Join(dir, "bom.json")
	data := append([]byte("\xef\xbb\xbf"), mustMarshal(t, result)...)
	if err := os.WriteFile(input, data, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	output := filepath.Join(dir, "oscal.json")

	if rc := runExport([]string{"oscal", "-input", input, "-output", output}); rc != 0 {
		t.Fatalf("runExport rc = %d, want 0 (BOM must be tolerated)", rc)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	var doc oscal.OSCALAssessmentResults
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !strings.Contains(doc.UUID, "host-bom") {
		t.Errorf("document uuid = %q, want host-bom", doc.UUID)
	}
}
