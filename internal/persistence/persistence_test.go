//go:build persistence

package persistence

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chins-xing/asscor/internal/config"
	"github.com/chins-xing/asscor/internal/integrity"
	"github.com/chins-xing/asscor/internal/kernel"
	"github.com/chins-xing/asscor/internal/model"
)

// TestMain isolates the assessment signing key: the dashboard writer signs
// through the package-level signer, whose default key dir is the cwd-relative
// "certs" — that would drop a key into the source tree during tests.
func TestMain(m *testing.M) {
	keyDir, err := os.MkdirTemp("", "asscor-persistence-keys")
	if err != nil {
		panic(err)
	}
	integrity.SetKeyDir(keyDir)
	code := m.Run()
	os.RemoveAll(keyDir)
	os.Exit(code)
}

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

// closePersistenceWriters 关闭全部 jsonl writer：Windows 上不释放句柄会让 t.TempDir 的
// 清理失败（unlinkat: being used by another process）。既有用例在末尾显式 sync+close，
// 这里收成一个助手，避免每个用例重复。
func closePersistenceWriters(pm *Module) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for _, w := range pm.writers {
		w.sync()
		w.close()
	}
}

// TestOnAssessmentResultPersistsEdgeFactorChain 是观测链的**持久化往返**用例：
// 走生产入口（assessor.result 消息 → AssessmentRecord → JSONL），再从落盘文件读回来，
// 断言链逐字段存活。它同时钉住「构造处真的把 ar.EdgeFactorChain 透出」这一步 ——
// 只加结构体字段而漏掉赋值时，采集器会读到一份永远为空的链（静默失效）。
func TestOnAssessmentResultPersistsEdgeFactorChain(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	pm.cfg = config.Default() // 构造处会读权重生成 dashboard report
	t.Cleanup(func() { closePersistenceWriters(pm) })

	chain := []model.EdgeFactorObservation{
		{Factor: "EF-SELINUX", TriggerCheck: "OT-005", CTrigger: 0.9, EffectiveFactor: 0.82, TS: "2026-09-12T10:00:03Z"},
		{Factor: "EF-APPARMOR", TriggerCheck: "OT-005", CTrigger: 0.9, EffectiveFactor: 0.838, TS: "2026-09-12T10:00:03Z"},
	}
	ar := &model.AssessmentResult{
		HostID:      "chain-host",
		Threshold:   60,
		FinalScore:  80.02,
		Acceptable:  true,
		ThreatCoeff: 1.4,
		SPCScore:    0.93,
		DomainScores: model.DomainScores{
			AttackSurface: 82, BusinessContinuity: 75, OperationTrust: 68, Resilience: 71,
		},
		EdgeFactors: model.EdgeFactors{
			SELinuxDisabled: 0.82, AppArmorDisabled: 0.838,
			TwoFactorFailure: 1, SYNCookieDisabled: 1, NoSIEM: 1, NoIDS: 1,
		},
		Checks: []model.CheckResult{
			{CheckID: "OT-005", Domain: model.DomainOperationTrust, Passed: false, Delta: -15},
		},
		EdgeFactorChain: chain,
	}

	if err := pm.onAssessmentResult(t.Context(), kernel.Message{Payload: ar}); err != nil {
		t.Fatalf("onAssessmentResult: %v", err)
	}
	pm.flushAll()

	path := filepath.Join(dir, "assessments-"+time.Now().Format("20060102")+".jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读回落盘记录失败（%s）: %v", path, err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 0 || lines[len(lines)-1] == "" {
		t.Fatalf("落盘文件没有记录: %q", data)
	}
	last := lines[len(lines)-1]
	if !strings.Contains(last, `"edge_factor_chain"`) {
		t.Fatalf("落盘记录里没有观测链（构造处漏了赋值）: %s", last)
	}

	var rec kernel.AssessmentRecord
	if err := json.Unmarshal([]byte(last), &rec); err != nil {
		t.Fatalf("unmarshal 落盘记录: %v", err)
	}
	if !reflect.DeepEqual(rec.EdgeFactorChain, chain) {
		t.Errorf("落盘往返后链不同:\n got %+v\nwant %+v", rec.EdgeFactorChain, chain)
	}
}

// TestOnAssessmentResultOmitsEmptyEdgeFactorChain：未启用合成模型时（链为 nil），
// 落盘记录不得出现 edge_factor_chain 键 —— 历史记录格式逐位不变。
func TestOnAssessmentResultOmitsEmptyEdgeFactorChain(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	pm.cfg = config.Default()
	t.Cleanup(func() { closePersistenceWriters(pm) })

	ar := &model.AssessmentResult{
		HostID: "plain-host", Threshold: 60, FinalScore: 73.9, Acceptable: true,
		ThreatCoeff: 1, SPCScore: 1,
		DomainScores: model.DomainScores{AttackSurface: 90},
		EdgeFactors:  model.EdgeFactors{TwoFactorFailure: 1, SYNCookieDisabled: 1, SELinuxDisabled: 1, AppArmorDisabled: 1, NoSIEM: 1, NoIDS: 1},
	}
	if err := pm.onAssessmentResult(t.Context(), kernel.Message{Payload: ar}); err != nil {
		t.Fatalf("onAssessmentResult: %v", err)
	}
	pm.flushAll()

	path := filepath.Join(dir, "assessments-"+time.Now().Format("20060102")+".jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读回落盘记录失败（%s）: %v", path, err)
	}
	if strings.Contains(string(data), "edge_factor_chain") {
		t.Errorf("未启用模型时不得写出 edge_factor_chain: %s", data)
	}
}

// TestWriteDashboardReportConcurrentWriters reproduces the lab symptom
// "dashboard rename: ... no such file or directory": the writer used one fixed
// ".tmp" name, so concurrent assessments (an agent result and the kernel
// self-assessment landing together) raced on the same temp file — one rename
// consumed it and the other failed with ENOENT.
func TestWriteDashboardReportConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	t.Cleanup(func() { closePersistenceWriters(pm) })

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
	// Windows 上刚写完的文件偶尔仍被 Defender/索引器占着，TempDir 的
	// RemoveAll 会以 "directory is not empty" 失败（与本测试的并发无关）。
	// 先自清理并留出重试窗口，让 TempDir 的清理变成空操作。
	t.Cleanup(func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := os.RemoveAll(dir); err == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			t.Logf("cleanup left %s (TempDir will retry)", e.Name())
		}
	})
}

// writeSnapshots creates n same-sized snapshot files named in chronological
// order (ReadDir sorts by name, which is how pruneSnapshots finds the oldest).
func writeSnapshots(t *testing.T, dir string, n int, size int) {
	t.Helper()
	for i := 1; i <= n; i++ {
		name := fmt.Sprintf("snapshot-202612%02d-000000.jsonl", i)
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, size), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

// TestPruneSnapshotsByCount keeps the count cap intact.
func TestPruneSnapshotsByCount(t *testing.T) {
	dir := t.TempDir()
	writeSnapshots(t, dir, 5, 1)
	pm := New(t.TempDir())
	pm.pruneSnapshots(dir, 3, 0)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("snapshots = %d, want 3", len(entries))
	}
	if entries[0].Name() != "snapshot-20261203-000000.jsonl" {
		t.Errorf("oldest kept = %s, want 20261203 (newest three)", entries[0].Name())
	}
}

// TestPruneSnapshotsBySize is the U-61 regression: 24 x ~550 MB snapshots
// filled a 20 GB disk because the count cap ignored size. The byte cap must
// trim the oldest entries even when the count is below maxKeep.
func TestPruneSnapshotsBySize(t *testing.T) {
	dir := t.TempDir()
	writeSnapshots(t, dir, 5, 10) // 5 x 10 B = 50 B
	pm := New(t.TempDir())
	pm.pruneSnapshots(dir, 24, 25) // keep at most 25 B => 2 files

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("snapshots = %d, want 2 (25 B cap over 10 B files)", len(entries))
	}
	if entries[0].Name() != "snapshot-20261204-000000.jsonl" {
		t.Errorf("oldest kept = %s, want 20261204", entries[0].Name())
	}
}

// TestPruneSnapshotsAlwaysKeepsNewest guards the degenerate case: a single
// oversized snapshot is kept rather than deleting the only recovery point.
func TestPruneSnapshotsAlwaysKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	writeSnapshots(t, dir, 1, 100)
	pm := New(t.TempDir())
	pm.pruneSnapshots(dir, 0, 10)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("snapshots = %d, want the newest kept", len(entries))
	}
}

// TestStopWaitsForBackgroundLoops is the U-09 regression: Stop used to close
// the done channels and return immediately, so the shutdown snapshot was cut
// off at 0 bytes on every kernel restart. Stop must not return before the
// snapshot the backup loop writes is complete.
func TestStopWaitsForBackgroundLoops(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	pm.flushTicker = time.NewTicker(time.Hour)
	pm.flushDone = make(chan struct{})
	pm.cleanupDone = make(chan struct{})
	pm.backupDone = make(chan struct{})

	// Simulate the real loops: the backup loop writes the shutdown snapshot
	// only after Stop signals it, and takes a moment to do so.
	pm.backupWG.Add(1)
	go func() {
		defer pm.backupWG.Done()
		<-pm.backupDone
		time.Sleep(150 * time.Millisecond)
		if err := os.MkdirAll(filepath.Join(dir, "snapshots"), 0o755); err != nil {
			return
		}
		_ = os.WriteFile(filepath.Join(dir, "snapshots", "snapshot-test.jsonl"),
			[]byte(`{"host_id":"h"}`+"\n"), 0o600)
	}()
	pm.flushWG.Add(1)
	go func() { defer pm.flushWG.Done(); <-pm.flushDone }()
	pm.cleanupWG.Add(1)
	go func() { defer pm.cleanupWG.Done(); <-pm.cleanupDone }()

	if err := pm.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "snapshots", "snapshot-test.jsonl"))
	if err != nil {
		t.Fatalf("Stop returned before the shutdown snapshot was written (U-09): %v", err)
	}
	if len(raw) == 0 {
		t.Error("shutdown snapshot is empty")
	}
}

// TestAppendRejectsTraversalDataset is the U-13 regression: Append joined the
// dataset name straight into dataDir, so "../escape" wrote outside the data
// directory.
func TestAppendRejectsTraversalDataset(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	for _, name := range []string{"../escape", "a/b", "..", "/abs", "A/B", "agents\x00", ""} {
		if err := pm.Append(name, map[string]string{"x": "1"}); err == nil {
			t.Errorf("Append(%q) must be rejected", name)
		}
	}
	outside := filepath.Join(filepath.Dir(dir), "escape.jsonl")
	if _, err := os.Stat(outside); err == nil {
		t.Errorf("traversal dataset wrote outside the data dir: %s", outside)
	}
	if err := pm.Append("test_assessments", map[string]string{"x": "1"}); err != nil {
		t.Fatalf("valid dataset rejected: %v", err)
	}
	if err := pm.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "test_assessments-") && strings.HasSuffix(e.Name(), ".jsonl") {
			found = true
		}
	}
	if !found {
		t.Fatalf("valid dataset was not written, dir has: %v", entries)
	}
}

// TestAppendDurableIsVisibleImmediately is the U-11 regression: Append only
// writes into the 30-second buffer, so "Append returned nil" did not mean the
// record survived a crash. AppendDurable must fsync before returning.
func TestAppendDurableIsVisibleImmediately(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	if err := pm.AppendDurable("audit", map[string]string{"x": "1"}); err != nil {
		t.Fatalf("AppendDurable: %v", err)
	}
	defer pm.Stop(context.Background())

	path := datasetFile(t, dir, "audit-")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !strings.Contains(string(raw), `"x":"1"`) {
		t.Fatalf("record not on disk after AppendDurable (buffered only): %q", raw)
	}
}

// TestWriteAssessmentIsDurable covers the critical path itself.
func TestWriteAssessmentIsDurable(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	if err := pm.WriteAssessment(kernel.AssessmentRecord{
		Timestamp: time.Now(), HostID: "durable-host", FinalScore: 61,
	}); err != nil {
		t.Fatalf("WriteAssessment: %v", err)
	}
	defer pm.Stop(context.Background())

	raw, err := os.ReadFile(datasetFile(t, dir, "assessments-"))
	if err != nil {
		t.Fatalf("read assessments: %v", err)
	}
	if !strings.Contains(string(raw), "durable-host") {
		t.Fatalf("assessment not on disk after WriteAssessment returned: %q", raw)
	}
}

// TestSnapshotFlushesBufferAndWritesMeta is the U-10 regression: the snapshot
// must flush the 30-second buffer first, and record the per-file line range it
// covers so a restore can verify counts.
func TestSnapshotFlushesBufferAndWritesMeta(t *testing.T) {
	dir := t.TempDir()
	pm := New(dir)
	if err := pm.Append("assessments", kernel.AssessmentRecord{
		Timestamp: time.Now(), HostID: "flush-host", FinalScore: 55,
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	pm.createHourlySnapshot()
	defer pm.Stop(context.Background())

	snapDir := filepath.Join(dir, "snapshots")
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		t.Fatalf("read snapshots: %v", err)
	}
	var snapshotPath, metaPath string
	for _, e := range entries {
		switch {
		case strings.HasSuffix(e.Name(), ".jsonl"):
			snapshotPath = filepath.Join(snapDir, e.Name())
		case strings.HasSuffix(e.Name(), ".meta.json"):
			metaPath = filepath.Join(snapDir, e.Name())
		}
	}
	if snapshotPath == "" || metaPath == "" {
		t.Fatalf("snapshot or metadata missing, dir has: %v", entries)
	}
	snapshot, err := os.ReadFile(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(snapshot), "flush-host") {
		t.Fatal("snapshot omitted the buffered record (no flush before copy)")
	}

	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta snapshotMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		t.Fatalf("snapshot metadata is not valid JSON: %v", err)
	}
	if meta.Entries < 1 || meta.TotalLines < 1 || len(meta.Files) < 1 {
		t.Fatalf("snapshot metadata empty: %+v", meta)
	}
	if meta.Files[0].FirstLine != 1 || meta.Files[0].LastLine < 1 || meta.Files[0].Bytes <= 0 {
		t.Fatalf("snapshot file range not recorded: %+v", meta.Files[0])
	}
}

// TestPruneSnapshotsRemovesCompanionMeta keeps metadata from outliving its
// snapshot and from being counted as an independent retention unit.
func TestPruneSnapshotsRemovesCompanionMeta(t *testing.T) {
	dir := t.TempDir()
	for i := 1; i <= 3; i++ {
		name := fmt.Sprintf("snapshot-202612%02d-000000.jsonl", i)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".meta.json"), []byte(`{"entries":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pm := New(t.TempDir())
	pm.pruneSnapshots(dir, 1, 0)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want newest snapshot + its meta only: %v", len(entries), entries)
	}
	if entries[0].Name() != "snapshot-20261203-000000.jsonl" {
		t.Errorf("oldest kept = %s, want 20261203", entries[0].Name())
	}
}

// datasetFile returns the dated filepath for a dataset prefix ("audit-").
func datasetFile(t *testing.T, dir, prefix string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) && strings.HasSuffix(e.Name(), ".jsonl") {
			return filepath.Join(dir, e.Name())
		}
	}
	t.Fatalf("no %s*.jsonl in %s", prefix, dir)
	return ""
}
