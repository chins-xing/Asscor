//go:build persistence

package persistence

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"github.com/chins-xing/asscor/internal/historicalstore"
	"github.com/chins-xing/asscor/internal/kernel"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/chins-xing/asscor/internal/config"
	"github.com/chins-xing/asscor/internal/integrity"
	"github.com/chins-xing/asscor/internal/logger"
	"github.com/chins-xing/asscor/internal/model"
	"github.com/chins-xing/asscor/internal/version"
)

type jsonlWriter struct {
	mu   sync.Mutex
	file *os.File
	buf  *bufio.Writer
	path string
	day  int

	// JSONL 哈希链（审查 I-9）：chain 由 ASSCOR_JSONL_CHAIN=1 打开，
	// lastHash 是上一行的 _chain_hash，跨日轮转与进程重启都接续。
	chain    bool
	lastHash string
}

func (w *jsonlWriter) write(data []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	today := time.Now().YearDay()
	if w.day != today && w.day != 0 {
		if w.buf != nil {
			w.buf.Flush()
		}
		if w.file != nil {
			w.file.Close()
			w.file = nil
			w.buf = nil
		}
	}

	if w.file == nil {
		dir := filepath.Dir(w.path)
		fname := filepath.Base(w.path)
		ext := filepath.Ext(fname)
		base := fname[:len(fname)-len(ext)]
		dated := filepath.Join(dir, fmt.Sprintf("%s-%s%s", base, time.Now().Format("20060102"), ext))

		f, err := os.OpenFile(dated, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("open jsonl: %w", err)
		}
		w.file = f
		w.buf = bufio.NewWriterSize(f, 4096)
		w.day = today
		// 进程重启后从文件尾部接续链
		if w.chain && w.lastHash == "" {
			w.lastHash = tailChainHash(dated)
		}
	}

	if w.chain {
		chained, next, cerr := chainLine(data, w.lastHash)
		if cerr != nil {
			return cerr
		}
		data, w.lastHash = chained, next
	}
	_, err := w.buf.Write(append(data, '\n'))
	if err != nil && w.file != nil {
		w.buf.Flush()
		w.file.Close()
		w.file = nil
		w.buf = nil
		w.day = 0
	}
	return err
}

func (w *jsonlWriter) sync() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf != nil {
		if err := w.buf.Flush(); err != nil {
			return err
		}
	}
	if w.file != nil {
		return w.file.Sync()
	}
	return nil
}

func (w *jsonlWriter) close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf != nil {
		if err := w.buf.Flush(); err != nil {
			return err
		}
	}
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		w.buf = nil
		return err
	}
	return nil
}

type Module struct {
	kc  kernel.KernelContext
	cfg *config.Config

	mu            sync.Mutex
	dashboardMu   sync.Mutex
	flushWG       sync.WaitGroup
	cleanupWG     sync.WaitGroup
	backupWG      sync.WaitGroup
	dataDir       string
	writers       map[string]*jsonlWriter
	flushTicker   *time.Ticker
	flushDone     chan struct{}
	cleanupDone   chan struct{}
	backupDone    chan struct{}
	bufSize       int
	retentionDays int
	history       *historicalstore.HistoricalStore

	enabled bool
	state   kernel.PluginState
}

func New(dataDir string) *Module {
	if dataDir == "" {
		dataDir = "data"
	}
	return &Module{
		dataDir:       dataDir,
		writers:       make(map[string]*jsonlWriter),
		bufSize:       64,
		enabled:       true,
		retentionDays: 90,
	}
}

func (m *Module) Info() kernel.PluginInfo {
	return kernel.PluginInfo{
		Name:        "persistence",
		Version:     "1.2.0",
		Description: "Persistence manager — JSONL-based 3-tier storage with daily rotation and batch flush",
		Author:      "ASSCOR Core Team",
	}
}

func (m *Module) Dependencies() []kernel.PluginDependency {
	// persistence 订阅 heartbeat 发布的 agent.registered/agent.timeout。
	return []kernel.PluginDependency{{Name: "heartbeat"}}
}

func (m *Module) Priority() int {
	return 3
}

func (m *Module) Init(ctx context.Context, kc kernel.KernelContext) error {
	m.kc = kc
	m.mu.Lock()
	m.state = kernel.PluginInitialized
	m.mu.Unlock()

	if impl, ok := kc.Container().ResolveNamed("config"); ok {
		if c, ok := impl.(*config.Config); ok {
			m.cfg = c
		}
	}
	if m.cfg == nil {
		m.cfg = config.Default()
	}

	if err := os.MkdirAll(m.dataDir, 0755); err != nil {
		return fmt.Errorf("persistence: create data dir: %w", err)
	}

	m.flushTicker = time.NewTicker(30 * time.Second)
	m.flushDone = make(chan struct{})
	m.cleanupDone = make(chan struct{})
	m.backupDone = make(chan struct{})
	m.history = historicalstore.NewHistoricalStore(m.dataDir)

	kc.Container().Bind((*kernel.PersistenceInterface)(nil), m)

	return nil
}

func (m *Module) Start(ctx context.Context) error {
	m.mu.Lock()
	m.state = kernel.PluginStarted
	m.mu.Unlock()

	m.kc.Bus().Subscribe(kernel.TopicAssessorResult, "persistence", m.onAssessmentResult)
	m.kc.Bus().Subscribe(kernel.TopicAgentRegistered, "persistence", m.onAgentRegistered)
	m.kc.Bus().Subscribe(kernel.TopicAgentTimeout, "persistence", m.onAgentTimeout)

	m.flushWG.Add(1)
	go func() { defer m.flushWG.Done(); m.flushLoop() }()
	m.cleanupWG.Add(1)
	go func() { defer m.cleanupWG.Done(); m.cleanupLoop() }()
	m.backupWG.Add(1)
	go func() { defer m.backupWG.Done(); m.backupLoop() }()
	logger.WithComponent("persistence").Info("started", "data_dir", m.dataDir)
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	m.state = kernel.PluginStopping

	// Stop accepting new assessments first, so no writer is reopened behind
	// the shutdown flush (audit U-09).
	if m.kc != nil && m.kc.Bus() != nil {
		m.kc.Bus().UnsubscribeAll("persistence")
	}

	// 1) Stop the flush loop and flush what it owns.
	m.mu.Lock()
	closeChannel := func(ch chan struct{}) {
		if ch != nil {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	}
	closeChannel(m.flushDone)
	m.mu.Unlock()
	waitLoop(&m.flushWG, "flushLoop", 30*time.Second)
	if m.flushTicker != nil {
		m.flushTicker.Stop()
	}

	// 2) Flush and close writers so the final snapshot copies complete files.
	m.flushAll()
	m.mu.Lock()
	for _, w := range m.writers {
		if err := w.close(); err != nil {
			logger.WithComponent("persistence").Error("close writer failed", "path", w.path, "error", err)
		}
	}
	m.writers = make(map[string]*jsonlWriter)
	m.mu.Unlock()

	// 3) Stop the maintenance loops. backupLoop writes the shutdown snapshot
	// and archive, so Stop must wait for it: returning early left a 0-byte
	// snapshot on every kernel restart (lab 2026-12-10).
	m.mu.Lock()
	closeChannel(m.cleanupDone)
	closeChannel(m.backupDone)
	m.mu.Unlock()
	waitLoop(&m.cleanupWG, "cleanupLoop", 30*time.Second)
	waitLoop(&m.backupWG, "backupLoop", 120*time.Second)

	m.state = kernel.PluginStopped
	logger.WithComponent("persistence").Info("stopped")
	return nil
}

// waitLoop blocks until a background loop exits, or logs and continues on a
// timeout so a stuck disk cannot hang kernel shutdown forever (audit U-09).
func waitLoop(wg *sync.WaitGroup, name string, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		logger.WithComponent("persistence").Warn("background loop did not exit before timeout; shutdown continues",
			"loop", name, "timeout", timeout)
	}
}

func (m *Module) State() kernel.PluginState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Module) HealthCheck(ctx context.Context) error {
	m.mu.Lock()
	state := m.state
	m.mu.Unlock()
	if state != kernel.PluginStarted {
		return fmt.Errorf("persistence not started (state=%s)", state)
	}
	info, err := os.Stat(m.dataDir)
	if err != nil {
		return fmt.Errorf("persistence data dir inaccessible: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("persistence data path is not a directory: %s", m.dataDir)
	}
	return nil
}

func (m *Module) Append(dataset string, record interface{}) error {
	if !m.enabled {
		return nil
	}
	if err := validateDatasetName(dataset); err != nil {
		return err
	}

	if m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "persistence.pre_append", map[string]interface{}{
			"dataset": dataset,
		})
	}

	data, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("persistence marshal: %w", err)
	}

	writer := m.getOrCreateWriter(dataset)
	if err := writer.write(data); err != nil {
		return err
	}

	if m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "persistence.post_append", map[string]interface{}{
			"dataset": dataset,
		})
	}
	return nil
}

// AppendDurable appends a record and flushes + fsyncs the dataset before
// returning. Append alone only writes into the 30-second buffer, so "Append
// returned nil" does not mean the record survives a crash (audit U-11).
// Critical records (assessment results, audit entries) use this path.
func (m *Module) AppendDurable(dataset string, record interface{}) error {
	if err := m.Append(dataset, record); err != nil {
		return err
	}
	m.mu.Lock()
	w := m.writers[dataset]
	m.mu.Unlock()
	if w == nil {
		return nil
	}
	if err := w.sync(); err != nil {
		return fmt.Errorf("persistence durable append: %w", err)
	}
	return nil
}

// datasetNameRe accepts only the names the persistence layer writes
// (assessments, audit, commands, agents, cve_cache, ...). Anything else could
// escape dataDir through filepath.Join (audit U-13: dataset path traversal).
var datasetNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

func validateDatasetName(dataset string) error {
	if !datasetNameRe.MatchString(dataset) {
		return fmt.Errorf("persistence: invalid dataset name %q (want [a-z][a-z0-9_-]*)", dataset)
	}
	return nil
}

func (m *Module) AppendBatch(dataset string, records []interface{}) error {
	for _, rec := range records {
		if err := m.Append(dataset, rec); err != nil {
			return err
		}
	}
	return nil
}

func (m *Module) WriteAudit(entry kernel.AuditEntry) error {
	// Audit entries are the compliance trail: make them durable before the
	// caller moves on (audit U-11).
	return m.AppendDurable("audit", entry)
}

func (m *Module) WriteCommand(record kernel.CommandRecord) error {
	return m.Append("commands", record)
}

func (m *Module) WriteAssessment(record kernel.AssessmentRecord) error {
	if m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "archive.pre_write", map[string]interface{}{
			"dataset": "assessments",
			"host_id": record.HostID,
			"score":   record.FinalScore,
			"checks":  len(record.Checks),
		})
	}
	err := m.AppendDurable("assessments", record)
	if err == nil && m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "archive.post_write", map[string]interface{}{
			"dataset": "assessments",
			"host_id": record.HostID,
			"score":   record.FinalScore,
		})
		m.kc.Extensions().Execute(m.kc.Context(), "persistence.record_written", map[string]interface{}{
			"dataset": "assessments",
			"host_id": record.HostID,
			"score":   record.FinalScore,
			"checks":  len(record.Checks),
		})
	}
	return err
}

func (m *Module) WriteDashboardReport(report *kernel.DashboardReport) error {
	data, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("dashboard marshal: %w", err)
	}
	// Sign the canonical document before it lands on disk (audit I-1). The
	// signature is computed over the JSON with the member removed, so it stays
	// valid after the signature itself is written back in.
	if sig := integrity.GetSigner().SignJSON(data); sig != "" {
		report.Signature = sig
		if signed, err := json.Marshal(report); err == nil {
			data = signed
		} else {
			return fmt.Errorf("dashboard re-marshal: %w", err)
		}
	}

	path := filepath.Join(m.dataDir, "latest-assessment.json")
	// 固定的 "<path>.tmp" 会让并发写互相踩：一个 rename 把临时文件消费掉后，
	// 另一个 rename 报 ENOENT（Lab 2026-12-10 观察到 "dashboard rename: ...
	// no such file or directory" 每 ~35 分钟一次；Windows 上表现为共享冲突）。
	// 每次写用独立临时文件，再原子 rename 覆盖；rename 在 Windows 上并发替换
	// 同一目标仍会失败，故用 dashboardMu 串行化整个「写 + 替换」。
	m.dashboardMu.Lock()
	defer m.dashboardMu.Unlock()
	tmpFile, err := os.CreateTemp(m.dataDir, ".latest-assessment-*.tmp")
	if err != nil {
		return fmt.Errorf("dashboard write tmp: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		os.Remove(tmpPath)
		return fmt.Errorf("dashboard write tmp: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("dashboard write tmp: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("dashboard rename: %w", err)
	}
	if m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "persistence.dashboard_written", map[string]interface{}{
			"path":    path,
			"host_id": report.HostID,
		})
	}
	return nil
}

func (m *Module) WriteCVECache(record kernel.CVECacheRecord) error {
	return m.Append("cve_cache", record)
}

func (m *Module) getOrCreateWriter(dataset string) *jsonlWriter {
	m.mu.Lock()
	defer m.mu.Unlock()

	if w, ok := m.writers[dataset]; ok {
		return w
	}

	filePath := filepath.Join(m.dataDir, dataset+".jsonl")
	w := &jsonlWriter{path: filePath, chain: chainEnabled()}
	m.writers[dataset] = w
	return w
}

func (m *Module) flushAll() {
	m.mu.Lock()
	writers := make([]*jsonlWriter, 0, len(m.writers))
	for _, w := range m.writers {
		writers = append(writers, w)
	}
	m.mu.Unlock()

	for _, w := range writers {
		if err := w.sync(); err != nil {
			logger.WithComponent("persistence").Error("flush failed", "path", w.path, "error", err)
		}
	}
}

func (m *Module) flushLoop() {
	defer func() {
		if r := recover(); r != nil {
			logger.WithComponent("persistence").Error("flushLoop panic recovered", "panic", r)
		}
	}()

	for {
		select {
		case <-m.flushTicker.C:
			m.flushAll()
		case <-m.flushDone:
			m.flushAll()
			return
		}
	}
}

func (m *Module) RotateAll() {
	m.mu.Lock()
	for _, w := range m.writers {
		if err := w.close(); err != nil {
			logger.WithComponent("persistence").Error("rotate close writer failed", "path", w.path, "error", err)
		}
	}
	m.mu.Unlock()
}

func (m *Module) cleanupLoop() {
	defer func() {
		if r := recover(); r != nil {
			logger.WithComponent("persistence").Error("cleanupLoop panic recovered", "panic", r)
		}
	}()

	cleanupTicker := time.NewTicker(24 * time.Hour)
	defer cleanupTicker.Stop()

	m.cleanupOldLogs()

	for {
		select {
		case <-cleanupTicker.C:
			m.cleanupOldLogs()
		case <-m.cleanupDone:
			return
		}
	}
}

func (m *Module) cleanupOldLogs() {
	cutoff := time.Now().AddDate(0, 0, -m.retentionDays)
	entries, err := os.ReadDir(m.dataDir)
	if err != nil {
		logger.WithComponent("persistence").Error("failed to read data dir for cleanup", "error", err)
		return
	}

	var removed int
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			path := filepath.Join(m.dataDir, entry.Name())
			if err := os.Remove(path); err != nil {
				logger.WithComponent("persistence").Warn("failed to remove old log", "path", path, "error", err)
			} else {
				removed++
			}
		}
	}
	if removed > 0 {
		logger.WithComponent("persistence").Info("cleaned up old logs",
			"removed", removed, "retention_days", m.retentionDays)
	}
}

func (m *Module) backupLoop() {
	defer func() {
		if r := recover(); r != nil {
			logger.WithComponent("persistence").Error("backupLoop panic recovered", "panic", r)
		}
	}()

	snapshotTicker := time.NewTicker(1 * time.Hour)
	archiveTicker := time.NewTicker(24 * time.Hour)
	defer snapshotTicker.Stop()
	defer archiveTicker.Stop()

	for {
		select {
		case <-snapshotTicker.C:
			m.createHourlySnapshot()
		case <-archiveTicker.C:
			m.createDailyArchive()
		case <-m.backupDone:
			m.createHourlySnapshot()
			m.createDailyArchive()
			return
		}
	}
}

func (m *Module) createHourlySnapshot() {
	// Flush buffered records first: a snapshot that silently omits the last
	// buffer window is not a recovery point (audit U-10).
	m.flushAll()

	snapshotDir := filepath.Join(m.dataDir, "snapshots")
	if err := os.MkdirAll(snapshotDir, 0755); err != nil {
		logger.WithComponent("persistence").Error("failed to create snapshot dir", "error", err)
		return
	}

	startedAt := time.Now()
	timestamp := time.Now().Format("20060102-150405")
	snapshotName := fmt.Sprintf("snapshot-%s.jsonl", timestamp)
	snapshotPath := filepath.Join(snapshotDir, snapshotName)

	m.mu.Lock()
	defer m.mu.Unlock()

	var files []snapshotFileMeta
	snapshotFile, err := os.Create(snapshotPath)
	if err != nil {
		logger.WithComponent("persistence").Error("failed to create snapshot file", "error", err)
		return
	}
	defer snapshotFile.Close()

	entries, err := os.ReadDir(m.dataDir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		src := filepath.Join(m.dataDir, entry.Name())
		f, err := os.Open(src)
		if err != nil {
			continue
		}
		cw := &countingWriter{w: snapshotFile}
		_, err = io.Copy(cw, f)
		f.Close()
		if err != nil {
			logger.WithComponent("persistence").Warn("snapshot copy error", "path", src, "error", err)
		} else {
			files = append(files, snapshotFileMeta{
				Name:      entry.Name(),
				FirstLine: 1,
				LastLine:  cw.lines,
				Bytes:     cw.bytes,
			})
		}
	}

	var totalLines int64
	for _, f := range files {
		totalLines += f.LastLine
	}
	meta := snapshotMeta{
		Snapshot:   snapshotName,
		StartedAt:  startedAt,
		FinishedAt: time.Now(),
		Entries:    len(files),
		TotalLines: totalLines,
		Files:      files,
	}
	if data, err := json.MarshalIndent(meta, "", "  "); err == nil {
		if err := os.WriteFile(snapshotPath+".meta.json", data, 0o600); err != nil {
			logger.WithComponent("persistence").Warn("snapshot metadata write failed", "path", snapshotPath, "error", err)
		}
	}

	logger.WithComponent("persistence").Info("hourly snapshot created",
		"path", snapshotPath, "entries", len(files), "total_lines", totalLines)

	if m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "archive.rotation", map[string]interface{}{
			"type":    "snapshot",
			"path":    snapshotPath,
			"entries": len(files),
		})
	}

	m.pruneSnapshots(snapshotDir, snapshotMaxKeep, snapshotMaxBytes)
	m.warnIfDiskLow(snapshotDir)
}

// snapshotMeta is written next to every snapshot as
// "<snapshot>.jsonl.meta.json". It records what the snapshot actually covers
// (per-file line ranges and sizes) plus its copy window, so a restore can
// verify counts instead of trusting an opaque tarball (audit U-10).
type snapshotMeta struct {
	Snapshot   string             `json:"snapshot"`
	StartedAt  time.Time          `json:"started_at"`
	FinishedAt time.Time          `json:"finished_at"`
	Entries    int                `json:"entries"`
	TotalLines int64              `json:"total_lines"`
	Files      []snapshotFileMeta `json:"files"`
}

type snapshotFileMeta struct {
	Name      string `json:"name"`
	FirstLine int64  `json:"first_line"`
	LastLine  int64  `json:"last_line"`
	Bytes     int64  `json:"bytes"`
}

// countingWriter counts bytes and newline-terminated records while copying.
type countingWriter struct {
	w     io.Writer
	bytes int64
	lines int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.bytes += int64(n)
	for _, b := range p[:n] {
		if b == '\n' {
			c.lines++
		}
	}
	return n, err
}

// Snapshot retention: a count cap alone is size-blind. The 2026-12-10 lab
// incident filled a 20 GB disk with 24 x ~550 MB snapshots, after which
// assessment writes failed (audit U-61). Keep both a count and a byte cap.
const (
	snapshotMaxKeep  = 24
	snapshotMaxBytes = int64(4 << 30) // 4 GiB
	// diskLowWatermark is the free-space floor that triggers a loud warning:
	// once the disk is full, persistence writes fail and only the log shows it.
	diskLowWatermark = uint64(512 << 20) // 512 MiB
)

// pruneSnapshots deletes the oldest snapshots until the directory satisfies
// maxKeep (0/negative = no count limit) and maxBytes (<=0 = no size limit),
// always keeping the newest one.
func (m *Module) pruneSnapshots(dir string, maxKeep int, maxBytes int64) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}

	type snapshotFile struct {
		name string
		size int64
	}
	files := make([]snapshotFile, 0, len(entries))
	var total int64
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "snapshot-") || !strings.HasSuffix(name, ".jsonl") {
			continue // metadata is removed with its snapshot below
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		size := info.Size()
		if mi, err := os.Stat(filepath.Join(dir, name+".meta.json")); err == nil {
			size += mi.Size() // cap counts metadata too
		}
		files = append(files, snapshotFile{name: name, size: size})
		total += size
	}

	for i := 0; i < len(files); i++ {
		remaining := len(files) - i
		countOK := maxKeep <= 0 || remaining <= maxKeep
		sizeOK := maxBytes <= 0 || total <= maxBytes
		if countOK && sizeOK {
			return
		}
		if remaining == 1 {
			return // never delete the newest snapshot
		}
		path := filepath.Join(dir, files[i].name)
		if err := os.Remove(path); err != nil {
			logger.WithComponent("persistence").Warn("failed to rotate old snapshot", "path", path, "error", err)
			continue
		}
		os.Remove(path + ".meta.json")
		total -= files[i].size
	}
}

// warnIfDiskLow logs a loud warning when the volume holding dir is nearly
// full. diskFreeBytes reports ok=false on platforms without a statfs shim.
func (m *Module) warnIfDiskLow(dir string) {
	free, ok := diskFreeBytes(dir)
	if !ok {
		return
	}
	if free < diskLowWatermark {
		logger.WithComponent("persistence").Warn("low disk space — assessment persistence may fail",
			"dir", dir, "free_bytes", free, "floor_bytes", diskLowWatermark)
	}
}

func (m *Module) createDailyArchive() {
	// Flush first for the same reason as the snapshot (audit U-10).
	m.flushAll()

	archiveDir := filepath.Join(m.dataDir, "archives")
	if err := os.MkdirAll(archiveDir, 0755); err != nil {
		logger.WithComponent("persistence").Error("failed to create archive dir", "error", err)
		return
	}

	timestamp := time.Now().Format("20060102")
	archiveName := fmt.Sprintf("asscor-data-%s.tar.gz", timestamp)
	archivePath := filepath.Join(archiveDir, archiveName)

	f, err := os.Create(archivePath)
	if err != nil {
		logger.WithComponent("persistence").Error("failed to create archive file", "error", err)
		return
	}
	defer f.Close()

	gzw := gzip.NewWriter(f)
	defer gzw.Close()
	tw := tar.NewWriter(gzw)
	defer tw.Close()

	entries, err := os.ReadDir(m.dataDir)
	if err != nil {
		return
	}

	var archived int
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		src := filepath.Join(m.dataDir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			continue
		}
		header.Name = entry.Name()
		if err := tw.WriteHeader(header); err != nil {
			continue
		}

		srcFile, err := os.Open(src)
		if err != nil {
			continue
		}
		if _, err := io.Copy(tw, srcFile); err != nil {
			logger.WithComponent("persistence").Warn("archive copy error", "path", src, "error", err)
		}
		srcFile.Close()
		archived++
	}

	logger.WithComponent("persistence").Info("daily archive created",
		"path", archivePath, "files", archived)

	if m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "archive.rotation", map[string]interface{}{
			"type":  "daily_archive",
			"path":  archivePath,
			"files": archived,
		})
	}

	m.pruneArchives(archiveDir, 90)
}

func (m *Module) pruneArchives(dir string, maxDays int) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -maxDays)
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			os.Remove(path)
			logger.WithComponent("persistence").Info("pruned old archive", "path", path)
		}
	}
}

func (m *Module) DataDir() string {
	return m.dataDir
}

func (m *Module) ComputeTrends(days int) ([]kernel.HostTrend, error) {
	return m.history.ComputeTrends(days)
}

func (m *Module) ComputeRiskLevels(days int) (map[string]float64, error) {
	return m.history.ComputeRiskLevels(days)
}

func (m *Module) onAssessmentResult(ctx context.Context, msg kernel.Message) error {
	payload := msg.Payload
	logger.WithComponent("persistence").Debug("received assessor.result event", "type", fmt.Sprintf("%T", payload))

	if ar, ok := payload.(*model.AssessmentResult); ok {
		logger.WithComponent("persistence").Info("processing assessment",
			"host_id", ar.HostID, "score", ar.FinalScore, "acceptable", ar.Acceptable, "checks", len(ar.Checks))

		checkDetails := make([]kernel.CheckDetail, 0, len(ar.Checks))
		for _, c := range ar.Checks {
			checkDetails = append(checkDetails, kernel.CheckDetail{
				CheckID:       c.CheckID,
				Domain:        c.Domain,
				Name:          c.Name,
				Passed:        c.Passed,
				Delta:         c.Delta,
				Detail:        c.Detail,
				ComplianceRef: c.ComplianceRef,
			})
		}

		rec := kernel.AssessmentRecord{
			Timestamp:         time.Now(),
			HostID:            ar.HostID,
			Hostname:          ar.Hostname,
			FinalScore:        ar.FinalScore,
			Threshold:         ar.Threshold,
			Acceptable:        ar.Acceptable,
			AttackSurface:     ar.DomainScores.AttackSurface,
			BusinessCont:      ar.DomainScores.BusinessContinuity,
			OperationTrust:    ar.DomainScores.OperationTrust,
			Resilience:        ar.DomainScores.Resilience,
			KernelSecurity:    ar.DomainScores.KernelSecurity,
			ExtraScores:       ar.DomainScores.Extra,
			TwoFactorFail:     ar.EdgeFactors.TwoFactorFailure,
			SYNCookieDis:      ar.EdgeFactors.SYNCookieDisabled,
			SELinuxDis:        ar.EdgeFactors.SELinuxDisabled,
			AppArmorDis:       ar.EdgeFactors.AppArmorDisabled,
			NoSIEM:            ar.EdgeFactors.NoSIEM,
			NoIDS:             ar.EdgeFactors.NoIDS,
			ThreatCoeff:       ar.ThreatCoeff,
			SPCScore:          ar.SPCScore,
			PrismResultFields: kernel.PrismFieldsFromResult(ar),
			CheckCount:        len(ar.Checks),
			Checks:            checkDetails,
			// 观测链（spec §5.1）：与六个权重同源，直接透出 —— 采集器与离线重算要用它
			// 复现"引擎这次到底用了哪些因子、各自被哪个检查触发、可信度多少"。
			EdgeFactorChain: ar.EdgeFactorChain,
		}

		for _, c := range ar.Checks {
			if !c.Passed {
				rec.FailedCount++
			}
		}

		if len(ar.SPCCVEs) > 0 {
			rec.SPCCVEs = ar.SPCCVEs
		}
		if len(ar.DomainWeightShift) > 0 {
			rec.DomainWeightShift = ar.DomainWeightShift
		}
		if len(ar.ATTACKCoverage) > 0 {
			rec.ATTACKCoverage = ar.ATTACKCoverage
		}
		if ar.ATTACKKillChain != nil {
			rec.ATTACKKillChain = ar.ATTACKKillChain
		}
		if len(ar.ATTACKAPTMatches) > 0 {
			rec.ATTACKAPTMatches = ar.ATTACKAPTMatches
		}
		if ar.ATTACKPredictedRisk != nil {
			rec.ATTACKPredictedRisk = ar.ATTACKPredictedRisk
		}
		if len(ar.ATTACKFailedTechs) > 0 {
			rec.ATTACKFailedTechs = ar.ATTACKFailedTechs
		}

		if err := m.WriteAssessment(rec); err != nil {
			logger.WithComponent("persistence").Error("write assessment failed", "host_id", ar.HostID, "error", err)
		} else {
			logger.WithComponent("persistence").Info("assessment written", "host_id", ar.HostID, "score", ar.FinalScore)
		}

		passedCount := rec.CheckCount - rec.FailedCount
		domainScores := ar.DomainScores.GetAllDomainScores()
		domainWeights := map[string]float64{
			"attack_surface":      m.cfg.Weights.AttackSurface,
			"business_continuity": m.cfg.Weights.BusinessContinuity,
			"operation_trust":     m.cfg.Weights.OperationTrust,
			"resilience":          m.cfg.Weights.Resilience,
		}
		for k, v := range m.cfg.ExtensionWeights {
			domainWeights[k] = v
		}
		edgeFactors := map[string]float64{
			"two_factor_failure":  ar.EdgeFactors.TwoFactorFailure,
			"syn_cookie_disabled": ar.EdgeFactors.SYNCookieDisabled,
			"selinux_disabled":    ar.EdgeFactors.SELinuxDisabled,
			"apparmor_disabled":   ar.EdgeFactors.AppArmorDisabled,
			"no_siem":             ar.EdgeFactors.NoSIEM,
			"no_ids":              ar.EdgeFactors.NoIDS,
		}

		report := &kernel.DashboardReport{
			SchemaVersion:       "1.0",
			GeneratedAt:         time.Now(),
			HostID:              ar.HostID,
			Hostname:            ar.Hostname,
			Framework:           "ASSCOR",
			SSAMVersion:         version.SSAMVersion,
			FinalScore:          ar.FinalScore,
			Threshold:           ar.Threshold,
			Acceptable:          ar.Acceptable,
			DomainScores:        domainScores,
			DomainWeights:       domainWeights,
			EdgeFactors:         edgeFactors,
			ThreatCoeff:         ar.ThreatCoeff,
			SPCScore:            ar.SPCScore,
			PrismResultFields:   kernel.PrismFieldsFromResult(ar),
			Checks:              checkDetails,
			ComplianceFramework: m.cfg.ComplianceFramework,
		}
		report.Summary.TotalChecks = rec.CheckCount
		report.Summary.PassedChecks = passedCount
		report.Summary.FailedChecks = rec.FailedCount

		if len(ar.SPCCVEs) > 0 {
			report.SPCCVEs = ar.SPCCVEs
		}
		if len(ar.DomainWeightShift) > 0 {
			report.DomainWeightShift = ar.DomainWeightShift
		}
		if len(ar.ATTACKCoverage) > 0 {
			report.ATTACKCoverage = ar.ATTACKCoverage
		}
		if ar.ATTACKKillChain != nil {
			report.ATTACKKillChain = ar.ATTACKKillChain
		}
		if len(ar.ATTACKAPTMatches) > 0 {
			report.ATTACKAPTMatches = ar.ATTACKAPTMatches
		}
		if ar.ATTACKPredictedRisk != nil {
			report.ATTACKPredictedRisk = ar.ATTACKPredictedRisk
		}
		if len(ar.ATTACKFailedTechs) > 0 {
			report.ATTACKFailedTechs = ar.ATTACKFailedTechs
		}

		if err := m.WriteDashboardReport(report); err != nil {
			logger.WithComponent("persistence").Error("write dashboard report error", "error", err)
		}
		return nil
	}

	if v, ok := payload.(map[string]interface{}); ok {
		hostID, _ := v["HostID"].(string)
		finalScore, _ := v["FinalScore"].(float64)
		acceptable, _ := v["Acceptable"].(bool)

		if hostID == "" && finalScore == 0 {
			logger.WithComponent("persistence").Warn("dashboard record missing host/score, skipping")
			return nil
		}

		rec := kernel.AssessmentRecord{
			Timestamp:  time.Now(),
			HostID:     hostID,
			FinalScore: finalScore,
			Acceptable: acceptable,
		}

		if ds, ok2 := v["DomainScores"].(map[string]interface{}); ok2 {
			rec.AttackSurface, _ = ds["attack_surface"].(float64)
			rec.BusinessCont, _ = ds["business_continuity"].(float64)
			rec.OperationTrust, _ = ds["operation_trust"].(float64)
			rec.Resilience, _ = ds["resilience"].(float64)
		}

		if spc, ok2 := v["SPCScore"].(float64); ok2 {
			rec.SPCScore = spc
		}

		rec.ThreatCoeff = 1.0
		if tc, ok2 := v["ThreatCoeff"].(float64); ok2 {
			rec.ThreatCoeff = tc
		}

		if checks, ok2 := v["Checks"].([]interface{}); ok2 {
			rec.CheckCount = len(checks)
			for _, c := range checks {
				if cm, ok3 := c.(map[string]interface{}); ok3 {
					if passed, _ := cm["passed"].(bool); !passed {
						rec.FailedCount++
					}
				}
			}
		}

		m.WriteAssessment(rec)
	}
	return nil
}

func (m *Module) onAgentRegistered(ctx context.Context, msg kernel.Message) error {
	if hostID, ok := msg.Payload.(string); ok {
		hb, _ := m.kc.GetPlugin("heartbeat")
		if hb == nil {
			return nil
		}
		var record *kernel.AgentRegistrationRecord
		if mi, ok2 := hb.(kernel.HeartbeatInterface); ok2 {
			agent := mi.GetAgent(hostID)
			if agent != nil {
				record = &kernel.AgentRegistrationRecord{
					Timestamp: time.Now(),
					HostID:    agent.HostID,
					Hostname:  agent.Hostname,
					Version:   agent.Version,
					Event:     "registered",
				}
			}
		}
		if record != nil {
			m.Append("agents", record)
		}
	}
	return nil
}

func (m *Module) onAgentTimeout(ctx context.Context, msg kernel.Message) error {
	if hostID, ok := msg.Payload.(string); ok {
		record := &kernel.AgentRegistrationRecord{
			Timestamp: time.Now(),
			HostID:    hostID,
			Event:     "timeout",
		}
		m.Append("agents", record)
	}
	return nil
}
