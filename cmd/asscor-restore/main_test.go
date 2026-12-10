package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// writeSnapshot builds a snapshot + meta.json the same way persistence does:
// dataset files concatenated in name order, each record newline-terminated.
func writeSnapshot(t *testing.T, dir string, files map[string][]string) (snapPath, metaPath string) {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	var metas []snapshotFileMeta
	var totalLines int64
	for _, name := range names {
		var seg bytes.Buffer
		for _, line := range files[name] {
			seg.WriteString(line)
			seg.WriteByte('\n')
		}
		buf.Write(seg.Bytes())
		metas = append(metas, snapshotFileMeta{
			Name:      name,
			FirstLine: 1,
			LastLine:  int64(len(files[name])),
			Bytes:     int64(seg.Len()),
		})
		totalLines += int64(len(files[name]))
	}

	snapPath = filepath.Join(dir, "snapshot-test.jsonl")
	if err := os.WriteFile(snapPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := snapshotMeta{
		Snapshot:   "snapshot-test.jsonl",
		Entries:    len(metas),
		TotalLines: totalLines,
		Files:      metas,
	}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	metaPath = snapPath + ".meta.json"
	if err := os.WriteFile(metaPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return snapPath, metaPath
}

func countLines(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return bytes.Count(data, []byte{'\n'})
}

// TestRestoreRoundTrip is the U-12 core: a snapshot splits back into the exact
// per-dataset files recorded in metadata, with matching record counts.
func TestRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	snap, meta := writeSnapshot(t, dir, map[string][]string{
		"assessments-20261210.jsonl": {`{"host_id":"a"}`, `{"host_id":"b"}`},
		"agents-20261210.jsonl":      {`{"host_id":"a","event":"registered"}`},
	})
	out := filepath.Join(dir, "restored")

	if rc := run([]string{"-snapshot", snap, "-meta", meta, "-out", out}); rc != 0 {
		t.Fatalf("run rc = %d, want 0", rc)
	}
	for name, want := range map[string]int{
		"assessments-20261210.jsonl": 2,
		"agents-20261210.jsonl":      1,
	} {
		got := countLines(t, filepath.Join(out, name))
		if got != want {
			t.Errorf("%s lines = %d, want %d", name, got, want)
		}
	}
}

// TestRestoreVerifyOnly does not write anything.
func TestRestoreVerifyOnly(t *testing.T) {
	dir := t.TempDir()
	snap, meta := writeSnapshot(t, dir, map[string][]string{
		"assessments-20261210.jsonl": {`{"host_id":"a"}`},
	})
	if rc := run([]string{"-snapshot", snap, "-meta", meta}); rc != 0 {
		t.Fatalf("verify-only rc = %d, want 0", rc)
	}
	if _, err := os.Stat(filepath.Join(dir, "assessments-20261210.jsonl")); err == nil {
		t.Fatal("verify-only must not write dataset files")
	}
}

// TestRestoreRejectsTruncatedSnapshot: the byte total in metadata must match
// the snapshot size.
func TestRestoreRejectsTruncatedSnapshot(t *testing.T) {
	dir := t.TempDir()
	snap, meta := writeSnapshot(t, dir, map[string][]string{
		"assessments-20261210.jsonl": {`{"host_id":"a"}`, `{"host_id":"b"}`},
	})
	data, err := os.ReadFile(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snap, data[:len(data)-3], 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"-snapshot", snap, "-meta", meta}); rc == 0 {
		t.Fatal("truncated snapshot must be rejected")
	}
}

// TestRestoreRejectsRecordCountMismatch: a tampered record count fails the
// restore instead of silently producing a short file.
func TestRestoreRejectsRecordCountMismatch(t *testing.T) {
	dir := t.TempDir()
	snap, metaPath := writeSnapshot(t, dir, map[string][]string{
		"assessments-20261210.jsonl": {`{"host_id":"a"}`},
	})
	raw, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatal(err)
	}
	var meta snapshotMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	meta.Files[0].LastLine = 5
	meta.TotalLines = 5
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"-snapshot", snap, "-meta", metaPath, "-out", filepath.Join(dir, "out")}); rc == 0 {
		t.Fatal("record-count mismatch must fail the restore")
	}
}

// TestRestoreRefusesExistingFile: restoring over an existing dataset needs
// -force, so a drill never clobbers live data accidentally.
func TestRestoreRefusesExistingFile(t *testing.T) {
	dir := t.TempDir()
	snap, meta := writeSnapshot(t, dir, map[string][]string{
		"assessments-20261210.jsonl": {`{"host_id":"a"}`},
	})
	out := filepath.Join(dir, "restored")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "assessments-20261210.jsonl"), []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"-snapshot", snap, "-meta", meta, "-out", out}); rc == 0 {
		t.Fatal("existing file must not be overwritten without -force")
	}
	if rc := run([]string{"-snapshot", snap, "-meta", meta, "-out", out, "-force"}); rc != 0 {
		t.Fatalf("-force rc = %d, want 0", rc)
	}
	if got := countLines(t, filepath.Join(out, "assessments-20261210.jsonl")); got != 1 {
		t.Errorf("restored lines = %d, want 1", got)
	}
}
