// Command asscor-restore restores a persistence snapshot into a data
// directory, using the <snapshot>.jsonl.meta.json sidecar written by the
// persistence module (audit U-10) to split the concatenated snapshot back into
// per-dataset JSONL files and verify every record count (audit U-12).
//
// Usage:
//
//	asscor-restore -snapshot <snapshot.jsonl> [-meta <meta.json>] -out <dir>
//	asscor-restore -snapshot <snapshot.jsonl>            # verify only
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// snapshotMeta mirrors persistence.snapshotMeta (kept local so the tool
// imports only the standard library).
type snapshotMeta struct {
	Snapshot   string             `json:"snapshot"`
	StartedAt  string             `json:"started_at"`
	FinishedAt string             `json:"finished_at"`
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

type options struct {
	snapshot string
	meta     string
	out      string
	force    bool
	noJSON   bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("asscor-restore", flag.ContinueOnError)
	var opt options
	fs.StringVar(&opt.snapshot, "snapshot", "", "snapshot .jsonl to restore (required)")
	fs.StringVar(&opt.meta, "meta", "", "snapshot metadata (default: <snapshot>.meta.json)")
	fs.StringVar(&opt.out, "out", "", "target directory (omit for verify-only)")
	fs.BoolVar(&opt.force, "force", false, "overwrite existing files in -out")
	fs.BoolVar(&opt.noJSON, "no-json-check", false, "skip per-record JSON validation")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "用法: asscor-restore -snapshot FILE [-meta FILE] [-out DIR] [-force] [-no-json-check]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if opt.snapshot == "" {
		fs.Usage()
		return 2
	}
	if opt.meta == "" {
		opt.meta = opt.snapshot + ".meta.json"
	}

	metaRaw, err := os.ReadFile(opt.meta)
	if err != nil {
		fmt.Fprintf(os.Stderr, "asscor-restore: 读元数据 %s: %v\n", opt.meta, err)
		return 1
	}
	var meta snapshotMeta
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		fmt.Fprintf(os.Stderr, "asscor-restore: 解析元数据: %v\n", err)
		return 1
	}
	if len(meta.Files) == 0 {
		fmt.Fprintln(os.Stderr, "asscor-restore: 元数据没有 files 段（不是 persistence 快照？）")
		return 1
	}

	snapshot, err := os.Open(opt.snapshot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "asscor-restore: 打开快照: %v\n", err)
		return 1
	}
	defer snapshot.Close()
	info, err := snapshot.Stat()
	if err != nil {
		fmt.Fprintf(os.Stderr, "asscor-restore: 快照 stat: %v\n", err)
		return 1
	}
	var declared int64
	for _, f := range meta.Files {
		declared += f.Bytes
	}
	if declared != info.Size() {
		fmt.Fprintf(os.Stderr, "asscor-restore: 快照大小 %d 与元数据合计 %d 不一致（快照被截断或元数据不匹配）\n",
			info.Size(), declared)
		return 1
	}

	if opt.out != "" {
		if err := os.MkdirAll(opt.out, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "asscor-restore: 创建输出目录: %v\n", err)
			return 1
		}
	}

	var restoredLines int64
	for _, f := range meta.Files {
		name := filepath.Base(f.Name)
		if name == "" || name == "." || name == ".." || name != f.Name {
			fmt.Fprintf(os.Stderr, "asscor-restore: 元数据里的文件名不安全: %q\n", f.Name)
			return 1
		}
		lines, err := restoreOne(snapshot, f, opt)
		if err != nil {
			fmt.Fprintf(os.Stderr, "asscor-restore: %s: %v\n", name, err)
			return 1
		}
		restoredLines += lines
	}
	if restoredLines != meta.TotalLines {
		fmt.Fprintf(os.Stderr, "asscor-restore: 恢复行数 %d 与元数据 total_lines %d 不一致\n",
			restoredLines, meta.TotalLines)
		return 1
	}

	target := opt.out
	if target == "" {
		target = "(verify only)"
	}
	fmt.Printf("RESTORE_OK snapshot=%s files=%d lines=%d bytes=%d target=%s\n",
		meta.Snapshot, len(meta.Files), restoredLines, declared, target)
	return 0
}

// restoreOne copies exactly f.Bytes from the concatenated snapshot into
// <out>/<f.Name>, counting newline-terminated records and (optionally)
// validating each record as JSON.
func restoreOne(snapshot *os.File, f snapshotFileMeta, opt options) (int64, error) {
	if f.Bytes <= 0 {
		return 0, fmt.Errorf("元数据显示 0 字节")
	}
	var dst *os.File
	if opt.out != "" {
		path := filepath.Join(opt.out, f.Name)
		if !opt.force {
			if _, err := os.Stat(path); err == nil {
				return 0, fmt.Errorf("%s 已存在（用 -force 覆盖）", path)
			}
		}
		var err error
		dst, err = os.Create(path)
		if err != nil {
			return 0, fmt.Errorf("创建 %s: %w", path, err)
		}
		defer dst.Close()
	}

	limit := io.LimitReader(snapshot, f.Bytes)
	reader := bufio.NewReaderSize(limit, 64*1024)
	var lines int64
	var consumed int64
	for {
		line, err := reader.ReadBytes('\n')
		consumed += int64(len(line))
		if len(line) > 0 {
			if line[len(line)-1] != '\n' {
				return lines, fmt.Errorf("第 %d 条记录没有换行结尾（快照损坏）", lines+1)
			}
			record := line[:len(line)-1]
			if !opt.noJSON && !json.Valid(record) {
				return lines, fmt.Errorf("第 %d 条记录不是合法 JSON", lines+1)
			}
			lines++
			if dst != nil {
				if _, werr := dst.Write(line); werr != nil {
					return lines, fmt.Errorf("写入失败: %w", werr)
				}
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return lines, fmt.Errorf("读取快照: %w", err)
		}
	}
	if consumed != f.Bytes {
		return lines, fmt.Errorf("读取 %d 字节，元数据声明 %d", consumed, f.Bytes)
	}
	if f.FirstLine != 1 {
		return lines, fmt.Errorf("元数据 first_line=%d，本工具只支持从 1 开始的完整副本", f.FirstLine)
	}
	if lines != f.LastLine {
		return lines, fmt.Errorf("记录数 %d 与元数据 last_line %d 不一致", lines, f.LastLine)
	}
	return lines, nil
}
