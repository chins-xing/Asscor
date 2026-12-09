//go:build engine && oscal

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/chins-xing/asscor/internal/kernel"
	"github.com/chins-xing/asscor/internal/model"
	"github.com/chins-xing/asscor/internal/oscal"
)

// runExport implements `asscor export oscal`: it renders a persisted
// assessment as a NIST OSCAL assessment-results document (JSON or XML). This is
// the only caller of internal/oscal, so without it the package compiles and is
// tested but no operator can reach it (audit U-53).
//
// Two inputs are accepted because the two exporters in internal/oscal serve
// different artifacts:
//   - -input:  an AssessmentResult JSON document (`asscor -json` output),
//     rendered by oscal.ExportOSCAL;
//   - -record: one AssessmentRecord JSON object (a line of assessments.jsonl),
//     rendered by oscal.ExportOSCALFromRecord.
func runExport(args []string) int {
	fs := flag.NewFlagSet("asscor export", flag.ContinueOnError)
	input := fs.String("input", "", "AssessmentResult JSON（asscor -json 的输出；\"-\" 读 stdin）")
	record := fs.String("record", "", "AssessmentRecord JSON（assessments.jsonl 的单行记录）")
	format := fs.String("format", "json", "OSCAL 输出格式：json 或 xml")
	output := fs.String("output", "", "输出文件（默认 stdout）")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "用法: asscor export oscal [-input FILE | -record FILE] [-format json|xml] [-output FILE]")
		fs.PrintDefaults()
	}

	if len(args) == 0 || args[0] != "oscal" {
		fs.Usage()
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if (*input == "") == (*record == "") {
		fmt.Fprintln(os.Stderr, "asscor export oscal: 必须且只能指定 -input 或 -record 之一")
		fs.Usage()
		return 2
	}

	path := *input
	if path == "" {
		path = *record
	}
	raw, err := readInput(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "asscor export oscal: %v\n", err)
		return 1
	}

	var doc []byte
	if *record != "" {
		var rec kernel.AssessmentRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			fmt.Fprintf(os.Stderr, "asscor export oscal: 解析记录 %s: %v\n", path, err)
			return 1
		}
		if rec.HostID == "" {
			fmt.Fprintf(os.Stderr, "asscor export oscal: %s 缺少 host_id，无法作为 AssessmentRecord 导出\n", path)
			return 1
		}
		doc, err = oscal.ExportOSCALFromRecord(&rec, *format)
	} else {
		var result model.AssessmentResult
		if err := json.Unmarshal(raw, &result); err != nil {
			fmt.Fprintf(os.Stderr, "asscor export oscal: 解析结果 %s: %v\n", path, err)
			return 1
		}
		if result.HostID == "" {
			fmt.Fprintf(os.Stderr, "asscor export oscal: %s 缺少 host_id，无法作为 AssessmentResult 导出\n", path)
			return 1
		}
		doc, err = oscal.ExportOSCAL(&result, *format)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "asscor export oscal: %v\n", err)
		return 1
	}

	doc = append(doc, '\n')
	if *output == "" {
		if _, err := os.Stdout.Write(doc); err != nil {
			fmt.Fprintf(os.Stderr, "asscor export oscal: 写 stdout: %v\n", err)
			return 1
		}
		return 0
	}
	if err := os.WriteFile(*output, doc, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "asscor export oscal: 写 %s: %v\n", *output, err)
		return 1
	}
	return 0
}

// readInput reads path, or stdin when path is "-".
func readInput(path string) ([]byte, error) {
	if path == "-" {
		raw, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("读 stdin: %w", err)
		}
		return trimBOM(raw), nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读 %s: %w", path, err)
	}
	return trimBOM(raw), nil
}

// trimBOM drops a leading UTF-8 BOM. Windows editors (记事本 / PowerShell 5.1
// 的 Set-Content -Encoding UTF8) add one, and encoding/json rejects it as
// "invalid character 'ï'".
func trimBOM(raw []byte) []byte {
	return bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
}
