//go:build persistence

package persistence

import (
	"os"
	"path/filepath"
	"testing"
)

// I-9：哈希链必须能检出「改写中间行」与「删掉中间行」，且正常文件全通过。
func TestChainDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "assessments-20261210.jsonl")

	// 手写三条已上链的记录
	prev := ""
	var lines []string
	for i := 0; i < 3; i++ {
		raw := []byte(`{"host_id":"h` + string(rune('0'+i)) + `","final_score":80}`)
		out, next, err := chainLine(raw, prev)
		if err != nil {
			t.Fatalf("chainLine: %v", err)
		}
		lines = append(lines, string(out))
		prev = next
	}
	write := func(ls []string) {
		var buf []byte
		for _, l := range ls {
			buf = append(buf, []byte(l+"\n")...)
		}
		if err := os.WriteFile(path, buf, 0600); err != nil {
			t.Fatal(err)
		}
	}

	write(lines)
	if n, err := VerifyChain(path); err != nil || n != 3 {
		t.Fatalf("完好文件应通过：n=%d err=%v", n, err)
	}

	// ① 改写中间行内容
	tampered := append([]string{}, lines...)
	tampered[1] = `{"final_score":99,"host_id":"h1","_chain_hash":"` + extractHash(lines[1]) + `","_chain_prev":"` + extractPrev(lines[1]) + `"}`
	write(tampered)
	if _, err := VerifyChain(path); err == nil {
		t.Fatal("改写中间行后应报错")
	}

	// ② 删除中间行（前后 prev 对不上）
	write([]string{lines[0], lines[2]})
	if _, err := VerifyChain(path); err == nil {
		t.Fatal("删除中间行后应报错")
	}

	// ③ 断链恢复：从文件尾读回 lastHash 后继续追加能通过校验
	write(lines)
	if got := tailChainHash(path); got != extractHash(lines[2]) {
		t.Fatalf("tailChainHash 取错：%q", got)
	}
	raw := []byte(`{"host_id":"h9","final_score":80}`)
	out, _, err := chainLine(raw, tailChainHash(path))
	if err != nil {
		t.Fatal(err)
	}
	write(append(lines, string(out)))
	if n, err := VerifyChain(path); err != nil || n != 4 {
		t.Fatalf("接续后应为 4 行：n=%d err=%v", n, err)
	}
}

func extractHash(line string) string { return extractField(line, chainHashField) }
func extractPrev(line string) string { return extractField(line, chainPrevField) }

func extractField(line, field string) string {
	key := `"` + field + `":"`
	i := indexOf(line, key)
	if i < 0 {
		return ""
	}
	rest := line[i+len(key):]
	end := indexOf(rest, `"`)
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
