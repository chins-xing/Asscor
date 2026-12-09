//go:build persistence

package persistence

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// JSONL 哈希链（审查 I-9）
//
// 背景：assessments/audit 等数据集是纯追加的 JSONL，此前删改中间一行无法被发现
// ——没有前后依赖。这里给每行追加两个字段：
//
//	_chain_prev  上一行的 _chain_hash（文件首行为空串）
//	_chain_hash  sha256(_chain_prev + 原始行字节) 的十六进制
//
// 读取方只要顺序走一遍就能定位第一处被改动的行；只删行也会让后续 prev 对不上。
//
// 默认关闭：ASSCOR_JSONL_CHAIN=1 打开。原因有两条：①字段是新增的，改默认值
// 会让既有消费方与历史文件的第一行 prev 对不上；②写入多一次 unmarshal，
// 高频数据集（如 30 个 agent 的 assessments）需要先量开销。

const (
	chainPrevField = "_chain_prev"
	chainHashField = "_chain_hash"
)

// chainEnabled 报告是否启用 JSONL 哈希链（ASSCOR_JSONL_CHAIN=1）。
func chainEnabled() bool { return os.Getenv("ASSCOR_JSONL_CHAIN") == "1" }

// chainLine 给一行 JSON 加上链字段，并把链头推进到本行。
func chainLine(data []byte, prev string) ([]byte, string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, prev, fmt.Errorf("chain: 记录不是 JSON 对象: %w", err)
	}
	// 先归一到 canonical 形式再算哈希：Go 的 json.Marshal(map) 会按键排序，
	// 校验端也用同一路径重算，两边才对得上（原始字节的键序不可依赖）。
	delete(obj, chainPrevField)
	delete(obj, chainHashField)
	base, err := json.Marshal(obj)
	if err != nil {
		return nil, prev, err
	}
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(base)
	sum := hex.EncodeToString(h.Sum(nil))

	obj[chainPrevField] = json.RawMessage(`"` + prev + `"`)
	obj[chainHashField] = json.RawMessage(`"` + sum + `"`)
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, prev, err
	}
	return out, sum, nil
}

// VerifyChain 顺序校验一个 JSONL 文件的哈希链，返回校验通过的行数。
// 任何一行被改写、或中间行被删除，都会在出错位置返回错误。
func VerifyChain(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	prev := ""
	n := 0
	dec := json.NewDecoder(bufio.NewReader(f))
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			if err == io.EOF {
				break
			}
			return n, fmt.Errorf("第 %d 行解析失败: %w", n+1, err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err != nil {
			return n, fmt.Errorf("第 %d 行不是对象: %w", n+1, err)
		}
		var gotPrev, gotHash string
		if v, ok := obj[chainPrevField]; ok {
			_ = json.Unmarshal(v, &gotPrev)
		}
		if v, ok := obj[chainHashField]; ok {
			_ = json.Unmarshal(v, &gotHash)
		}
		if gotHash == "" {
			return n, fmt.Errorf("第 %d 行缺少 %s（未启用链或该行被替换）", n+1, chainHashField)
		}
		if gotPrev != prev {
			return n, fmt.Errorf("第 %d 行 %s 不匹配：期望 %q 实际 %q", n+1, chainPrevField, prev, gotPrev)
		}
		// 用去掉两个链字段后的内容重算
		delete(obj, chainPrevField)
		delete(obj, chainHashField)
		base, err := json.Marshal(obj)
		if err != nil {
			return n, err
		}
		h := sha256.New()
		h.Write([]byte(prev))
		h.Write(base)
		want := hex.EncodeToString(h.Sum(nil))
		if want != gotHash {
			return n, fmt.Errorf("第 %d 行 %s 不匹配（内容被改动）", n+1, chainHashField)
		}
		prev = gotHash
		n++
	}
	return n, nil
}

// tailChainHash 从文件尾部读回最后一个 _chain_hash，供进程重启后接续链。
func tailChainHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() == 0 {
		return ""
	}
	const window = 64 << 10
	off := st.Size() - window
	if off < 0 {
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return ""
	}
	buf, err := io.ReadAll(f)
	if err != nil || len(buf) == 0 {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(buf), "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(lines[i]), &obj) != nil {
			continue
		}
		if v, ok := obj[chainHashField]; ok {
			var s string
			if json.Unmarshal(v, &s) == nil {
				return s
			}
		}
	}
	return ""
}
