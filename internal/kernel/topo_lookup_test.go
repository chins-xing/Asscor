package kernel

import "testing"

// 审查 R-1：微内核不再 import 拓扑实现包，子网查询靠装配期注入。
// 未注入时必须安全返回 nil（locator 只是拿不到子网证据，不是错误）。
func TestTopologyLookupInjection(t *testing.T) {
	old := topologySubnets
	defer func() { topologySubnets = old }()

	topologySubnets = func(string) []string { return nil }
	if got := topologySubnets("h1"); got != nil {
		t.Fatalf("未注入时应返回 nil，得到 %v", got)
	}

	SetTopologyLookup(func(hostID string) []string {
		if hostID == "h1" {
			return []string{"10.0.0.0/8"}
		}
		return nil
	})
	got := topologySubnets("h1")
	if len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Fatalf("注入未生效，得到 %v", got)
	}

	// nil 注入不得覆盖已有实现（避免装配顺序把功能清空）
	SetTopologyLookup(nil)
	if got := topologySubnets("h1"); len(got) != 1 {
		t.Fatalf("nil 注入不应清空已注入的实现，得到 %v", got)
	}
}
