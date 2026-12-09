package kernel

import "github.com/chins-xing/asscor/internal/topology/topotypes"

// 拓扑与传播层基础设施 — 微内核契约（M0 地基层）
//
// 本文件定义拓扑感知能力的微内核接口契约。类型定义在零依赖的
// internal/topology/topotypes，实现（Registry）在 internal/topology；
// 微内核只依赖类型包，不再 import 实现包（审查 R-1：纠正依赖倒置）。
// 实现由 cmd/kernel 在装配期通过 SetTopologyLookup 注入。

// TopologyInterface 是拓扑感知能力的微内核契约。
//
// 实现约定：
//   - RecordTopologyDetailed 记录/更新节点的子网与区域（幂等，触发
//     node_added/node_updated 事件）；
//   - DeleteTopology 注销节点（触发 node_removed 事件，M1 生命周期核心）；
//   - GetTopology 返回当前全量节点子网快照（兼容现有 SRD 消费方）；
//   - ListNodes/GetNode 提供节点级查询；
//   - Subscribe 注册事件订阅，返回取消函数（多订阅者，替代单 listener）。
type TopologyInterface interface {
	RecordTopologyDetailed(hostID string, subnets []string, zone string)
	DeleteTopology(hostID string)
	GetTopology() map[string][]string
	GetNode(hostID string) *topotypes.TopoNode
	ListNodes() []*topotypes.TopoNode
	Subscribe(handler func(topotypes.TopoEvent)) func()
}

// topologySubnets 是注入的拓扑子网查询（实现走 internal/topology 的全局
// Registry）。默认返回 nil —— 未装配时 locator 只是拿不到子网证据，不是
// 错误；kernel 因此不必 import 拓扑实现包。
var topologySubnets = func(string) []string { return nil }

// SetTopologyLookup 由 cmd/kernel 在装配期调用，把实现层注入微内核。
func SetTopologyLookup(f func(hostID string) []string) {
	if f != nil {
		topologySubnets = f
	}
}
