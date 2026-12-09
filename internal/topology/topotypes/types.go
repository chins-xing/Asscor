// Package topotypes 只承载拓扑层的数据类型（零依赖），供微内核契约与
// internal/topology 实现共同引用。
//
// 拆出来的原因（审查 R-1）：原先把这些类型放在 internal/topology 里，
// 导致 internal/kernel 为了声明接口不得不 import 整个拓扑实现包，
// 依赖方向倒置——拓扑层每次改动都会牵动微内核的编译面。
// 现在 kernel 只依赖本包（纯数据、无实现），topology 反向 import 本包。
package topotypes

import "time"

// TopoEventType 描述拓扑状态变化的事件类别。事件是生命周期（M1）的
// 核心载体：节点注册/更新/注销、链路 up/down 均以事件形式发布。
type TopoEventType string

const (
	TopoNodeAdded   TopoEventType = "node_added"
	TopoNodeUpdated TopoEventType = "node_updated"
	TopoNodeRemoved TopoEventType = "node_removed"
	TopoLinkUp      TopoEventType = "link_up"
	TopoLinkDown    TopoEventType = "link_down"
	TopoLinkAdded   TopoEventType = "link_added"
	TopoLinkRemoved TopoEventType = "link_removed"
)

// TopoNode 是拓扑图中的节点模型：一台被纳入拓扑感知的主机/资产。
// Subnets 为该节点上报的可达子网（CIDR）；Zone 为安全区域
// （internal/dmz/public/...）；Status 为节点生命周期状态。
type TopoNode struct {
	HostID  string
	Subnets []string
	Zone    string
	Status  string // active | inactive | removed

	// 以下是 SRD 分层图所需的事实（来自 agent 心跳的 NetworkInfo）。
	// VLANs 为空 = L2 未知；Policies 为空且 PolicyKnown=false = L4 未知。
	VLANs       []string
	Forwards    bool // 是否真的转发（ip_forward=1）
	Policies    []TopoPolicyRule
	PolicyKnown bool
	Links       []TopoLink // L1：接口状态与所属子网
	IPs         []string   // v2.3 T1：主机地址（/32 主机级 ACL 匹配用）
	// v2.3 T2：链内存在 ct state established,related accept。
	StatefulInput       bool
	StatefulOutput      bool
	StatefulInvalidDrop bool
	StatefulRelated     bool
	ObservedAt          time.Time
	ValidUntil          time.Time
	Confidence          float64
}

// TopoLink 是一条链路事实（L1）。
type TopoLink struct {
	Name    string
	Up      bool
	Subnets []string
	VLANs   []string
}

// TopoPolicyRule 是一条 L4 策略结论（按源/目的 CIDR）。
// Direction=="inbound" 表示主机入向策略（域内/主机级 ACL），空或 "forward" 表示转发策略。
type TopoPolicyRule struct {
	From       string
	To         string
	Allow      bool
	Direction  string
	Protocol   string
	SrcPort    int
	DstPort    int
	ObservedAt time.Time
	ValidUntil time.Time
	Confidence float64
}

// TopoEdge 是拓扑图中的边模型（链路）。M0 仅定义类型；边的实际构建
// （从可达性/路由推导）属于 M1/M2 语义层。Directed 表达非对称可达性，
// Weight/LinkType 承载链路质量与类型（延迟/带宽/ACL 边界等）。
type TopoEdge struct {
	Source   string
	Target   string
	Directed bool
	Weight   float64
	LinkType string
	Status   string // up | down
}

// TopoEvent 是一次拓扑状态变化的事件载荷。At 为事件发生时间。
type TopoEvent struct {
	Type    TopoEventType
	HostID  string
	Subnets []string
	Zone    string
	Status  string
	At      time.Time
}
