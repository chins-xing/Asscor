package apiv1

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

type RegisterRequest struct {
	HostId   string `json:"host_id"`
	Hostname string `json:"hostname"`
	Version  string `json:"version"`
}

type RegisterResponse struct {
	Accepted  bool   `json:"accepted"`
	SessionId string `json:"session_id"`
	CACertPEM []byte `json:"ca_cert_pem,omitempty"`
}

type HeartbeatRequest struct {
	HostId        string            `json:"host_id"`
	SessionId     string            `json:"session_id"`
	Result        *AssessmentResult `json:"result,omitempty"`
	Packages      []string          `json:"packages,omitempty"`
	InstalledCPEs []string          `json:"installed_cpes,omitempty"`
	NetworkInfo   *NetworkInfo      `json:"network_info,omitempty"`
	// SecureMode carries the agent's ephemeral unlock secret (spec §10.1) on
	// its first heartbeat after entering run mode. The kernel registers it
	// under the mTLS certificate fingerprint taken from the transport layer.
	SecureMode *SecureModeReport `json:"secure_mode,omitempty"`
}

// SecureModeReport is the agent → kernel secure-mode report. The password is
// a TEMPORARY per-run unlock secret (spec §3.1/P1-1) — the agent never claims
// an identity here; the kernel keys the registration on the mTLS fingerprint.
type SecureModeReport struct {
	Password string `json:"password"`
	// Locked declares a run-mode restart: the agent has no password (its
	// config is .enc-protected and unreadable) and asks the kernel to hand
	// back the registered unlock secret. Locked agents carry no Password; the
	// kernel replies with SecureModeUnlock (review I-1/I-2 — a locked agent
	// has no hmac_key, so unlock cannot ride the HMAC-protected command
	// channel).
	Locked bool `json:"locked,omitempty"`
	// AgentHash is the SHA-256 of the agent binary, reported so the kernel
	// can see a replaced executable even when the config password still unseals.
	AgentHash string `json:"agent_hash,omitempty"`
	// IntegrityError is set when the agent binary no longer matches its TPM binding.
	IntegrityError string `json:"integrity_error,omitempty"`
}

// SecureModeUnlock is the kernel → agent unlock delivery. The password is the
// agent's registered ephemeral unlock secret, returned over the already
// authenticated mTLS heartbeat channel (spec §10.1) — the same secret the
// agent reported on its first run (review I-1).
type SecureModeUnlock struct {
	Password string `json:"password"`
}

// NetworkInfo carries the agent's network topology data for real-edge risk diffusion.
type NetworkInfo struct {
	LocalIPs    []string `json:"local_ips,omitempty"`    // 本机所有 IP 地址
	Subnets     []string `json:"subnets,omitempty"`      // 可达子网 (CIDR 格式, 如 "10.0.0.0/24")
	Gateways    []string `json:"gateways,omitempty"`     // 默认网关 IP
	Neighbors   []string `json:"neighbors,omitempty"`    // ARP 邻居表 (同子网主机 IP)
	NetworkZone string   `json:"network_zone,omitempty"` // 区域: internal/dmz/public/wan/cloud
	// L2 事实（SRD 分层图的 broadcast 层）：本机所在的 VLAN/广播域标识。
	// 容器内通常采集不到（tag 在宿主 OVS 端口上），为空表示**未知**，不得当作"同域"。
	VLANs []string `json:"vlans,omitempty"`
	// L3 事实：本机是否真的转发（/proc/sys/net/ipv4/ip_forward=1 或路由角色）。
	// 双网卡 ≠ 路由器；SRD 只允许 Forwards=true 的主机作为中继。
	Forwards bool `json:"forwards,omitempty"`
	// 状态化防火墙标记（v2.3 T2）：链内存在 ct state established,related accept。
	// StatefulInput 影响"回程包是否被放行"，StatefulOutput 供诊断用。
	StatefulInput       bool `json:"stateful_input,omitempty"`
	StatefulOutput      bool `json:"stateful_output,omitempty"`
	StatefulInvalidDrop bool `json:"stateful_invalid_drop,omitempty"`
	StatefulRelated     bool `json:"stateful_related,omitempty"`
	// L1 事实（SRD 分层图的 link 层）：接口名、状态、所属子网与 VLAN。
	// 让"链路 down"成为显式事实，而不是靠"不上报该子网"隐式表达。
	Links []LinkInfo `json:"links,omitempty"`
	// L4 事实（SRD 分层图的 policy 层）：本机防火墙的显式 allow/deny 结论。
	Policies []PolicyRule `json:"policies,omitempty"`
	// PolicyKnown 表示**是否成功采集到策略**。false 时 SRD 必须判 probable，
	// 绝不能当作"全放行"。
	PolicyKnown bool `json:"policy_known,omitempty"`
}

// PolicyRule 是一条 L4 策略结论（按源/目的 CIDR 表达）。
//
// 语义：From→To 这条跨子网流量是否被放行。agent 侧从 nft/iptables 的显式
// drop/reject/accept 规则推导；推导不出的（复杂匹配、用户链、动态集合）不猜。
type PolicyRule struct {
	From       string    `json:"from"`
	To         string    `json:"to"`
	Allow      bool      `json:"allow"`
	Protocol   string    `json:"protocol,omitempty"`
	SrcPort    int       `json:"src_port,omitempty"`
	DstPort    int       `json:"dst_port,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
	ValidUntil time.Time `json:"valid_until,omitempty"`
	Confidence float64   `json:"confidence,omitempty"`
	// Direction 区分转发表与主机入向表：
	//   "" / "forward" = 跨子网转发策略（默认，v2.0 行为）
	//   "inbound"      = 主机 INPUT/入向策略（域内 ACL / 主机级 ACL，v2.2）
	Direction string `json:"direction,omitempty"`
}

// LinkInfo 是一条链路事实（L1）。
type LinkInfo struct {
	Name    string   `json:"name"`
	Up      bool     `json:"up"`
	Subnets []string `json:"subnets,omitempty"`
	VLANs   []string `json:"vlans,omitempty"`
}

type HeartbeatResponse struct {
	Ok                bool              `json:"ok"`
	ThreatCoefficient float64           `json:"threat_coefficient"`
	PendingCommands   []*Command        `json:"pending_commands"`
	AssessmentResult  *AssessmentResult `json:"assessment_result,omitempty"`
	// CheckConfig carries the check-item configuration (user checks + delta
	// overrides) synced from the kernel's config.ini. Agents apply it
	// in-memory, making the kernel config file the single source of truth for
	// check definitions; the local agent.ini stays a minimal bootstrap file.
	CheckConfig *AgentCheckConfig `json:"check_config,omitempty"`
	// SecureModeUnlock carries the registered ephemeral password to a locked
	// agent (run-mode restart) so it can unlock over the authenticated mTLS
	// heartbeat channel without pending-command HMAC (review I-1/I-2). Nil
	// when the agent is not locked or has no registered secret.
	SecureModeUnlock *SecureModeUnlock `json:"secure_mode_unlock,omitempty"`
	// SecureModeNoSecret tells the agent the kernel has NO registered secret
	// for its certificate fingerprint (registry lost/unrecoverable, review
	// I-2): a locked agent triggers the spec §8.2 self-recovery immediately
	// instead of waiting N heartbeats, and an already-unlocked agent re-arms
	// its password report so the next heartbeat re-registers it. It is also
	// set for ordinary agents without a registration — they ignore it.
	SecureModeNoSecret bool `json:"secure_mode_no_secret,omitempty"`
	// SecureModeHalt tells the agent to stop. Set when the kernel integrity
	// guard fires, so a tampered kernel does not keep collecting from agents.
	SecureModeHalt bool `json:"secure_mode_halt,omitempty"`
}

// AgentCheckConfig is the check-item configuration the kernel syncs to agents.
type AgentCheckConfig struct {
	// UserChecks holds flattened "user_check.<name>.<field>" keys → values
	// (the same format consumed by config.ParseUserChecks).
	UserChecks map[string]string `json:"user_checks,omitempty"`
	// CheckDeltas overrides check IDs → delta values ([check_deltas] section).
	CheckDeltas map[string]float64 `json:"check_deltas,omitempty"`
	// AllowedCommands are extra command names appended to the agent's
	// execution allowlist ([commands] extra_whitelist). The built-in baseline
	// is never removed; the kernel only augments it centrally.
	AllowedCommands []string `json:"allowed_commands,omitempty"`
	// Version is a monotonic fingerprint of the config content; agents skip
	// reapplying an unchanged configuration.
	Version string `json:"version,omitempty"`
}

type AssessmentResult struct {
	FinalScore   float64            `json:"final_score"`
	Acceptable   bool               `json:"acceptable"`
	DomainScores map[string]float64 `json:"domain_scores"`
	EdgeFactors  map[string]float64 `json:"edge_factors,omitempty"`
	ThreatCoeff  float64            `json:"threat_coefficient,omitempty"`
	SpcScore     float64            `json:"spc_score,omitempty"`
	SpcCVEs      []SPCCVEInfo       `json:"spc_cves,omitempty"`
	Checks       []*CheckResult     `json:"checks"`

	ATTACKCoverage      []ATTACKCoverageInfo     `json:"attck_coverage,omitempty"`
	ATTACKKillChain     *ATTACKKillChainInfo     `json:"attck_kill_chain,omitempty"`
	ATTACKAPTMatches    []ATTACKAPTMatchInfo     `json:"attck_apt_matches,omitempty"`
	ATTACKPredictedRisk *ATTACKPredictedRiskInfo `json:"attck_predicted_risk,omitempty"`
	ATTACKFailedTechs   []string                 `json:"attck_failed_techniques,omitempty"`
}

type ATTACKCoverageInfo struct {
	TacticID        string  `json:"tactic_id"`
	TacticName      string  `json:"tactic_name"`
	TotalTechniques int     `json:"total_techniques"`
	CoveredDet      int     `json:"covered_detection"`
	CoverageDet     float64 `json:"coverage_detection"`
	CoveragePrev    float64 `json:"coverage_prevention"`
	CoverageComp    float64 `json:"coverage_composite"`
	RiskLevel       string  `json:"risk_level"`
}

type ATTACKKillChainInfo struct {
	Stages       []ATTACKKillChainStage `json:"stages"`
	OverallScore float64                `json:"overall_score"`
	WeakestStage string                 `json:"weakest_stage"`
}

type ATTACKKillChainStage struct {
	Name         string  `json:"name"`
	Score        float64 `json:"score"`
	Status       string  `json:"status"`
	ChecksPassed int     `json:"checks_passed"`
	ChecksTotal  int     `json:"checks_total"`
}

type ATTACKAPTMatchInfo struct {
	GroupID     string   `json:"group_id"`
	GroupName   string   `json:"group_name"`
	Similarity  float64  `json:"similarity"`
	Confidence  string   `json:"confidence"`
	OverlapTech []string `json:"overlap_techniques"`
}

type ATTACKPredictedRiskInfo struct {
	MaxRiskScore    float64  `json:"max_risk_score"`
	EnhancedThreat  float64  `json:"enhanced_threat_coeff"`
	PredictedPaths  int      `json:"predicted_paths"`
	Recommendations []string `json:"recommendations,omitempty"`
}

type SPCCVEInfo struct {
	CVEID   string  `json:"cve_id"`
	CVSS    float64 `json:"cvss"`
	EPSS    float64 `json:"epss"`
	InKEV   bool    `json:"in_kev"`
	HasPoC  bool    `json:"has_poc"`
	Penalty float64 `json:"penalty"`
	Product string  `json:"product,omitempty"`
}

type CheckResult struct {
	CheckId       string  `json:"check_id"`
	Domain        string  `json:"domain"`
	Name          string  `json:"name"`
	Passed        bool    `json:"passed"`
	Delta         float64 `json:"delta"`
	Detail        string  `json:"detail"`
	ComplianceRef string  `json:"compliance_ref,omitempty"`
	// Source distinguishes user-defined checks ("user") from builtin checks
	// (empty). Propagated end-to-end so reports can label custom checks.
	Source string `json:"source,omitempty"`
}

type Command struct {
	CommandId string            `json:"command_id"`
	Command   string            `json:"command"`
	Params    map[string]string `json:"params"`
	Signature []byte            `json:"signature"`
}

type CommandRequest struct {
	HostId    string `json:"host_id"`
	CommandId string `json:"command_id"`
}

type CommandResponse struct {
	CommandId string `json:"command_id"`
	Success   bool   `json:"success"`
	Output    string `json:"output"`
}

type SnapshotRequest struct {
	HostId string `json:"host_id"`
}

type SnapshotResponse struct {
	HostId string            `json:"host_id"`
	Result *AssessmentResult `json:"result"`
}

type LogEntry struct {
	HostId    string `json:"host_id"`
	Timestamp int64  `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

type StreamLogsRequest struct {
	Entries []*LogEntry `json:"entries"`
}

type Ack struct {
	Ok bool `json:"ok"`
}

type ListSourcesRequest struct {
	Category string `json:"category,omitempty"`
}

type ListSourcesResponse struct {
	Sources []*SourceStatus `json:"sources"`
}

type GetSourceRequest struct {
	Id string `json:"id"`
}

type GetSourceResponse struct {
	Status *SourceStatus `json:"status"`
	Spec   *SourceSpec   `json:"spec,omitempty"`
	Config *SourceConfig `json:"config,omitempty"`
}

type DeploySourceRequest struct {
	Spec   *SourceSpec       `json:"spec"`
	Config map[string]string `json:"config,omitempty"`
}

type DeploySourceResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type EnableSourceRequest struct {
	Id string `json:"id"`
}

type EnableSourceResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type DisableSourceRequest struct {
	Id string `json:"id"`
}

type DisableSourceResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type UninstallSourceRequest struct {
	Id    string `json:"id"`
	Force bool   `json:"force,omitempty"`
}

type UninstallSourceResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type UpdateSourceRequest struct {
	Id      string `json:"id"`
	Version string `json:"version"`
}

type UpdateSourceResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type ConfigureSourceRequest struct {
	Id       string            `json:"id"`
	Settings map[string]string `json:"settings"`
}

type ConfigureSourceResponse struct {
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

type RunSourceRequest struct {
	Id string `json:"id"`
}

type RunSourceResponse struct {
	Success       bool   `json:"success"`
	FindingsCount int32  `json:"findings_count"`
	Error         string `json:"error,omitempty"`
}

type SourceAuditLogRequest struct {
	SourceId string `json:"source_id,omitempty"`
	Limit    int32  `json:"limit,omitempty"`
}

type SourceAuditLogResponse struct {
	Entries []*AuditLogEntry `json:"entries"`
}

type SourceStatus struct {
	Id          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Category    string `json:"category,omitempty"`
	Priority    string `json:"priority,omitempty"`
	Description string `json:"description,omitempty"`
	State       string `json:"state"`
	Version     string `json:"version"`
	Enabled     bool   `json:"enabled"`
	LastSync    int64  `json:"last_sync"`
	LastError   string `json:"last_error,omitempty"`
	Findings    int32  `json:"findings_count"`
	SyncCount   int64  `json:"sync_count"`
	ErrorCount  int64  `json:"error_count"`
	InstalledAt int64  `json:"installed_at"`
}

type SourceSpec struct {
	Id              string   `json:"id"`
	Name            string   `json:"name"`
	Category        string   `json:"category"`
	Priority        string   `json:"priority"`
	Version         string   `json:"version"`
	Description     string   `json:"description,omitempty"`
	Interface       string   `json:"interface,omitempty"`
	AdapterId       string   `json:"adapter_id,omitempty"`
	OutputFormat    string   `json:"output_format,omitempty"`
	AdaptDifficulty string   `json:"adapt_difficulty,omitempty"`
	AccessValue     string   `json:"access_value,omitempty"`
	DependsOn       []string `json:"depends_on,omitempty"`
}

type SourceConfig struct {
	Id       string            `json:"id"`
	Settings map[string]string `json:"settings"`
}

type AuditLogEntry struct {
	Timestamp int64  `json:"timestamp"`
	Action    string `json:"action"`
	SourceId  string `json:"source_id"`
	Operator  string `json:"operator"`
	Detail    string `json:"detail"`
	Success   bool   `json:"success"`
}

type MethodHandler func(ctx context.Context, payload []byte) ([]byte, error)

type ServiceDesc struct {
	ServiceName string
	Methods     map[string]MethodHandler
}

type ServiceRegistry struct {
	mu       sync.RWMutex
	services map[string]*ServiceDesc
}

func NewServiceRegistry() *ServiceRegistry {
	return &ServiceRegistry{
		services: make(map[string]*ServiceDesc),
	}
}

func (r *ServiceRegistry) Register(desc *ServiceDesc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.services[desc.ServiceName] = desc
}

func (r *ServiceRegistry) Dispatch(ctx context.Context, service, method string, payload []byte) ([]byte, error) {
	r.mu.RLock()
	desc, ok := r.services[service]
	r.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("service %s not found", service)
	}

	handler, ok := desc.Methods[method]
	if !ok {
		return nil, fmt.Errorf("method %s/%s not found", service, method)
	}

	return handler(ctx, payload)
}

type ServerCodec interface {
	ReadRequest(r io.Reader) (service, method string, payload []byte, err error)
	WriteResponse(conn net.Conn, payload []byte) error
	WriteError(conn net.Conn, err error) error
}

type JSONCodec struct{}

func (c *JSONCodec) ReadRequest(r io.Reader) (service, method string, payload []byte, err error) {
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReaderSize(r, 256*1024)
	}

	line, err := br.ReadBytes('\n')
	if err != nil {
		return "", "", nil, err
	}

	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}

	var req struct {
		Service string          `json:"service"`
		Method  string          `json:"method"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return "", "", nil, fmt.Errorf("decode request: %w", err)
	}

	service = req.Service
	method = req.Method
	payload = req.Payload
	return
}

func (c *JSONCodec) WriteResponse(conn net.Conn, payload []byte) error {
	resp := map[string]interface{}{
		"status":  "ok",
		"payload": json.RawMessage(payload),
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal response: %w", err)
	}
	data = append(data, '\n')
	for written := 0; written < len(data); {
		n, err := conn.Write(data[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

func (c *JSONCodec) WriteError(conn net.Conn, err error) error {
	resp := map[string]string{
		"status": "error",
		"error":  err.Error(),
	}
	data, merr := json.Marshal(resp)
	if merr != nil {
		return fmt.Errorf("marshal error response: %w", merr)
	}
	data = append(data, '\n')
	for written := 0; written < len(data); {
		n, werr := conn.Write(data[written:])
		if werr != nil {
			return werr
		}
		written += n
	}
	return nil
}
