//go:build heartbeat

package heartbeat

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/chins-xing/asscor/internal/kernel"
	"github.com/chins-xing/asscor/internal/logger"
	"github.com/chins-xing/asscor/internal/topology"
)

// Module tracks Agent liveness and triggers alerts on timeout.
// It is a build-tag optional module (//go:build heartbeat): the kernel keeps
// only the HeartbeatInterface contract, this package provides the
// Module tracks agent liveness and identity. CertFingerprint binds each
// host_id to the mTLS certificate it registered with (identity hardening).
// Bindings are persisted to <data_dir>/heartbeat_identity.json so they survive
// kernel restarts (a restarted kernel must not lose the identity anchor).
type Module struct {
	kc kernel.KernelContext

	mu     sync.RWMutex
	agents map[string]*kernel.AgentRecord
	state  kernel.PluginState

	timeout time.Duration
	stopCh  chan struct{}
	stopped bool

	// identityPath persists host_id ↔ cert-fingerprint bindings.
	identityPath string

	// revoked maps certificate fingerprint → revocation record (audit I-03).
	// Revocations are persisted so they survive kernel restarts.
	revoked     map[string]kernel.RevokedCertInfo
	revokedPath string
}

// New creates a heartbeat module instance.
func New() *Module {
	return &Module{}
}

func (m *Module) Info() kernel.PluginInfo {
	return kernel.PluginInfo{
		Name:        "heartbeat",
		Version:     "1.2.0",
		Description: "Heartbeat monitor — tracks Agent liveness, triggers alerts on timeout (default 60s)",
		Author:      "ASSCOR Core Team",
	}
}

func (m *Module) Dependencies() []kernel.PluginDependency {
	return nil
}

func (m *Module) Priority() int {
	return 5
}

func (m *Module) Init(ctx context.Context, kc kernel.KernelContext) error {
	m.kc = kc
	m.agents = make(map[string]*kernel.AgentRecord)
	m.timeout = 60 * time.Second
	if cfg := kc.GetConfigObj(); cfg != nil && cfg.HeartbeatTimeoutSec > 0 {
		m.timeout = time.Duration(cfg.HeartbeatTimeoutSec) * time.Second
	}
	m.revoked = make(map[string]kernel.RevokedCertInfo)
	if cfg := kc.GetConfigObj(); cfg != nil && cfg.DataDir != "" {
		m.identityPath = filepath.Join(cfg.DataDir, "heartbeat_identity.json")
		m.loadIdentityLocked()
		m.revokedPath = filepath.Join(cfg.DataDir, "revoked_certificates.json")
		m.loadRevokedLocked()
	}
	m.stopCh = make(chan struct{})
	m.state = kernel.PluginInitialized

	kc.Container().Bind((*kernel.HeartbeatInterface)(nil), m)
	return nil
}

// loadIdentityLocked restores persisted host_id ↔ cert-fingerprint bindings
// so identity anchors survive kernel restarts. Call with m.mu held (Init runs
// single-threaded).
func (m *Module) loadIdentityLocked() {
	if m.identityPath == "" {
		return
	}
	data, err := os.ReadFile(m.identityPath)
	if err != nil {
		return // no bindings yet
	}
	var fpMap map[string]string
	if err := json.Unmarshal(data, &fpMap); err != nil {
		logger.WithComponent("heartbeat").Warn("cannot parse identity bindings, ignoring", "path", m.identityPath, "error", err)
		return
	}
	for host, fp := range fpMap {
		if fp == "" {
			continue
		}
		rec := m.agents[host]
		if rec == nil {
			rec = &kernel.AgentRecord{HostID: host}
			m.agents[host] = rec
		}
		rec.CertFingerprint = fp
	}
	logger.WithComponent("heartbeat").Info("loaded identity bindings", "count", len(fpMap), "path", m.identityPath)
}

// saveIdentityLocked atomically persists all bindings. Call with m.mu held.
func (m *Module) saveIdentityLocked() {
	if m.identityPath == "" {
		return
	}
	fpMap := make(map[string]string)
	for host, rec := range m.agents {
		if rec.CertFingerprint != "" {
			fpMap[host] = rec.CertFingerprint
		}
	}
	data, err := json.Marshal(fpMap)
	if err != nil {
		return
	}
	tmp := m.identityPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		logger.WithComponent("heartbeat").Warn("cannot persist identity bindings", "error", err)
		return
	}
	if err := os.Rename(tmp, m.identityPath); err != nil {
		logger.WithComponent("heartbeat").Warn("cannot persist identity bindings (rename)", "error", err)
	}
}

// loadRevokedLocked restores persisted certificate revocations so they survive
// kernel restarts. Call with m.mu held (Init runs single-threaded).
func (m *Module) loadRevokedLocked() {
	if m.revokedPath == "" {
		return
	}
	data, err := os.ReadFile(m.revokedPath)
	if err != nil {
		return // no revocations yet
	}
	var list []kernel.RevokedCertInfo
	if err := json.Unmarshal(data, &list); err != nil {
		logger.WithComponent("heartbeat").Warn("cannot parse revoked certificates, ignoring", "path", m.revokedPath, "error", err)
		return
	}
	for _, rc := range list {
		if rc.Fingerprint != "" {
			m.revoked[rc.Fingerprint] = rc
		}
	}
	logger.WithComponent("heartbeat").Info("loaded revoked certificates", "count", len(m.revoked), "path", m.revokedPath)
}

// saveRevokedLocked atomically persists all revocations. Call with m.mu held.
func (m *Module) saveRevokedLocked() {
	if m.revokedPath == "" {
		return
	}
	list := m.sortedRevokedLocked()
	data, err := json.Marshal(list)
	if err != nil {
		return
	}
	tmp := m.revokedPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		logger.WithComponent("heartbeat").Warn("cannot persist revoked certificates", "error", err)
		return
	}
	if err := os.Rename(tmp, m.revokedPath); err != nil {
		logger.WithComponent("heartbeat").Warn("cannot persist revoked certificates (rename)", "error", err)
	}
}

// sortedRevokedLocked returns revocations ordered by RevokedAt. Call with
// m.mu held.
func (m *Module) sortedRevokedLocked() []kernel.RevokedCertInfo {
	out := make([]kernel.RevokedCertInfo, 0, len(m.revoked))
	for _, rc := range m.revoked {
		out = append(out, rc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RevokedAt.Before(out[j].RevokedAt) })
	return out
}

func (m *Module) Start(ctx context.Context) error {
	m.state = kernel.PluginStarted
	go m.monitorLoop()
	logger.WithComponent("heartbeat").Info("started", "timeout", m.timeout)
	return nil
}

func (m *Module) Stop(ctx context.Context) error {
	m.state = kernel.PluginStopping
	m.mu.Lock()
	if !m.stopped {
		m.stopped = true
		close(m.stopCh)
	}
	m.mu.Unlock()
	m.state = kernel.PluginStopped
	logger.WithComponent("heartbeat").Info("stopped")
	return nil
}

func (m *Module) State() kernel.PluginState {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state
}

func (m *Module) HealthCheck(ctx context.Context) error {
	m.mu.RLock()
	state := m.state
	m.mu.RUnlock()
	if state != kernel.PluginStarted {
		return fmt.Errorf("heartbeat not started (state=%s)", state)
	}
	m.mu.RLock()
	agentCount := len(m.agents)
	m.mu.RUnlock()
	if agentCount > 1000 {
		return fmt.Errorf("heartbeat agent count abnormally high: %d", agentCount)
	}
	return nil
}

func (m *Module) RecordHeartbeat(hostID string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	agent, ok := m.agents[hostID]
	wasInactive := ok && !agent.Active
	if !ok {
		agent = &kernel.AgentRecord{
			HostID:     hostID,
			Registered: time.Now(),
			Active:     true,
		}
		m.agents[hostID] = agent
	}

	agent.LastSeen = time.Now()
	agent.Connections++
	agent.Active = true
	if wasInactive && m.kc != nil && m.kc.Extensions() != nil {
		m.kc.Extensions().Execute(m.kc.Context(), "heartbeat.agent_reconnected", map[string]interface{}{
			"host_id":     hostID,
			"connections": agent.Connections,
		})
	}

	if m.kc != nil {
		m.kc.Bus().Publish(m.kc.Context(), kernel.Message{
			Topic:   kernel.TopicAgentHeartbeat,
			Payload: hostID,
			Source:  "heartbeat",
		})
	}
}

func (m *Module) RegisterAgent(hostID, hostname, version string) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.agents == nil {
		m.agents = make(map[string]*kernel.AgentRecord)
	}

	rec := m.agents[hostID]
	if rec == nil {
		rec = &kernel.AgentRecord{}
		m.agents[hostID] = rec
	}
	rec.HostID = hostID
	rec.Hostname = hostname
	rec.Version = version
	rec.LastSeen = time.Now()
	if rec.Registered.IsZero() {
		rec.Registered = time.Now()
	}
	rec.Active = true

	if m.kc != nil {
		// Registration is an audit event that persistence writes: publish it
		// with a guarantee instead of the best-effort (droppable) path
		// (audit U-07).
		ctx, cancel := context.WithTimeout(m.kc.Context(), 5*time.Second)
		err := m.kc.Bus().PublishWith(ctx, kernel.Message{
			Topic:   kernel.TopicAgentRegistered,
			Payload: hostID,
			Source:  "heartbeat",
		}, kernel.DeliveryGuaranteed)
		cancel()
		if err != nil {
			logger.WithComponent("heartbeat").Warn("agent registration event not delivered", "host_id", hostID, "error", err)
		}
	}

	logger.WithComponent("heartbeat").Info("agent registered", "host_id", hostID, "hostname", hostname)
}

// BindAgentCert binds hostID to the presented mTLS certificate fingerprint on
// first registration (one certificate, one identity). An empty fingerprint
// (mTLS disabled, development only) always succeeds and stores nothing.
func (m *Module) BindAgentCert(hostID, fingerprint string) bool {
	if fingerprint == "" {
		return true // mTLS disabled — no binding (development mode)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revoked == nil {
		m.revoked = make(map[string]kernel.RevokedCertInfo)
	}
	if _, ok := m.revoked[fingerprint]; ok {
		// Defense in depth: the Register handler rejects revoked certs with
		// an explicit message; this guard keeps the invariant even if a
		// future caller forgets to check first.
		logger.WithComponent("heartbeat").Warn("registration rejected: certificate fingerprint revoked",
			"host_id", hostID, "fingerprint", shortFP(fingerprint))
		return false
	}
	if m.agents == nil {
		m.agents = make(map[string]*kernel.AgentRecord)
	}

	// The fingerprint must not already belong to another host.
	for id, rec := range m.agents {
		if id != hostID && rec.CertFingerprint == fingerprint {
			logger.WithComponent("heartbeat").Warn("cert fingerprint already bound to another host",
				"host_id", hostID, "other_host", id, "fingerprint", shortFP(fingerprint))
			return false
		}
	}

	rec := m.agents[hostID]
	if rec == nil {
		rec = &kernel.AgentRecord{HostID: hostID}
		m.agents[hostID] = rec
	}
	if rec.CertFingerprint != "" && rec.CertFingerprint != fingerprint {
		logger.WithComponent("heartbeat").Warn("host already bound to a different certificate",
			"host_id", hostID, "old_fingerprint", shortFP(rec.CertFingerprint), "new_fingerprint", shortFP(fingerprint))
		return false
	}
	rec.CertFingerprint = fingerprint
	m.saveIdentityLocked()
	return true
}

// shortFP shortens a certificate fingerprint for log output without panicking
// on short test values.
func shortFP(fp string) string {
	if len(fp) <= 12 {
		return fp
	}
	return fp[:12] + "..."
}

// VerifyAgentCert checks the connecting certificate fingerprint matches the
// one bound to hostID. Returns true when hostID has no binding yet (first
// contact, BindAgentCert will establish it) or the fingerprints match. An
// empty fingerprint (no mTLS) always verifies. A revoked fingerprint never
// verifies, regardless of binding (audit I-03).
// VerifyAgentCertStrict requires an existing host→certificate binding (no
// first-contact allowance). Audit D-03: authorization must not treat an
// unbound host as "trusted".
func (m *Module) VerifyAgentCertStrict(hostID, fingerprint string) bool {
	if fingerprint == "" {
		return true // mTLS disabled — no binding to check (development)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.revoked[fingerprint]; ok {
		return false
	}
	rec := m.agents[hostID]
	return rec != nil && rec.CertFingerprint != "" && rec.CertFingerprint == fingerprint
}

func (m *Module) VerifyAgentCert(hostID, fingerprint string) bool {
	if fingerprint == "" {
		return true // mTLS disabled — no verification (development mode)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, ok := m.revoked[fingerprint]; ok {
		return false
	}
	rec := m.agents[hostID]
	if rec == nil || rec.CertFingerprint == "" {
		return true // not bound yet
	}
	return rec.CertFingerprint == fingerprint
}

// IsCertRevoked reports whether the certificate fingerprint has been revoked.
// An empty fingerprint (no mTLS) is never revoked.
func (m *Module) IsCertRevoked(fingerprint string) bool {
	if fingerprint == "" {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	_, ok := m.revoked[fingerprint]
	return ok
}

// RevokeCert revokes a certificate fingerprint (audit I-03) and unbinds any
// host currently bound to it, so the host can re-register with a freshly
// issued certificate. The revocation is persisted and enforced at every
// identity checkpoint (Register / Heartbeat / VerifyAgentCert).
func (m *Module) RevokeCert(fingerprint, reason string) error {
	if fingerprint == "" {
		return fmt.Errorf("cannot revoke an empty fingerprint (mTLS disabled)")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.revoked == nil {
		m.revoked = make(map[string]kernel.RevokedCertInfo)
	}
	if _, ok := m.revoked[fingerprint]; ok {
		return fmt.Errorf("certificate fingerprint already revoked")
	}
	m.revoked[fingerprint] = kernel.RevokedCertInfo{
		Fingerprint: fingerprint,
		Reason:      reason,
		RevokedAt:   time.Now().UTC(),
	}

	// Unbind every host currently bound to the revoked certificate. The
	// revoked fingerprint itself stays rejected, so only a freshly issued
	// certificate can re-establish the identity.
	var unbound []string
	for id, rec := range m.agents {
		if rec.CertFingerprint == fingerprint {
			rec.CertFingerprint = ""
			unbound = append(unbound, id)
		}
	}

	m.saveRevokedLocked()
	m.saveIdentityLocked()
	if len(unbound) > 0 {
		logger.WithComponent("heartbeat").Warn("certificate revoked, identity unbound",
			"fingerprint", shortFP(fingerprint), "hosts", strings.Join(unbound, ","))
	}
	logger.WithComponent("heartbeat").Info("certificate revoked",
		"fingerprint", shortFP(fingerprint), "reason", reason)
	return nil
}

// UnrevokeCert removes a fingerprint from the revocation list — the recovery
// path for a mistaken revocation. The certificate becomes usable again; any
// host it was bound to must re-register (first contact re-binds).
func (m *Module) UnrevokeCert(fingerprint string) error {
	if fingerprint == "" {
		return fmt.Errorf("cannot unrevoke an empty fingerprint")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.revoked[fingerprint]; !ok {
		return fmt.Errorf("certificate fingerprint is not revoked")
	}
	delete(m.revoked, fingerprint)
	m.saveRevokedLocked()
	logger.WithComponent("heartbeat").Info("certificate unrevoked", "fingerprint", shortFP(fingerprint))
	return nil
}

// ListRevokedCerts returns all revoked fingerprints, oldest first.
func (m *Module) ListRevokedCerts() []kernel.RevokedCertInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sortedRevokedLocked()
}

// ResetIdentityBindings clears every host↔certificate-fingerprint binding and
// persists the empty state. This is the recovery path for a certificate-fleet
// rebuild (CA replacement / mass cert rotation): the old bindings would
// otherwise anchor each host to an obsolete certificate and block
// re-registration with freshly issued ones (A-1 cluster incident). After the
// reset, every agent's next registration re-binds first-contact style.
//
// The revocation list is deliberately NOT touched: revocations are an
// independent security ledger (audit I-03) and must survive a binding reset —
// a revoked certificate stays rejected even when all bindings are cleared.
// Operators who rotate the whole CA and want old certs rejected should revoke
// them explicitly (RevokeCert / `cert revoke`) either before or after this
// reset.
//
// Returns the number of bindings cleared.
func (m *Module) ResetIdentityBindings() (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.identityPath == "" {
		return 0, fmt.Errorf("identity bindings not initialized (no data dir)")
	}
	cleared := 0
	for id, rec := range m.agents {
		if rec.CertFingerprint != "" {
			rec.CertFingerprint = ""
			cleared++
			logger.WithComponent("heartbeat").Info("identity binding cleared",
				"host_id", id)
		}
	}
	m.saveIdentityLocked()
	logger.WithComponent("heartbeat").Info("identity bindings reset",
		"cleared", cleared, "path", m.identityPath)
	return cleared, nil
}

func (m *Module) GetAgent(hostID string) *kernel.AgentRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.agents[hostID]
}

func (m *Module) ListAgents() []*kernel.AgentRecord {
	m.mu.RLock()
	defer m.mu.RUnlock()

	agents := make([]*kernel.AgentRecord, 0, len(m.agents))
	for _, a := range m.agents {
		agents = append(agents, a)
	}
	return agents
}

func (m *Module) IsAlive(hostID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	agent, ok := m.agents[hostID]
	if !ok {
		return false
	}
	return agent.Active && time.Since(agent.LastSeen) < m.timeout
}

func (m *Module) monitorLoop() {
	defer func() {
		if r := recover(); r != nil {
			logger.WithComponent("heartbeat").Error("monitorLoop panic recovered", "panic", r)
		}
	}()

	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.kc.Context().Done():
			return
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.checkTimeouts()
		}
	}
}

func (m *Module) checkTimeouts() {
	m.mu.RLock()
	now := time.Now()
	var timedOut []string
	for id, agent := range m.agents {
		// Records restored from the persisted identity file have a zero
		// LastSeen until the agent actually connects. They are anchors, not
		// live agents: do not mark them timed out on kernel start.
		if agent.LastSeen.IsZero() {
			continue
		}
		if now.Sub(agent.LastSeen) > m.timeout {
			timedOut = append(timedOut, id)
		}
	}
	m.mu.RUnlock()

	for _, id := range timedOut {
		if m.kc != nil {
			ctx, cancel := context.WithTimeout(m.kc.Context(), 5*time.Second)
			err := m.kc.Bus().PublishWith(ctx, kernel.Message{
				Topic:   kernel.TopicAgentTimeout,
				Payload: id,
				Source:  "heartbeat",
			}, kernel.DeliveryGuaranteed)
			cancel()
			if err != nil {
				logger.WithComponent("heartbeat").Warn("agent timeout event not delivered", "host_id", id, "error", err)
			}
			if m.kc.Extensions() != nil {
				m.kc.Extensions().Execute(m.kc.Context(), "heartbeat.agent_timeout", map[string]interface{}{
					"host_id": id,
				})
			}
		}
		logger.WithComponent("heartbeat").Warn("agent timed out", "host_id", id)

		// M1 生命周期 (P0-1 修复): 超时即注销拓扑节点, 清除其传播边,
		// 避免下线主机的风险扩散永续残留 (审计 T17)。身份绑定保留
		// (拓扑活性与身份锚定分离); agent 恢复后由 comms 的 NetworkInfo
		// 处理重新 RecordTopology 自愈。
		topology.DeleteTopology(id)

		m.mu.Lock()
		if agent, ok := m.agents[id]; ok {
			agent.Active = false
		}
		m.mu.Unlock()
	}

	m.pruneDeadAgents()
}

func (m *Module) pruneDeadAgents() {
	m.mu.Lock()
	defer m.mu.Unlock()

	cutoff := time.Now().Add(-1 * time.Hour)
	for id, agent := range m.agents {
		// Identity anchors (host_id ↔ cert-fingerprint bindings) must never be
		// pruned by liveness tracking: they are permanent until explicitly
		// revoked. Deleting the record here would drop the CertFingerprint from
		// memory, letting any certificate re-bind the host on next registration
		// (the persisted file would then be silently overwritten — the very
		// impersonation the binding exists to stop).
		if agent.CertFingerprint != "" {
			continue
		}
		if !agent.Active && agent.LastSeen.Before(cutoff) {
			delete(m.agents, id)
			if m.kc != nil && m.kc.Extensions() != nil {
				m.kc.Extensions().Execute(m.kc.Context(), "heartbeat.agent_pruned", map[string]interface{}{
					"host_id":   id,
					"last_seen": agent.LastSeen.Format(time.RFC3339),
				})
			}
			logger.WithComponent("heartbeat").Info("pruned dead agent", "host_id", id, "last_seen", agent.LastSeen.Format(time.RFC3339))
		}
	}
}
