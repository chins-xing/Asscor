package federation

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/chins-xing/asscor/internal/kernel"
	"github.com/chins-xing/asscor/internal/logger"
)

// procClient 是内核侧到联邦子进程的 JSON-Lines RPC 客户端。
// 串行化请求（子进程是单线程循环），带超时与故障清理。
type procClient struct {
	mu     sync.Mutex
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	nextID int
}

func startProcClient(path string) (*procClient, error) {
	cmd := exec.Command(path)
	// The federation child owns the memory-heavy HTTP surface (5099). Keep its
	// Go heap soft-bounded and mark it OOM-preferred so the kernel (50051/50052)
	// survives a malicious federation request; the supervisor then restarts it.
	cmd.Env = append(os.Environ(), "GOMEMLIMIT=512MiB")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	isolateChild(cmd.Process.Pid)
	return &procClient{cmd: cmd, stdin: stdin, stdout: bufio.NewReaderSize(stdout, 1<<20)}, nil
}

func isolateChild(pid int) {
	path := fmt.Sprintf("/proc/%d/oom_score_adj", pid)
	if err := os.WriteFile(path, []byte("1000"), 0o644); err != nil {
		logger.WithComponent("federation").Warn("cannot set child oom_score_adj", "pid", pid, "error", err)
	}
	isolateCgroup(pid)
}

func isolateCgroup(pid int) {
	// cgroup v2: hard memory ceiling for the federation child. The kernel's
	// 50051/50052 stay in the parent cgroup, so a federation OOM kills only
	// this child; the supervisor restarts it.
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		return
	}
	dir := "/sys/fs/cgroup/asscor-federation"
	if err := os.MkdirAll(dir, 0o755); err != nil {
		logger.WithComponent("federation").Warn("cannot create federation cgroup", "error", err)
		return
	}
	// Best-effort enable the memory controller in the parent.
	_ = os.WriteFile("/sys/fs/cgroup/cgroup.subtree_control", []byte("+memory"), 0o644)
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte("768M"), 0o644); err != nil {
		logger.WithComponent("federation").Warn("cannot set federation memory.max", "error", err)
		return
	}
	_ = os.WriteFile(filepath.Join(dir, "memory.swap.max"), []byte("0"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "pids.max"), []byte("64"), 0o644)
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(fmt.Sprintf("%d", pid)), 0o644); err != nil {
		logger.WithComponent("federation").Warn("cannot attach federation child to cgroup", "pid", pid, "error", err)
	}
}

func (c *procClient) call(method string, params any, out any, timeout time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmd == nil {
		return fmt.Errorf("federation child not running")
	}
	c.nextID++
	id := c.nextID
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		raw = b
	}
	req := rpcRequest{ID: id, Method: method, Params: raw}
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := c.stdin.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("write child: %w", err)
	}
	type readResult struct {
		b   []byte
		err error
	}
	ch := make(chan readResult, 1)
	go func() {
		b, err := c.stdout.ReadBytes('\n')
		ch <- readResult{b, err}
	}()
	var got readResult
	select {
	case got = <-ch:
	case <-time.After(timeout):
		c.killLocked()
		return fmt.Errorf("federation child timeout on %s", method)
	}
	if got.err != nil {
		c.killLocked()
		return fmt.Errorf("read child: %w", got.err)
	}
	var resp rpcResponse
	if err := json.Unmarshal(got.b, &resp); err != nil {
		return fmt.Errorf("decode child response: %w", err)
	}
	if resp.Error != "" {
		return fmt.Errorf("child: %s", resp.Error)
	}
	if out != nil && len(resp.Result) > 0 {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("decode child result: %w", err)
		}
	}
	return nil
}

func (c *procClient) abort() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.killLocked()
}

func (c *procClient) killLocked() {
	if c.cmd != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
		c.cmd = nil
	}
}

// Close 发送 shutdown 并回收子进程。
func (c *procClient) Close() {
	_ = c.call(methodShutdown, nil, nil, time.Second)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cmd != nil {
		_ = c.cmd.Wait()
		c.cmd = nil
	}
}

// Proxy 是进程隔离模式的 kernel.Plugin：内核只启动/喂数据/查询子进程，
// 联邦的 master/node 逻辑与全部 HTTP 处理都在子进程里。
type Proxy struct {
	mu         sync.Mutex
	state      kernel.PluginState
	kc         kernel.KernelContext
	cfg        Config
	cfgErr     error
	cfgObj     interface{}
	client     *procClient
	path       string
	started    time.Time
	lastErr    error
	stopCh     chan struct{}
	stopClosed bool
	restarts   int
	wg         sync.WaitGroup
}

// NewProxy 构建进程隔离代理（进程模式由 -tags federation_proc 选择）。
func NewProxy() *Proxy {
	p := &Proxy{state: kernel.PluginUnregistered, cfg: Defaults(), path: childPath()}
	setCurrentAPI(p)
	return p
}

func childPath() string {
	if v := os.Getenv("ASSCOR_FEDERATION_CHILD"); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), "federation-mod")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "federation-mod"
}

func (p *Proxy) Info() kernel.PluginInfo {
	return kernel.PluginInfo{
		Name:        "federation",
		Version:     PluginVersion,
		Description: "T4 federation extension (process-isolated): kernel proxy + out-of-process master/node",
		Author:      "ASSCOR Core Team",
	}
}

func (p *Proxy) Dependencies() []kernel.PluginDependency {
	return []kernel.PluginDependency{{Name: "assessor"}}
}

func (p *Proxy) Priority() int { return 95 }

func (p *Proxy) Init(ctx context.Context, kc kernel.KernelContext) error {
	p.mu.Lock()
	p.kc = kc
	p.state = kernel.PluginInitialized
	p.mu.Unlock()

	var cfgObj interface{}
	if kc != nil {
		if c := kc.GetConfigObj(); c != nil {
			cfgObj = unwrapConfig(c)
		}
	}
	cfg, err := ParseConfig(configGetter(cfgObj))
	p.mu.Lock()
	p.cfgObj = cfgObj
	p.cfg = cfg
	p.cfgErr = err
	if err != nil {
		p.cfg.Role = RoleOff
	}
	p.mu.Unlock()
	if err != nil {
		logger.WithComponent("federation").Warn("process mode: bad [federation] config, staying off", "error", err)
	}
	return nil
}

func (p *Proxy) Start(ctx context.Context) error {
	p.mu.Lock()
	cfg := p.cfg
	p.stopCh = make(chan struct{})
	p.stopClosed = false
	p.started = time.Now()
	p.state = kernel.PluginStarted
	p.mu.Unlock()
	if cfg.Role == RoleOff {
		return nil
	}

	// First attempt is best-effort: the supervisor below retries with
	// backoff, so a child that cannot start yet does not take the kernel down.
	if client, err := startAndConfigure(p.path, cfg); err != nil {
		p.setErr(err)
		logger.WithComponent("federation").Warn("process mode: initial child start failed; supervisor will retry", "path", p.path, "error", err)
	} else {
		p.mu.Lock()
		p.client = client
		p.mu.Unlock()
		logger.WithComponent("federation").Info("federation process started", "child", p.path, "role", cfg.Role, "pid", client.cmd.Process.Pid)
	}

	p.wg.Add(1)
	go p.pushLoop(cfg)
	p.wg.Add(1)
	go p.supervise(cfg)
	return nil
}

func configureParams(cfg Config) ConfigureParams {
	return ConfigureParams{
		Role:              string(cfg.Role),
		NodeID:            cfg.NodeID,
		MasterURL:         cfg.MasterURL,
		ListenAddr:        cfg.ListenAddr,
		Token:             cfg.Token,
		WriteToken:        cfg.WriteToken,
		NodeSecret:        cfg.NodeSecret,
		NodeSecrets:       cfg.NodeSecrets,
		AllowedNodes:      cfg.AllowedNodes,
		TLSCert:           cfg.TLSCert,
		TLSKey:            cfg.TLSKey,
		TLSCA:             cfg.TLSCA,
		ReportIntervalSec: cfg.ReportIntervalSec(),
	}
}

func startAndConfigure(path string, cfg Config) (*procClient, error) {
	client, err := startProcClient(path)
	if err != nil {
		return nil, err
	}
	if err := client.call(methodConfigure, configureParams(cfg), nil, 5*time.Second); err != nil {
		client.abort()
		return nil, fmt.Errorf("configure child: %w", err)
	}
	return client, nil
}

// supervise keeps the child alive. It probes with ping and restarts with
// exponential backoff (1s → 60s). Stops when the plugin stops.
func (p *Proxy) supervise(cfg Config) {
	defer p.wg.Done()
	backoff := time.Second
	for {
		select {
		case <-p.stopCh:
			return
		case <-time.After(2 * time.Second):
		}

		p.mu.Lock()
		client := p.client
		p.mu.Unlock()
		if client != nil {
			if err := client.call(methodPing, nil, nil, 2*time.Second); err == nil {
				backoff = time.Second
				continue
			} else {
				p.setErr(err)
				logger.WithComponent("federation").Warn("process mode: child unhealthy; restarting", "error", err)
			}
			p.mu.Lock()
			if p.client == client {
				p.client = nil
			}
			p.mu.Unlock()
			client.abort()
		}

		for {
			select {
			case <-p.stopCh:
				return
			default:
			}
			newClient, err := startAndConfigure(p.path, cfg)
			if err == nil {
				select {
				case <-p.stopCh:
					newClient.abort()
					return
				default:
				}
				p.mu.Lock()
				p.client = newClient
				p.lastErr = nil
				p.started = time.Now()
				p.restarts++
				p.mu.Unlock()
				p.pushSnapshot()
				logger.WithComponent("federation").Info("process mode: child restarted", "restarts", p.restartCount())
				backoff = time.Second
				break
			}
			p.setErr(fmt.Errorf("restart child: %w", err))
			logger.WithComponent("federation").Warn("process mode: child restart failed", "backoff", backoff, "error", err)
			select {
			case <-p.stopCh:
				return
			case <-time.After(backoff):
			}
			if backoff < 60*time.Second {
				backoff *= 2
				if backoff > 60*time.Second {
					backoff = 60 * time.Second
				}
			}
		}
	}
}

func (p *Proxy) restartCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.restarts
}

// pushLoop 周期把内核快照推给子进程（进程隔离下这是唯一的数据入口）。
func (p *Proxy) pushLoop(cfg Config) {
	defer p.wg.Done()
	interval := cfg.SnapshotInterval
	if interval <= 0 {
		interval = cfg.ReportInterval
	}
	if interval <= 0 {
		interval = time.Duration(DefaultReportIntervalSec) * time.Second
	}
	if interval < 2*time.Second {
		interval = 2 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	p.pushSnapshot()
	for {
		select {
		case <-p.stopCh:
			return
		case <-t.C:
			p.pushSnapshot()
		}
	}
}

func (p *Proxy) pushSnapshot() {
	p.mu.Lock()
	client := p.client
	kc := p.kc
	cfg := p.cfg
	p.mu.Unlock()
	if client == nil {
		return
	}
	report := BuildNodeReport(kc, cfg)
	hosts, policies, known := localFactsFromTopology()
	params := SnapshotParams{
		Report:       report,
		Hosts:        hosts,
		Policies:     policies,
		PolicyKnown:  known,
		CapturedUnix: time.Now().Unix(),
	}
	if err := client.call(methodSnapshot, params, nil, 5*time.Second); err != nil {
		p.setErr(err)
		logger.WithComponent("federation").Warn("process mode: snapshot push failed", "error", err)
	}
}

func (p *Proxy) Reload(ctx context.Context, kc kernel.KernelContext) error {
	if err := p.Stop(ctx); err != nil {
		return err
	}
	if err := p.Init(ctx, kc); err != nil {
		return err
	}
	return p.Start(ctx)
}

func (p *Proxy) Stop(ctx context.Context) error {
	p.setState(kernel.PluginStopping)
	p.mu.Lock()
	ch := p.stopCh
	if ch != nil && !p.stopClosed {
		p.stopClosed = true
		close(ch)
	}
	p.mu.Unlock()
	p.wg.Wait()
	// The supervisor may have installed a replacement while Stop was waiting.
	p.mu.Lock()
	client := p.client
	p.client = nil
	p.mu.Unlock()
	if client != nil {
		client.Close()
	}
	p.setState(kernel.PluginStopped)
	return nil
}

func (p *Proxy) State() kernel.PluginState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

func (p *Proxy) HealthCheck(ctx context.Context) error {
	p.mu.Lock()
	client := p.client
	err := p.lastErr
	role := p.cfg.Role
	p.mu.Unlock()
	if role == RoleOff {
		return nil
	}
	if client == nil {
		if err != nil {
			return fmt.Errorf("federation child unavailable: %w", err)
		}
		return fmt.Errorf("federation child not running")
	}
	if err := client.call(methodPing, nil, nil, 2*time.Second); err != nil {
		return fmt.Errorf("federation child unhealthy: %w", err)
	}
	return nil
}

func (p *Proxy) setState(s kernel.PluginState) {
	p.mu.Lock()
	p.state = s
	p.mu.Unlock()
}

func (p *Proxy) setErr(err error) {
	p.mu.Lock()
	p.lastErr = err
	p.mu.Unlock()
}

func (p *Proxy) FederationRole() Role {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.Role
}

func (p *Proxy) FederationStatus() Status {
	p.mu.Lock()
	client := p.client
	cfg := p.cfg
	cfgErr := p.cfgErr
	started := p.started
	lastErr := p.lastErr
	p.mu.Unlock()
	if cfgErr != nil {
		cfg.Role = RoleOff
	}
	st := Status{
		Role:              cfg.Role,
		NodeID:            cfg.NodeID,
		MasterURL:         cfg.MasterURL,
		ReportIntervalSec: cfg.ReportIntervalSec(),
		ConfigError:       errString(cfgErr),
		Running:           client != nil,
	}
	if !started.IsZero() {
		t := started
		st.StartedAt = &t
	}
	if cfg.Role == RoleMaster {
		st.ListenAddr = cfg.ListenAddr
	}
	if client == nil {
		_ = lastErr
		return st
	}
	var child Status
	if err := client.call(methodStatus, nil, &child, 3*time.Second); err != nil {
		st.ConfigError = err.Error()
		return st
	}
	return child
}

func (p *Proxy) MergedCheck(src, dst string) (any, error) {
	p.mu.Lock()
	client := p.client
	p.mu.Unlock()
	if client == nil {
		return nil, fmt.Errorf("federation 子进程未运行")
	}
	var res MergedCheck
	if err := client.call(methodCheck, CheckParams{Src: src, Dst: dst}, &res, 5*time.Second); err != nil {
		return nil, err
	}
	return &res, nil
}

func (p *Proxy) ExportMerged() (any, error) {
	p.mu.Lock()
	client := p.client
	p.mu.Unlock()
	if client == nil {
		return nil, fmt.Errorf("federation 子进程未运行")
	}
	var exp TopologyExport
	if err := client.call(methodExport, nil, &exp, 5*time.Second); err != nil {
		return nil, err
	}
	return exp, nil
}

func (p *Proxy) ReportNow(ctx context.Context) error {
	p.mu.Lock()
	client := p.client
	p.mu.Unlock()
	if client == nil {
		return fmt.Errorf("federation 子进程未运行")
	}
	p.pushSnapshot()
	return client.call(methodReportNow, nil, nil, 5*time.Second)
}
