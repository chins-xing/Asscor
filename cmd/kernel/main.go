package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/chins-xing/asscor/internal/adapter"
	"github.com/chins-xing/asscor/internal/checks"
	"github.com/chins-xing/asscor/internal/cli"
	"github.com/chins-xing/asscor/internal/config"
	"github.com/chins-xing/asscor/internal/extmgr"
	"github.com/chins-xing/asscor/internal/integrity"
	"github.com/chins-xing/asscor/internal/kernel"
	"github.com/chins-xing/asscor/internal/logger"
	"github.com/chins-xing/asscor/internal/resilience"
	"github.com/chins-xing/asscor/internal/securemode"
	"github.com/chins-xing/asscor/internal/topology"
	"github.com/chins-xing/asscor/internal/version"
)

func main() {
	configPath := flag.String("config", "config.ini", "configuration file path")
	listenAddr := flag.String("listen", ":50051", "microkernel listen address")
	noMTLS := flag.Bool("no-mtls", false, "disable mTLS (DEVELOPMENT ONLY — not for production)")
	certDir := flag.String("cert-dir", "certs", "TLS certificate directory")
	verifyCerts := flag.Bool("verify-certs", false, "verify certificate chain consistency and exit")
	forceRegenCerts := flag.Bool("force-regen-certs", false, "force regenerate all TLS certificates")
	daemon := flag.Bool("daemon", false, "run as background daemon")
	pidFile := flag.String("pid-file", "", "PID file path (default: ASSCOR-kernel.pid in current directory)")
	showVersion := flag.Bool("version", false, "display version and exit")
	install := flag.Bool("install", false, "install as systemd service (requires root)")
	uninstall := flag.Bool("uninstall", false, "remove systemd service and stop kernel")
	upgrade := flag.Bool("upgrade", false, "upgrade existing installation in-place (requires root)")
	checkInstall := flag.Bool("check-install", false, "verify installation and exit")
	installPath := flag.String("install-path", "/opt/asscor", "installation target directory")
	cliConnect := flag.String("cli", "", "connect to CLI socket (unix socket path, e.g. /opt/asscor/asscor-cli.sock)")
	logFormat := flag.String("log-format", "json", "log format: json, text")
	logLevel := flag.String("log-level", "info", "log level: debug, info, warn, error")
	logOutput := flag.String("log-output", "stderr", "log output: stderr, stdout, or file path")
	// 多 agent（一 CT 一 agent、按需拆 CT）需要**每个 agent 一张客户端证书**：
	// kernel 把 host-id 与 mTLS 证书指纹绑定（BindAgentCert），共用同一张 agent.crt
	// 会让第二个 agent 注册时报 `certificate identity conflict`。
	// 这两个开关只做一件事：用现有 CA（--cert-dir 下的 ca.crt/ca.key）为指定 host-id
	// 签一张客户端证书并退出 —— 不影响正在运行的 kernel。
	issueAgentCert := flag.String("issue-agent-cert", "",
		"issue a per-agent client certificate for the given host id (uses ca.crt/ca.key in --cert-dir) and exit")
	issueOutDir := flag.String("issue-out", "",
		"output directory for --issue-agent-cert (default: --cert-dir)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("ASSCOR Kernel %s (SSAM %s)\n", version.ASSCORVersion, version.SSAMVersion)
		os.Exit(0)
	}

	if *issueAgentCert != "" {
		if err := issueAgentCertificate(*certDir, *issueAgentCert, *issueOutDir); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: issue agent certificate: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *install {
		if err := cli.InstallKernel(*installPath); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: install failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "ASSCOR kernel installed successfully at %s\n", *installPath)
		fmt.Fprintf(os.Stderr, "Run: sudo systemctl start asscor-kernel\n")
		os.Exit(0)
	}
	if *uninstall {
		if err := cli.UninstallKernel(*installPath); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: uninstall failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "ASSCOR kernel uninstalled successfully\n")
		os.Exit(0)
	}
	if *checkInstall {
		if err := cli.CheckKernelInstall(*installPath); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "OK: installation verified at %s\n", *installPath)
		os.Exit(0)
	}
	if *upgrade {
		if err := cli.UpgradeKernel(*installPath); err != nil {
			fmt.Fprintf(os.Stderr, "UPGRADE FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Upgrade to %s complete\n", version.ASSCORVersion)
		os.Exit(0)
	}
	if *cliConnect != "" {
		runCLIClient(*cliConnect)
		os.Exit(0)
	}

	resolvedConfigPath := *configPath
	if abs, err := filepath.Abs(*configPath); err == nil {
		resolvedConfigPath = abs
	}

	logCfg := logger.Config{
		Format: *logFormat,
		Level:  *logLevel,
		Output: *logOutput,
	}
	logger.Init(logCfg)
	log := logger.WithComponent("kernel")

	if *daemon {
		if err := daemonize(*pidFile); err != nil {
			log.Error("failed to daemonize", "error", err)
			os.Exit(1)
		}
		return
	}

	if *noMTLS {
		log.Warn("mTLS is DISABLED — this mode is intended for development only, do not use in production")
	}

	if *forceRegenCerts {
		certDirPath := *certDir
		fmt.Fprintf(os.Stderr, "Force regenerating all certificates in %s\n", certDirPath)
		if err := os.RemoveAll(certDirPath); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: cannot remove cert dir: %v\n", err)
			os.Exit(1)
		}
		tlsCfg := setupTLS(certDirPath)
		if tlsCfg == nil {
			fmt.Fprintf(os.Stderr, "ERROR: failed to generate certificates\n")
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "Certificates regenerated successfully.\n")
		return
	}

	if *verifyCerts {
		certDirPath := *certDir
		ok := verifyCertificates(certDirPath)
		if !ok {
			os.Exit(1)
		}
		return
	}

	cfg, err := config.Load(resolvedConfigPath)
	if err != nil {
		log.Warn("cannot load config, using defaults", "path", resolvedConfigPath, "error", err)
		cfg = config.Default()
	}

	// Load integrity module configuration. Users can disable individual
	// protection layers via [integrity] in config.ini to tune the balance
	// between security and single-binary deployment simplicity.
	ac := cfg.AdapterConfig
	integrity.EnableSigning(ac["integrity.sign_assessment"] != "false")
	integrity.EnableAlgoVerify(ac["integrity.verify_algo"] != "false")
	integrity.EnableAntiDebug(ac["integrity.anti_debug"] == "true")
	// Audit M-3: persist the assessment signing key under the configured cert
	// dir (not a cwd-relative "certs") so systemd restarts reuse the same key.
	integrity.SetKeyDir(*certDir)

	// Production mTLS enforcement (attack-surface hardening): [comms]
	// require_mtls (default true) forbids starting with --no-mtls. mTLS can
	// only be disabled by explicitly setting require_mtls=false in config.ini,
	// which is intended for isolated development environments only.
	if *noMTLS && config.RequireMTLS(ac) {
		log.Error("refusing to start: --no-mtls is set but config requires mTLS ([comms] require_mtls=true); set require_mtls=false only for isolated development environments")
		os.Exit(1)
	}

	// gRPC plaintext refusal (attack-surface hardening, mirrors --no-mtls):
	// enabling the gRPC server without TLS while mTLS is required would expose
	// an unauthenticated management API (Register/ExecuteCommand) on the
	// configured listen address. Refuse to start instead of silently serving
	// plaintext — set grpc.tls_enabled=true (or require_mtls=false in isolated
	// dev only). The gRPC server is off by default, so this only fires when an
	// operator explicitly enables it without TLS.
	if grpcEnabled(ac) && !grpcTLSEnabled(ac) && config.RequireMTLS(ac) {
		log.Error("refusing to start: grpc.enabled requires grpc.tls_enabled when [comms] require_mtls=true; enable gRPC TLS or leave gRPC disabled (isolated dev may set require_mtls=false)")
		os.Exit(1)
	}

	// Bridge resilience → integrity: sign incident reports for audit trail.
	resilience.SetSignCallback(func(payload string) {
		integrity.GetSigner().Sign(nil) // placeholder: actual signing via assessment result
		_ = payload
	})

	// Register user-defined checks from config.ini (no Go code needed).
	// Example: [user_check.mysql] id=CU-001 command="systemctl is-active mysqld"
	// Registration is assembled here at the composition root (internal/config
	// stays a pure parser; checks.Register is idempotent per ID).
	for _, item := range config.ParseUserChecks(cfg.AdapterConfig) {
		checks.Register(item)
	}
	adapter.RegisterScriptAdapters(cfg.AdapterConfig)

	log.Info("ASSCOR kernel starting",
		"version", version.ASSCORVersion,
		"ssam", version.SSAMVersion,
		"config", resolvedConfigPath,
		"integrity_sign", integrity.IsSigningEnabled(),
		"integrity_algo", integrity.IsAlgoVerifyEnabled(),
		"integrity_anti_debug", integrity.IsAntiDebugEnabled(),
	)

	if cfgLogLevel := cfg.AdapterConfig["log.level"]; cfgLogLevel != "" && *logLevel == "info" {
		logCfg.Level = cfgLogLevel
		logger.Init(logCfg)
	}
	if cfgLogFormat := cfg.AdapterConfig["log.format"]; cfgLogFormat != "" && *logFormat == "json" {
		logCfg.Format = cfgLogFormat
		logger.Init(logCfg)
	}
	if cfgLogOutput := cfg.AdapterConfig["log.output"]; cfgLogOutput != "" && *logOutput == "stderr" {
		logCfg.Output = cfgLogOutput
		logger.Init(logCfg)
	}

	configureResilience(cfg)

	k := kernel.NewKernel()
	k.SetConfigObj(cfg)

	// 审查 R-1：拓扑实现通过装配期注入，微内核不再 import 拓扑实现包。
	kernel.SetTopologyLookup(func(hostID string) []string {
		return topology.GetTopology()[hostID]
	})

	k.SetConfig("config_path", resolvedConfigPath)
	k.SetConfig("listen_addr", *listenAddr)
	k.SetConfig("cert_dir", *certDir)

	interceptorKeys := []string{
		"rate_limit_enabled", "rate_limit_per_sec", "rate_limit_burst",
		"circuit_breaker_enabled", "circuit_breaker_ratio",
		"circuit_breaker_min_req", "circuit_breaker_timeout_s",
		"audit_log_enabled",
	}
	for _, key := range interceptorKeys {
		if val := cfg.AdapterConfig["interceptor."+key]; val != "" {
			k.SetConfig("interceptor."+key, val)
		}
	}

	k.Container().BindNamed("config", (*config.Config)(nil), cfg)

	scoringEngine := newScoringEngine(cfg)

	// Wire SSAM as an ASSCOR plugin engine (if not in legacy mode).
	// SSAM depends on the AssessorEngine interface defined by the kernel.
	if scoringEngine != nil {
		if cfg.ScoringEngine != "legacy" {
			if ssamAdapter := newSSAMEngineAdapter(cfg); ssamAdapter != nil {
				scoringEngine.SetPluginEngine(ssamAdapter)
				log.Info("ssam engine adapter wired", "engine", ssamAdapter.Name())
			} else {
				log.Info("using built-in DynamicScoringEngine (engine build tag disabled)")
			}
		} else {
			log.Info("using built-in DynamicScoringEngine (legacy mode)")
		}

		k.Container().Bind((*kernel.ScoringEngineProvider)(nil), scoringEngine)
	}

	if prismEngine := newPrismEngine(cfg); prismEngine != nil {
		k.Container().Bind((*kernel.PrismEngineProvider)(nil), prismEngine)
	}

	assessor := newAssessor()
	if target, ok := assessor.(kernel.ATTACKInjectionTarget); ok {
		initATTACK(target)
	}
	policy := newPolicy()
	spc := newSPC()
	cti := newCTI()
	commander := newCommander()
	logCollector := newLogCollector()
	heartbeat := newHeartbeat()
	persistence := newPersistence(cfg.DataDir)
	concurrency := kernel.NewConcurrencyModule(10)
	configWatcher := kernel.NewConfigWatcherModule(resolvedConfigPath)
	adapterIntegration := kernel.NewAdapterIntegrationModule()
	sourceManager := newSourceManager()
	cliModule := cli.NewCLIModule()

	// Secure Mode: optional build-tag module. Off by default (initSecureMode
	// returns a nil controller); enable with -tags securemode. Startup is
	// fail-closed (spec §8.1): a corrupt marker, crash residue or half-state
	// refuses kernel startup instead of silently degrading to plaintext.
	secureCtrl, err := initSecureMode(k, cfg.DataDir, resolvedConfigPath)
	if err != nil {
		log.Error("secure mode init failed (fail-closed)", "error", err)
		os.Exit(1)
	}
	secureFatal := make(chan error, 1)
	if secureCtrl != nil {
		// Bind early so plugins (heartbeat secret reporting, later task) can
		// resolve the controller during their own Init/Start.
		k.Container().BindNamed("securemode", (*securemode.Controller)(nil), secureCtrl)
		// I-1: make `config reload` (SIGHUP / polling watcher) run-mode aware —
		// the reload source becomes the controller's decrypted guard instead of
		// the missing plaintext config.ini. Set BEFORE plugin Init so the
		// watcher records the correct watched file's mtime.
		wireSecureModeConfigLoader(configWatcher, secureCtrl, resolvedConfigPath)
		secureCtrl.OnIntegrityFailure = func(err error) {
			secureCtrl.MarkAgentsHalted()
			select {
			case secureFatal <- err:
			default:
			}
		}
		if secureCtrl.Mode == securemode.ModeRun {
			if err := secureCtrl.StartKernelIntegrityGuard(5*time.Second, secureCtrl.OnIntegrityFailure); err != nil {
				log.Error("secure mode kernel integrity guard failed", "error", err)
				os.Exit(1)
			}
		}
	}

	// Module-composition consistency (coupling audit 2026-09-03, F3): modules
	// may depend on hardening features implemented behind other build tags.
	// Enabling such a module without its dependency silently degrades to a
	// no-op stub (e.g. assessor without integrity -> unsigned results; comms
	// without resilience -> no circuit breaking). Warn loudly at startup so a
	// mis-configured build is visible instead of silent.
	if assessor != nil && !integrityFeatureEnabled() {
		log.Warn("assessor enabled but integrity build tag is OFF — assessment results will NOT be HMAC-signed (add -tags integrity for a hardened build)")
	}
	if assessor != nil && !resilienceFeatureEnabled() {
		log.Warn("assessor enabled but resilience build tag is OFF — check execution is not fault-isolated (add -tags resilience for a hardened build)")
	}

	if assessor != nil {
		k.Container().Bind((*kernel.AssessorInterface)(nil), assessor)
	}
	if spc != nil {
		k.Container().Bind((*kernel.SPCInterface)(nil), spc)
	}
	if commander != nil {
		k.Container().Bind((*kernel.CommanderInterface)(nil), commander)
	}
	if policy != nil {
		k.Container().Bind((*kernel.PolicyInterface)(nil), policy)
	}

	lifecycle := kernel.NewLifecycleEngine(k)

	plugins := []kernel.Plugin{concurrency, configWatcher, adapterIntegration, cliModule, lifecycle}
	var srdPlugin kernel.Plugin
	if srp := newSRDPlugin(); srp != nil {
		plugins = append(plugins, srp)
		srdPlugin = srp
	}
	// 扩展到插件列表（构建 tag 决定是否编译进来；cmd/kernel 不引用具体扩展包）。
	plugins = append(plugins, newExtensionPlugins()...)
	if p, ok := persistence.(kernel.Plugin); ok {
		plugins = append(plugins, p)
	}
	if sm, ok := sourceManager.(kernel.Plugin); ok {
		plugins = append(plugins, sm)
	}
	if lc, ok := logCollector.(kernel.Plugin); ok {
		plugins = append(plugins, lc)
	}
	if s, ok := spc.(kernel.Plugin); ok {
		plugins = append(plugins, s)
	}
	if se, ok := scoringEngine.(kernel.Plugin); ok {
		plugins = append(plugins, se)
	}
	if a, ok := assessor.(kernel.Plugin); ok {
		plugins = append(plugins, a)
	}
	if hb, ok := heartbeat.(kernel.Plugin); ok {
		plugins = append(plugins, hb)
	}
	if c, ok := commander.(kernel.Plugin); ok {
		plugins = append(plugins, c)
	}
	if p, ok := policy.(kernel.Plugin); ok {
		plugins = append(plugins, p)
	}
	if ct, ok := cti.(kernel.Plugin); ok {
		plugins = append(plugins, ct)
	}

	for _, p := range plugins {
		if err := k.RegisterPlugin(p); err != nil {
			log.Error("register plugin failed", "error", err)
			os.Exit(1)
		}
	}

	// Register all extension points at the platform level.
	// Point definitions are owned by ASSCOR; modules never call RegisterPoint.
	kernel.RegisterAllExtensionPoints(k.PlatformExtensionRegistry())

	// Bridge ExtensionManager to kernel Extension Points so installed extensions
	// can subscribe to the 89 extension points (assessor.*, spc.*, attck.*, etc.)
	if mgr := extmgr.GetManager(); mgr != nil {
		mgr.SetKernelExtensions(k.PlatformExtensionRegistry())
		// Wire the legacy engine-hook path so hook-type extensions can also
		// register directly on the assessment engine phases.
		if hr, ok := scoringEngine.(kernel.HookRegistrar); ok {
			mgr.SetAssessor(hr)
		}
	}

	// Algorithm integrity guard: verify the SSAM/Prism calibration constants
	// match the expected baseline (R2). Controlled by config.ini [integrity] verify_algo.
	// Disable via: [integrity] verify_algo = false
	if ok := integrity.VerifyAlgo(); !ok {
		log.Error("algorithm integrity verification FAILED — SSAM/Prism constants may be tampered")
	}

	// Anti-debug self-check (R5). Controlled by config.ini [integrity] anti_debug.
	// Enable via: [integrity] anti_debug = true (default: false)
	if integrity.IsAntiDebugEnabled() && integrity.IsDebugged() {
		log.Warn("debugger/tracer detected — runtime integrity compromised")
	}

	var tlsCfgForServer *tls.Config
	if !*noMTLS {
		tlsCfgForServer = setupTLS(*certDir)
	}

	// comms without resilience: the server-side handler execution (GuardGo,
	// error rate limiting) silently degrades to unprotected pass-throughs when
	// the resilience build tag is off (coupling audit 2026-09-03, F3).
	if commsFeatureEnabled() && !resilienceFeatureEnabled() {
		log.Warn("comms enabled but resilience build tag is OFF — handler execution is not fault-isolated (add -tags resilience for a hardened build)")
	}

	kernelSvcRuntime, err := newCommsRuntime(k, cfg, *listenAddr, tlsCfgForServer, *certDir, heartbeat, commander, cti, assessor, persistence, spc, logCollector, sourceManager)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: comms runtime configuration error: %v\n", err)
		log.Error("comms runtime configuration error", "error", err)
		os.Exit(1)
	}

	if err := k.Bootstrap(); err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: kernel bootstrap failed: %v\n", err)
		log.Error("kernel bootstrap failed", "error", err)
		os.Exit(1)
	}

	// v2.3 T3：把 SRD 可达性查询注入 CLI（须在 Bootstrap 之后，插件已 Init）。
	if srdPlugin != nil {
		if rc, ok := srdPlugin.(interface {
			CheckReach(src, dst string) (any, error)
		}); ok {
			cli.SetReachChecker(rc)
		}
	}

	// Secure Mode CLI registration happens after Bootstrap because the CLI
	// module only initializes its engine during plugin Init; before that
	// RegisterCommand would fail with "CLI engine not initialized". It is a
	// no-op when the securemode tag is off (secureCtrl == nil) or when the
	// CLI is disabled.
	if secureCtrl != nil {
		mcli := securemode.NewModeCLI(secureCtrl)
		// Review I-1: `mode agent <id> enter|exit|rotate-password` enqueues
		// real instructions through the commander channel. Nil when the
		// commander build tag is off — the CLI then fails loudly.
		mcli.SetCommander(commander)
		if err := registerSecureModeCLI(cliModule, mcli); err != nil {
			log.Error("secure mode CLI registration failed", "error", err)
			os.Exit(1)
		}
		// I-1: after `mode unlock` / `config-set`, feed the run-mode config
		// back into the kernel runtime (SetConfigObj + assessor.ReloadConfig),
		// closing the gap where unlock only filled the memory guard.
		wireSecureModeConfigApply(k, assessor, mcli)
	}

	fmt.Fprintf(os.Stderr, "\nASSCOR \u00b5Kernel\n")
	fmt.Fprintf(os.Stderr, "  Framework: %s   SSAM: %s   SRD: %s\n", version.ASSCORVersion, version.SSAMVersion, version.SRDVersion)
	fmt.Fprintf(os.Stderr, "\n")
	fmt.Fprintf(os.Stderr, "  Listen:   %s (mTLS: %v)\n", *listenAddr, !*noMTLS)
	fmt.Fprintf(os.Stderr, "  Log:      %s (%s) -> %s\n", *logFormat, *logLevel, logger.CurrentOutput())
	fmt.Fprintf(os.Stderr, "  Plugins:  %d loaded\n", len(k.ListPlugins()))
	for _, info := range k.ListPlugins() {
		fmt.Fprintf(os.Stderr, "    {%s} v%s — %s\n", info.Name, info.Version, info.Description)
	}
	fmt.Fprintf(os.Stderr, "\n")

	serverStarted, grpcStarted := kernelSvcRuntime.Start()

	log.Info("ASSCOR μKernel started",
		"version", version.ASSCORVersion,
		"ssam_version", version.SSAMVersion,
		"listen", *listenAddr,
		"mtls", !*noMTLS,
		"plugins", len(k.ListPlugins()),
		"server", serverStarted,
		"grpc", grpcStarted)

	var cliDone <-chan struct{}
	if *cliConnect != "" {
		if iface, ok := k.Container().Resolve((*cli.CLIInterface)(nil)); ok {
			if cliMod, ok := iface.(cli.CLIInterface); ok {
				cliDone = cliMod.Done()
			}
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	writePIDFile(*pidFile)

	// Note: SIGHUP is handled exclusively by the ConfigWatcherModule's sighupLoop,
	// which performs the full reload chain (SetConfigObj + assessor.ReloadConfig +
	// config.reloaded event). Do NOT handle SIGHUP here to avoid a redundant,
	// incomplete reload that races with the config watcher.
	fatalStop := false
loop:
	for {
		select {
		case sig := <-sigCh:
			log.Info("shutting down", "signal", sig.String())
			signal.Stop(sigCh)
			break loop
		case err := <-secureFatal:
			log.Error("secure mode kernel integrity failure — stopping kernel and all agents", "error", err)
			fatalStop = true
			signal.Stop(sigCh)
			break loop
		case <-cliDone:
			log.Info("shutting down", "reason", "cli_terminal_exited")
			break loop
		}
	}

	if serverStarted {
		kernelSvcRuntime.Stop()
	}
	k.Shutdown()
	log.Info("kernel stopped")
	if fatalStop {
		os.Exit(1)
	}
}

func daemonize(pidFilePath string) error {
	if pidFilePath == "" {
		pidFilePath = "ASSCOR-kernel.pid"
	}

	absPidFile, err := filepath.Abs(pidFilePath)
	if err != nil {
		return fmt.Errorf("resolve pid file path: %w", err)
	}

	return daemonizePlatform(absPidFile)
}

func writePIDFile(pidFilePath string) {
	if pidFilePath == "" {
		return
	}
	abs, err := filepath.Abs(pidFilePath)
	if err != nil {
		return
	}
	if err := os.WriteFile(abs, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0644); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: cannot write PID file %s: %v\n", abs, err)
	}
}

func writeCertFile(path string, data []byte, label string, log *slog.Logger) bool {
	if err := os.WriteFile(path, data, 0600); err != nil {
		log.Warn("cannot write "+label+", starting without mTLS", "path", path, "error", err)
		return false
	}
	return true
}

func setupTLS(certDir string) *tls.Config {
	log := logger.WithComponent("tls")

	if err := os.MkdirAll(certDir, 0700); err != nil {
		log.Warn("cannot create cert dir, starting without mTLS", "dir", certDir, "error", err)
		return nil
	}

	caPath := filepath.Join(certDir, "ca.crt")
	caKeyPath := filepath.Join(certDir, "ca.key")
	serverCertPath := filepath.Join(certDir, "server.crt")
	serverKeyPath := filepath.Join(certDir, "server.key")
	agentCertPath := filepath.Join(certDir, "agent.crt")
	agentKeyPath := filepath.Join(certDir, "agent.key")

	caPair, err := kernel.LoadCertPair(caPath, caKeyPath)
	if err != nil {
		log.Info("generating new CA certificate", "reason", "load failed")
		caPair, err = kernel.GenerateCA(kernel.DefaultCAConfig())
		if err != nil {
			log.Warn("cannot generate CA, starting without mTLS", "error", err)
			return nil
		}
		if !writeCertFile(caPath, caPair.CertPEM, "CA cert", log) ||
			!writeCertFile(caKeyPath, caPair.KeyPEM, "CA key", log) {
			return nil
		}
	} else if err := kernel.ValidateCertPair(caPair); err != nil {
		log.Warn("CA certificate invalid, regenerating all certificates", "error", err)
		caPair, err = kernel.GenerateCA(kernel.DefaultCAConfig())
		if err != nil {
			log.Warn("cannot generate CA, starting without mTLS", "error", err)
			return nil
		}
		if !writeCertFile(caPath, caPair.CertPEM, "CA cert", log) ||
			!writeCertFile(caKeyPath, caPair.KeyPEM, "CA key", log) {
			return nil
		}
		for _, p := range []string{serverCertPath, serverKeyPath, agentCertPath, agentKeyPath} {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				log.Warn("cannot remove old cert after CA regeneration", "path", p, "error", err)
			}
		}
	}

	serverPair, err := kernel.LoadCertPair(serverCertPath, serverKeyPath)
	if err != nil {
		log.Info("generating new server certificate")
		serverPair, err = kernel.IssueServerCert(caPair, kernel.DefaultServerCertConfig())
		if err != nil {
			log.Warn("cannot issue server cert, starting without mTLS", "error", err)
			return nil
		}
		if !writeCertFile(serverCertPath, serverPair.CertPEM, "server cert", log) ||
			!writeCertFile(serverKeyPath, serverPair.KeyPEM, "server key", log) {
			return nil
		}
	} else if !kernel.VerifyCertChain(serverPair, caPair) {
		log.Warn("server certificate chain invalid (CA regenerated?), re-issuing server certificate")
		serverPair, err = kernel.IssueServerCert(caPair, kernel.DefaultServerCertConfig())
		if err != nil {
			log.Warn("cannot re-issue server cert, starting without mTLS", "error", err)
			return nil
		}
		if !writeCertFile(serverCertPath, serverPair.CertPEM, "server cert", log) ||
			!writeCertFile(serverKeyPath, serverPair.KeyPEM, "server key", log) {
			return nil
		}
	}

	if _, err := os.Stat(agentCertPath); os.IsNotExist(err) {
		log.Info("generating new agent certificate")
		agentPair, err := kernel.IssueAgentCert(caPair, kernel.DefaultAgentConfig("agent"), "agent")
		if err != nil {
			log.Warn("cannot issue agent cert", "error", err)
		} else {
			writeCertFile(agentCertPath, agentPair.CertPEM, "agent cert", log)
			writeCertFile(agentKeyPath, agentPair.KeyPEM, "agent key", log)
			log.Info("agent certificate generated", "cert", agentCertPath, "key", agentKeyPath)
		}
	} else {
		agentPair, err := kernel.LoadCertPair(agentCertPath, agentKeyPath)
		if err == nil && !kernel.VerifyCertChain(agentPair, caPair) {
			log.Warn("agent certificate chain invalid (CA regenerated?), re-issuing agent certificate")
			agentPair, err = kernel.IssueAgentCert(caPair, kernel.DefaultAgentConfig("agent"), "agent")
			if err != nil {
				log.Warn("cannot re-issue agent cert", "error", err)
			} else {
				writeCertFile(agentCertPath, agentPair.CertPEM, "agent cert", log)
				writeCertFile(agentKeyPath, agentPair.KeyPEM, "agent key", log)
				log.Info("agent certificate re-issued", "cert", agentCertPath, "key", agentKeyPath)
			}
		}
	}

	caFingerprint := sha256.Sum256(caPair.CertPEM)
	serverFingerprint := sha256.Sum256(serverPair.CertPEM)
	fmt.Fprintf(os.Stderr, "  CA SHA256:     %s\n", hex.EncodeToString(caFingerprint[:])[:16]+"...")
	fmt.Fprintf(os.Stderr, "  Server SHA256: %s\n", hex.EncodeToString(serverFingerprint[:])[:16]+"...")
	fmt.Fprintf(os.Stderr, "  Cert dir:      %s\n", certDir)

	if sigErr := kernel.VerifySignature(serverPair, caPair); sigErr != nil {
		fmt.Fprintf(os.Stderr, "  SELF-CHECK FAILED: server cert signature invalid: %v\n", sigErr)
		fmt.Fprintf(os.Stderr, "  Force regenerating all certificates...\n")
		log.Error("TLS self-check failed, regenerating all certificates", "error", sigErr)

		caPair, err = kernel.GenerateCA(kernel.DefaultCAConfig())
		if err != nil {
			log.Warn("cannot generate CA, starting without mTLS", "error", err)
			return nil
		}
		if err := os.WriteFile(caPath, caPair.CertPEM, 0600); err != nil {
			log.Error("FATAL: cannot write CA cert to disk", "path", caPath, "error", err)
			return nil
		}
		if err := os.WriteFile(caKeyPath, caPair.KeyPEM, 0600); err != nil {
			log.Error("FATAL: cannot write CA key to disk", "path", caKeyPath, "error", err)
			return nil
		}

		serverPair, err = kernel.IssueServerCert(caPair, kernel.DefaultServerCertConfig())
		if err != nil {
			log.Warn("cannot issue server cert, starting without mTLS", "error", err)
			return nil
		}
		if err := os.WriteFile(serverCertPath, serverPair.CertPEM, 0600); err != nil {
			log.Error("FATAL: cannot write server cert to disk", "path", serverCertPath, "error", err)
			return nil
		}
		if err := os.WriteFile(serverKeyPath, serverPair.KeyPEM, 0600); err != nil {
			log.Error("FATAL: cannot write server key to disk", "path", serverKeyPath, "error", err)
			return nil
		}

		agentPair, err := kernel.IssueAgentCert(caPair, kernel.DefaultAgentConfig("agent"), "agent")
		if err != nil {
			log.Warn("cannot issue agent cert", "error", err)
		} else {
			if err := os.WriteFile(agentCertPath, agentPair.CertPEM, 0600); err != nil {
				log.Error("FATAL: cannot write agent cert to disk", "path", agentCertPath, "error", err)
				return nil
			}
			if err := os.WriteFile(agentKeyPath, agentPair.KeyPEM, 0600); err != nil {
				log.Error("FATAL: cannot write agent key to disk", "path", agentKeyPath, "error", err)
				return nil
			}
		}

		caFingerprint = sha256.Sum256(caPair.CertPEM)
		serverFingerprint = sha256.Sum256(serverPair.CertPEM)
		fmt.Fprintf(os.Stderr, "  CA SHA256:     %s (regenerated)\n", hex.EncodeToString(caFingerprint[:])[:16]+"...")
		fmt.Fprintf(os.Stderr, "  Server SHA256: %s (regenerated)\n", hex.EncodeToString(serverFingerprint[:])[:16]+"...")
	} else {
		fmt.Fprintf(os.Stderr, "  Self-check:    OK (server cert signed by CA)\n")
	}

	writeCertFingerprint := func(path string, pemData []byte) {
		fp := sha256.Sum256(pemData)
		fmt.Fprintf(os.Stderr, "  %s  SHA256: %s\n", filepath.Base(path), hex.EncodeToString(fp[:])[:16]+"...")
	}
	writeCertFingerprint(caPath, caPair.CertPEM)
	writeCertFingerprint(serverCertPath, serverPair.CertPEM)

	diskCA, err := os.ReadFile(caPath)
	if err == nil {
		diskFP := sha256.Sum256(diskCA)
		memFP := sha256.Sum256(caPair.CertPEM)
		if diskFP != memFP {
			log.Error("CRITICAL: CA cert on disk does not match in-memory cert, rewriting",
				"disk_sha256", hex.EncodeToString(diskFP[:])[:16],
				"mem_sha256", hex.EncodeToString(memFP[:])[:16])
			if err := os.WriteFile(caPath, caPair.CertPEM, 0600); err != nil {
				log.Error("FATAL: cannot rewrite CA cert", "error", err)
				return nil
			}
		}
	}

	diskServer, err := os.ReadFile(serverCertPath)
	if err == nil {
		diskFP := sha256.Sum256(diskServer)
		memFP := sha256.Sum256(serverPair.CertPEM)
		if diskFP != memFP {
			log.Error("CRITICAL: server cert on disk does not match in-memory cert, rewriting",
				"disk_sha256", hex.EncodeToString(diskFP[:])[:16],
				"mem_sha256", hex.EncodeToString(memFP[:])[:16])
			if err := os.WriteFile(serverCertPath, serverPair.CertPEM, 0600); err != nil {
				log.Error("FATAL: cannot rewrite server cert", "error", err)
				return nil
			}
		}
	}

	return kernel.NewServerTLSConfig(serverPair, caPair)
}

func verifyCertificates(certDir string) bool {
	caPath := filepath.Join(certDir, "ca.crt")
	caKeyPath := filepath.Join(certDir, "ca.key")
	serverCertPath := filepath.Join(certDir, "server.crt")
	serverKeyPath := filepath.Join(certDir, "server.key")
	agentCertPath := filepath.Join(certDir, "agent.crt")
	agentKeyPath := filepath.Join(certDir, "agent.key")

	allOK := true

	caPair, err := kernel.LoadCertPair(caPath, caKeyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot load CA cert: %v\n", err)
		allOK = false
	} else {
		caFP := sha256.Sum256(caPair.CertPEM)
		fmt.Fprintf(os.Stderr, "  CA cert:      OK  SHA256=%s...\n", hex.EncodeToString(caFP[:])[:16])

		if err := kernel.ValidateCertPair(caPair); err != nil {
			fmt.Fprintf(os.Stderr, "FAIL: CA cert validation: %v\n", err)
			allOK = false
		} else {
			fmt.Fprintf(os.Stderr, "  CA integrity: OK\n")
		}
	}

	serverPair, err := kernel.LoadCertPair(serverCertPath, serverKeyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot load server cert: %v\n", err)
		allOK = false
	} else {
		srvFP := sha256.Sum256(serverPair.CertPEM)
		fmt.Fprintf(os.Stderr, "  Server cert:  OK  SHA256=%s...\n", hex.EncodeToString(srvFP[:])[:16])

		if caPair != nil {
			if kernel.VerifyCertChain(serverPair, caPair) {
				fmt.Fprintf(os.Stderr, "  Server chain: OK (signed by CA)\n")
			} else {
				fmt.Fprintf(os.Stderr, "FAIL: server cert NOT signed by current CA\n")
				allOK = false
			}
		}
	}

	agentPair, err := kernel.LoadCertPair(agentCertPath, agentKeyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAIL: cannot load agent cert: %v\n", err)
		allOK = false
	} else {
		agFP := sha256.Sum256(agentPair.CertPEM)
		fmt.Fprintf(os.Stderr, "  Agent cert:   OK  SHA256=%s...\n", hex.EncodeToString(agFP[:])[:16])

		if caPair != nil {
			if kernel.VerifyCertChain(agentPair, caPair) {
				fmt.Fprintf(os.Stderr, "  Agent chain:  OK (signed by CA)\n")
			} else {
				fmt.Fprintf(os.Stderr, "FAIL: agent cert NOT signed by current CA\n")
				allOK = false
			}
		}
	}

	if allOK {
		fmt.Fprintf(os.Stderr, "\nAll certificates are consistent.\n")
	} else {
		fmt.Fprintf(os.Stderr, "\nCertificate inconsistencies detected. Run with --force-regen-certs to regenerate.\n")
	}

	return allOK
}

// grpcEnabled reports whether the optional gRPC server is enabled via
// config.ini [grpc] enabled=true/on/1 (default off).
func grpcEnabled(ac map[string]string) bool {
	v := ac["grpc.enabled"]
	return v == "on" || v == "true" || v == "1"
}

// grpcTLSEnabled reports whether the optional gRPC server requires TLS via
// config.ini [grpc] tls_enabled=true/on/1 (default false).
func grpcTLSEnabled(ac map[string]string) bool {
	v := ac["grpc.tls_enabled"]
	return v == "on" || v == "true" || v == "1"
}

// issueAgentCertificate 用 --cert-dir 里现有的 CA（ca.crt/ca.key）为 hostID 签一张
// 客户端证书，写成 `<out>/<hostID>.crt` 与 `<out>/<hostID>.key`。
//
// 为什么需要它：多 agent 部署（一 CT 一 agent、按需拆 CT）时，所有 agent 共用同一张
// agent.crt 会让 kernel 的 host-id↔证书指纹绑定直接拒绝第二个 agent
// （`certificate identity conflict`）。本命令只签证书、不碰运行中的 kernel。
func issueAgentCertificate(certDir, hostID, outDir string) error {
	if hostID == "" {
		return fmt.Errorf("host id must not be empty")
	}
	caPair, err := kernel.LoadCertPair(filepath.Join(certDir, "ca.crt"), filepath.Join(certDir, "ca.key"))
	if err != nil {
		return fmt.Errorf("load CA from %s: %w", certDir, err)
	}
	pair, err := kernel.IssueAgentCert(caPair, kernel.DefaultAgentConfig(hostID), hostID)
	if err != nil {
		return err
	}
	if outDir == "" {
		outDir = certDir
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	certPath := filepath.Join(outDir, hostID+".crt")
	keyPath := filepath.Join(outDir, hostID+".key")
	if err := os.WriteFile(certPath, pair.CertPEM, 0o640); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pair.KeyPEM, 0o600); err != nil {
		return err
	}
	fmt.Printf("issued agent certificate for host %q\n  cert: %s\n  key:  %s\n", hostID, certPath, keyPath)
	return nil
}
