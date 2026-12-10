package extmgr

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/chins-xing/asscor/internal/logger"
	"github.com/chins-xing/asscor/internal/model"
)

func sanitizeEnvKey(key string) error {
	if key == "" {
		return fmt.Errorf("empty environment variable key")
	}
	if strings.Contains(key, "=") {
		return fmt.Errorf("environment variable key %q contains '='", key)
	}
	if strings.ContainsAny(key, "\n\r") {
		return fmt.Errorf("environment variable key %q contains newline", key)
	}
	return nil
}

func buildEnv(base []string, custom map[string]string) ([]string, error) {
	env := make([]string, len(base))
	copy(env, base)
	for k, v := range custom {
		if err := sanitizeEnvKey(k); err != nil {
			return nil, err
		}
		if strings.ContainsAny(v, "\n\r") {
			return nil, fmt.Errorf("environment variable value for %q contains newline", k)
		}
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	return env, nil
}

type ExecutionPolicy string

const (
	ExecPolicyAllowed   ExecutionPolicy = "allowed"
	ExecPolicyWhitelist ExecutionPolicy = "whitelist"
	ExecPolicySandboxed ExecutionPolicy = "sandboxed"
	ExecPolicyDisabled  ExecutionPolicy = "disabled"
)

type ExecutionConfig struct {
	Policy      ExecutionPolicy
	Timeout     time.Duration
	WorkingDir  string
	Environment map[string]string
	BinaryPaths map[string]string
}

type ExecutionResult struct {
	Success  bool
	Output   string
	Duration time.Duration
	Error    string
	Findings []model.CheckResult
}

type ExtensionExecutor struct {
	mu        sync.RWMutex
	config    ExecutionConfig
	whitelist map[string]bool
}

func NewExtensionExecutor(cfg ExecutionConfig) *ExtensionExecutor {
	return &ExtensionExecutor{
		config:    cfg,
		whitelist: make(map[string]bool),
	}
}

func (e *ExtensionExecutor) SetWhitelist(commands []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.whitelist = make(map[string]bool, len(commands))
	for _, cmd := range commands {
		e.whitelist[cmd] = true
	}
}

func (e *ExtensionExecutor) AddToWhitelist(command string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.whitelist[command] = true
}

func (e *ExtensionExecutor) isCommandAllowed(cmdPath string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if e.config.Policy == ExecPolicyAllowed {
		return true
	}
	if e.config.Policy == ExecPolicyDisabled {
		return false
	}

	base := filepath.Base(cmdPath)
	if allowed, exists := e.whitelist[base]; exists && allowed {
		return true
	}

	if allowed, exists := e.whitelist[cmdPath]; exists && allowed {
		return true
	}

	resolvedPath, err := filepath.EvalSymlinks(cmdPath)
	if err != nil {
		return false
	}

	resolvedBase := filepath.Base(resolvedPath)
	if allowed, exists := e.whitelist[resolvedBase]; exists && allowed {
		return true
	}

	absPath, err := filepath.Abs(resolvedPath)
	if err == nil {
		for allowedPath := range e.whitelist {
			if absPath == allowedPath {
				return true
			}
		}
	}

	return false
}

func (e *ExtensionExecutor) Execute(ctx context.Context, spec ExtensionSpec, args []string) (*ExecutionResult, error) {
	if spec.State != ExtStateEnabled {
		return nil, fmt.Errorf("extension %s is not enabled (state: %s)", spec.ID, spec.State)
	}

	start := time.Now()
	result := &ExecutionResult{}

	config := e.resolveConfig(spec)

	binary, ok := e.resolveBinary(spec, config)
	if !ok {
		return nil, fmt.Errorf("no executable found for extension %s", spec.ID)
	}

	if !e.isCommandAllowed(binary) {
		return nil, fmt.Errorf("command %s is not in the execution whitelist", binary)
	}

	// Audit I-8: do not let an http(s) source reach execution unverified when
	// the spec carries no checksum.
	if spec.Source.Checksum == "" {
		switch spec.Source.Type {
		case "http", "https":
			return nil, fmt.Errorf("binary integrity check failed: http(s) source %q has no sha256 checksum", spec.ID)
		}
	}
	if err := verifyBinaryChecksum(binary, spec.Source.Checksum); err != nil {
		return nil, fmt.Errorf("binary integrity check failed: %w", err)
	}

	timeout := config.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, binary, args...)
	cmd.Dir = config.WorkingDir
	if cmd.Dir == "" {
		cmd.Dir = spec.InstallPath
	}

	env, err := buildEnv(os.Environ(), spec.CustomConfig)
	if err != nil {
		return nil, fmt.Errorf("invalid custom config env: %w", err)
	}
	envExtra, err := buildEnv(nil, config.Environment)
	if err != nil {
		return nil, fmt.Errorf("invalid execution config env: %w", err)
	}
	cmd.Env = append(env, envExtra...)

	output, err := cmd.CombinedOutput()
	result.Output = string(output)
	result.Duration = time.Since(start)

	if err != nil {
		result.Error = err.Error()
		if execCtx.Err() == context.DeadlineExceeded {
			result.Error = fmt.Sprintf("execution timed out after %v", timeout)
		}
		return result, fmt.Errorf("execute %s: %w", spec.ID, err)
	}

	result.Success = true
	logger.WithComponent("extmgr").Info("executed extension", "extension_id", spec.ID, "duration", result.Duration)
	return result, nil
}

func (e *ExtensionExecutor) ExecuteCheck(ctx context.Context, spec ExtensionSpec, checkID string) (*ExecutionResult, error) {
	return e.Execute(ctx, spec, []string{"--check", checkID})
}

func (e *ExtensionExecutor) ExecuteAllChecks(ctx context.Context, spec ExtensionSpec) (*ExecutionResult, error) {
	return e.Execute(ctx, spec, []string{"--all"})
}

func (e *ExtensionExecutor) ExecuteCustom(ctx context.Context, spec ExtensionSpec, script string, args []string) (*ExecutionResult, error) {
	if spec.State != ExtStateEnabled {
		return nil, fmt.Errorf("extension %s is not enabled", spec.ID)
	}

	start := time.Now()
	result := &ExecutionResult{}

	config := e.resolveConfig(spec)

	cleanInstallPath := filepath.Clean(spec.InstallPath)
	scriptPath, err := e.resolveScriptPath(spec, script)
	if err != nil {
		return nil, err
	}

	if !e.isCommandAllowed(scriptPath) {
		return nil, fmt.Errorf("script %s is not in the execution whitelist", filepath.Base(scriptPath))
	}

	timeout := config.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, scriptPath, args...)
	cmd.Dir = cleanInstallPath

	cmdEnv, err := buildEnv(os.Environ(), spec.CustomConfig)
	if err != nil {
		return result, fmt.Errorf("invalid custom config env: %w", err)
	}
	cmd.Env = cmdEnv

	output, err := cmd.CombinedOutput()
	result.Output = string(output)
	result.Duration = time.Since(start)

	if err != nil {
		result.Error = err.Error()
		return result, err
	}

	result.Success = true
	return result, nil
}

func (e *ExtensionExecutor) resolveConfig(spec ExtensionSpec) ExecutionConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()

	cfg := e.config

	if path, ok := e.config.BinaryPaths[spec.ID]; ok {
		if cfg.BinaryPaths == nil {
			cfg.BinaryPaths = make(map[string]string)
		}
		cfg.BinaryPaths[spec.ID] = path
	}

	return cfg
}

func (e *ExtensionExecutor) resolveBinary(spec ExtensionSpec, config ExecutionConfig) (string, bool) {
	if path, ok := config.BinaryPaths[spec.ID]; ok {
		if _, err := os.Stat(path); err == nil {
			return path, true
		}
	}

	candidates := []string{
		spec.ID,
		spec.ID + ".exe",
		spec.ID + ".sh",
		spec.ID + ".py",
		"bin/" + spec.ID,
		"bin/" + spec.ID + ".exe",
	}

	for _, name := range candidates {
		path := filepath.Join(spec.InstallPath, name)
		if info, err := os.Stat(path); err == nil && !info.IsDir() {
			return path, true
		}
	}

	return "", false
}

func (e *ExtensionExecutor) ValidateScript(ctx context.Context, spec ExtensionSpec, script string) error {
	scriptPath, err := e.resolveScriptPath(spec, script)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(scriptPath)
	if err != nil {
		return err
	}

	if len(data) == 0 {
		return fmt.Errorf("script %s is empty", script)
	}

	return nil
}

// resolveScriptPath is the single script-path rule shared by ValidateScript
// and ExecuteCustom (audit U-15). A script must be a relative path whose
// cleaned form stays strictly inside spec.InstallPath; bare names also fall
// back to <install>/scripts/<name>. Traversal is rejected *before* any stat,
// so a path that exists outside the extension directory is never accepted.
func (e *ExtensionExecutor) resolveScriptPath(spec ExtensionSpec, script string) (string, error) {
	install := filepath.Clean(spec.InstallPath)
	if install == "" || install == "." {
		return "", fmt.Errorf("extension %s has an invalid install path %q", spec.ID, spec.InstallPath)
	}
	if script == "" || filepath.IsAbs(script) {
		return "", fmt.Errorf("script %q must be a relative path inside extension %s", script, spec.ID)
	}

	candidates := []string{filepath.Join(install, script)}
	// The <install>/scripts/ fallback only applies to bare names: a script
	// that carries a path ("../x", "a/../b") must resolve under its own
	// cleaned path, otherwise the fallback could turn a traversal into an
	// inside-the-tree hit.
	if filepath.Base(script) == script && script != "." && script != ".." {
		candidates = append(candidates, filepath.Join(install, "scripts", script))
	}
	var traversal error
	for _, candidate := range candidates {
		candidate = filepath.Clean(candidate)
		rel, err := filepath.Rel(install, candidate)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			traversal = fmt.Errorf("script path traversal detected: %s", script)
			continue
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	if traversal != nil {
		return "", traversal
	}
	return "", fmt.Errorf("script %s not found in extension %s", script, spec.ID)
}

func DefaultExecutionConfig() ExecutionConfig {
	return ExecutionConfig{
		Policy:      ExecPolicyWhitelist,
		Timeout:     30 * time.Second,
		BinaryPaths: make(map[string]string),
		Environment: make(map[string]string),
	}
}

func verifyBinaryChecksum(binaryPath, expectedChecksum string) error {
	if expectedChecksum == "" {
		return nil // no checksum specified, skip verification
	}

	parts := strings.SplitN(expectedChecksum, ":", 2)
	if len(parts) != 2 || parts[0] != "sha256" {
		return fmt.Errorf("unsupported checksum format: %s", expectedChecksum)
	}
	expected := parts[1]

	f, err := os.Open(binaryPath)
	if err != nil {
		return fmt.Errorf("open binary: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("read binary: %w", err)
	}
	actual := hex.EncodeToString(h.Sum(nil))

	if strings.EqualFold(actual, expected) {
		return nil
	}
	return fmt.Errorf("checksum mismatch: expected %s, got %s", expected, actual)
}
