// Package federation implements the T4 "one network, many configuration
// profiles" demo: a master kernel collects aggregate SRD/Prism summaries from
// N node kernels, each of which owns an independent configuration, model
// parameters and CA.
//
// The package is deliberately dependency-light (stdlib + kernel/topology) so
// that it builds with and without the `federation` build tag; the kernel
// wiring (cmd/kernel/extensions_on.go) is the only tag-gated piece; the CLI
// command is self-registered by this package (see command.go).
package federation

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Role is the [federation] role of this kernel.
//
//	off    — federation disabled (default; zero value of the config section)
//	master — collect reports from node kernels and serve /federation/nodes
//	node   — periodically POST this kernel's aggregate summary to master_url
type Role string

const (
	RoleOff    Role = "off"
	RoleMaster Role = "master"
	RoleNode   Role = "node"
)

const (
	// DefaultListenAddr is the master collection endpoint default ([federation]
	// listen_addr). The demo master kernel binds :5099 on its management net.
	DefaultListenAddr = ":5099"

	// DefaultReportIntervalSec is the node→master report cadence.
	DefaultReportIntervalSec = 30

	// DefaultRequestTimeout bounds one HTTP report attempt.
	DefaultRequestTimeout = 5 * time.Second

	// DefaultMaxAttempts is the per-cycle retry budget (first try + retries).
	DefaultMaxAttempts = 3

	// DefaultRetryBackoff is the base delay between retry attempts; each
	// further retry doubles it (capped at maxRetryBackoff).
	DefaultRetryBackoff = 500 * time.Millisecond

	maxRetryBackoff = 5 * time.Second

	// TokenHeader carries the optional demo-level shared secret
	// ([federation] token). It is intentionally a plain shared header — the
	// demo security boundary is documented as "token + optional mTLS"; it is
	// NOT a replacement for the kernel mTLS control plane.
	TokenHeader      = "X-Federation-Token"
	WriteTokenHeader = "X-Federation-Write-Token"
	SignatureHeader  = "X-Federation-Signature"
	TimestampHeader  = "X-Federation-Timestamp"

	// PluginVersion is the kernel plugin version advertised via Info().
	PluginVersion = "0.4.0"

	// ReportPath is the master POST collection endpoint.
	ReportPath = "/federation/report"

	// NodesPath is the master GET inspection endpoint.
	NodesPath = "/federation/nodes"
)

// Config is the parsed [federation] section.
type Config struct {
	Role               Role
	NodeID             string
	MasterURL          string
	ListenAddr         string
	ReportInterval     time.Duration
	SnapshotInterval   time.Duration // kernel→child snapshot cadence (audit A4)
	RequestTimeout     time.Duration
	Token              string
	WriteToken         string
	TokenFile          string
	WriteTokenFile     string
	AllowedNodes       []string
	NodeSecrets        map[string]string
	NodeSecret         string
	ReportTTL          time.Duration
	TLSCert            string
	TLSKey             string
	TLSCA              string
	RequireTLS         bool
	RequireNodeSecrets bool
	AllowPlaintext     bool
}

// Defaults returns the effective defaults used when the section is absent or
// a key is omitted.
func Defaults() Config {
	return Config{
		Role:             RoleOff,
		ListenAddr:       DefaultListenAddr,
		ReportInterval:   time.Duration(DefaultReportIntervalSec) * time.Second,
		SnapshotInterval: time.Duration(DefaultReportIntervalSec) * time.Second,
		RequestTimeout:   DefaultRequestTimeout,
	}
}

// ParseRole maps the raw [federation] role value to a Role.
//
// Accepted values (case-insensitive, surrounding blanks ignored):
//
//	"" / off / none / disabled → RoleOff
//	master                     → RoleMaster
//	node                       → RoleNode
//
// Anything else is an error — callers decide whether to fail fast or ignore
// the section (the kernel plugin logs the error and stays off so that a typo
// can never block bootstrap).
func ParseRole(raw string) (Role, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "off", "none", "disabled":
		return RoleOff, nil
	case "master":
		return RoleMaster, nil
	case "node":
		return RoleNode, nil
	default:
		return RoleOff, fmt.Errorf("invalid [federation] role %q: must be master|node|off", raw)
	}
}

// isLoopbackListen reports whether addr binds only a loopback interface.
// "" / ":5099" / "0.0.0.0:5099" / "[::]:5099" are not loopback: they expose
// the master to the network.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ParseConfig reads the [federation] section through a key getter shaped like
// the kernel config adapter (`cfg.Get("federation.role")`). A nil getter
// yields the defaults (role=off).
//
// Validation (all returned as errors, never panics):
//   - unknown role;
//   - non-positive/non-numeric report_interval_sec;
//   - role=node without master_url.
//
// An empty node_id for role=node falls back to the hostname so a node kernel
// is always identifiable on the master.
func ParseConfig(get func(string) string) (Config, error) {
	cfg := Defaults()
	if get == nil {
		return cfg, nil
	}

	role, err := ParseRole(get("federation.role"))
	if err != nil {
		return cfg, err
	}
	cfg.Role = role

	cfg.NodeID = strings.TrimSpace(get("federation.node_id"))
	cfg.MasterURL = strings.TrimSpace(get("federation.master_url"))
	if v := strings.TrimSpace(get("federation.listen_addr")); v != "" {
		cfg.ListenAddr = v
	}
	if v := strings.TrimSpace(get("federation.report_interval_sec")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("invalid [federation] report_interval_sec %q: must be a positive integer", v)
		}
		cfg.ReportInterval = time.Duration(n) * time.Second
	}
	cfg.Token = get("federation.token")
	cfg.WriteToken = get("federation.write_token")
	cfg.TokenFile = strings.TrimSpace(get("federation.token_file"))
	cfg.WriteTokenFile = strings.TrimSpace(get("federation.write_token_file"))
	cfg.TLSCert = strings.TrimSpace(get("federation.tls_cert"))
	cfg.TLSKey = strings.TrimSpace(get("federation.tls_key"))
	cfg.TLSCA = strings.TrimSpace(get("federation.tls_ca"))
	cfg.RequireTLS = strings.EqualFold(strings.TrimSpace(get("federation.require_tls")), "true") || strings.TrimSpace(get("federation.require_tls")) == "1"
	cfg.AllowPlaintext = strings.EqualFold(strings.TrimSpace(get("federation.allow_plaintext")), "true") || strings.TrimSpace(get("federation.allow_plaintext")) == "1"
	cfg.RequireNodeSecrets = strings.EqualFold(strings.TrimSpace(get("federation.require_node_secrets")), "true") || strings.TrimSpace(get("federation.require_node_secrets")) == "1"
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		return cfg, fmt.Errorf("[federation] tls_cert and tls_key must be set together")
	}
	if raw := strings.TrimSpace(get("federation.allowed_nodes")); raw != "" {
		for _, n := range strings.Split(raw, ",") {
			if n = strings.TrimSpace(n); n != "" {
				cfg.AllowedNodes = append(cfg.AllowedNodes, n)
			}
		}
	}
	if raw := strings.TrimSpace(get("federation.node_secrets")); raw != "" {
		cfg.NodeSecrets = map[string]string{}
		for _, pair := range strings.Split(raw, ",") {
			kv := strings.SplitN(strings.TrimSpace(pair), ":", 2)
			if len(kv) == 2 {
				id, secret := strings.TrimSpace(kv[0]), strings.TrimSpace(kv[1])
				if id != "" && secret != "" {
					cfg.NodeSecrets[id] = secret
				}
			}
		}
	}
	cfg.NodeSecret = strings.TrimSpace(get("federation.node_secret"))
	if v := strings.TrimSpace(get("federation.report_ttl_sec")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return cfg, fmt.Errorf("invalid [federation] report_ttl_sec %q: must be a non-negative integer", v)
		}
		cfg.ReportTTL = time.Duration(n) * time.Second
	}
	if v := strings.TrimSpace(get("federation.snapshot_interval_sec")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("invalid [federation] snapshot_interval_sec %q: must be a positive integer", v)
		}
		cfg.SnapshotInterval = time.Duration(n) * time.Second
	}

	if cfg.Role == RoleNode {
		if cfg.MasterURL == "" {
			return cfg, fmt.Errorf("[federation] role=node requires master_url")
		}
		if cfg.RequireNodeSecrets && cfg.NodeSecret == "" {
			return cfg, fmt.Errorf("[federation] require_node_secrets requires node_secret")
		}
		if cfg.NodeID == "" {
			if h, herr := os.Hostname(); herr == nil {
				cfg.NodeID = h
			} else {
				cfg.NodeID = "unknown-node"
			}
		}
	}
	if cfg.Role == RoleMaster {
		if cfg.ListenAddr == "" {
			cfg.ListenAddr = DefaultListenAddr
		}
		// Audit D-01: never expose an unauthenticated master. Without this
		// check an omitted token silently authorized every request, and the
		// default listen address is all interfaces.
		if cfg.RequireTLS && (cfg.TLSCert == "" || cfg.TLSKey == "") {
			return cfg, fmt.Errorf("[federation] require_tls needs tls_cert and tls_key")
		}
		if strings.TrimSpace(cfg.Token) == "" && !isLoopbackListen(cfg.ListenAddr) {
			return cfg, fmt.Errorf("[federation] role=master with empty token requires a loopback listen_addr (got %q); set [federation] token or bind 127.0.0.1", cfg.ListenAddr)
		}
		if cfg.RequireNodeSecrets && len(cfg.NodeSecrets) == 0 {
			return cfg, fmt.Errorf("[federation] require_node_secrets requires node_secrets")
		}
		if !isLoopbackListen(cfg.ListenAddr) && !cfg.AllowPlaintext && (cfg.TLSCert == "" || cfg.TLSKey == "") {
			return cfg, fmt.Errorf("[federation] non-loopback master requires tls_cert/tls_key (or explicit allow_plaintext=true for a demo)")
		}
	}
	return cfg, nil
}

// ReportIntervalSec returns the interval in whole seconds (CLI/JSON display).
func (c Config) ReportIntervalSec() int {
	return int(c.ReportInterval / time.Second)
}

// SnapshotIntervalSec returns the effective snapshot cadence in seconds.
func (c Config) SnapshotIntervalSec() int {
	if c.SnapshotInterval > 0 {
		return int(c.SnapshotInterval / time.Second)
	}
	return c.ReportIntervalSec()
}

func tlsConfigFromCA(path string) (*tls.Config, error) {
	if path == "" {
		return nil, nil
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read federation tls_ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("federation tls_ca contains no certificates")
	}
	return &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}
