package federation

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chins-xing/asscor/internal/kernel"
)

// maxReportBody caps the POST body (aggregate summary only — a few KiB is
// already generous; the cap keeps a rogue node from streaming the master
// out of memory).
const (
	maxReportBody = 256 << 10 // 256 KiB (temporary DoS patch)
	// maxHeaderBytes bounds the request line + headers. A 900KB /federation/check
	// URL was enough to pin memory per connection during red-team round 4.
	maxHeaderBytes = 32 << 10
	// maxInFlight bounds simultaneous handlers; excess requests get 503 instead
	// of each allocating a multi-MB response buffer.
	maxInFlight = 64
	maxPerIP    = 8
	// maxPerToken stops one bearer (many source IPs) from occupying the
	// global in-flight pool. Excess is 429, not 503.
	maxPerToken = 16
	// maxConnections caps accepted TCP connections. Idle keep-alive floods
	// reached 15k in red-team testing with no effect; this keeps a hard bound.
	maxConnections   = 512
	defaultPageLimit = 32
	maxPageLimit     = 64
	maxResponseBytes = 8 << 20
)

// MasterServer is the master kernel's HTTP collection endpoint:
//
//	POST /federation/report  — accept one NodeReport (JSON body)
//	GET  /federation/nodes   — return all collected reports
//
// Both endpoints require the [federation] token header when a token is
// configured. The listener is opened synchronously in Start (so a busy port is
// reported immediately) but the serve loop runs in the background — Start
// never blocks kernel bootstrap.
type MasterServer struct {
	collector      *Collector
	listenAddr     string
	token          string
	writeToken     string
	tokenFile      string
	writeTokenFile string
	tlsCert        string
	tlsKey         string

	limiter     *kernel.RateLimiter
	sem         chan struct{}
	allowed     map[string]bool
	nodeSecrets map[string]string
	connMu      sync.Mutex
	conns       map[net.Conn]struct{}
	ipMu        sync.Mutex
	ipCounts    map[string]int
	tokenCounts map[string]int
	seenSigs    map[string]time.Time

	mu  sync.Mutex
	ln  net.Listener
	srv *http.Server
}

// NewMasterServer builds the master collection endpoint. token may be empty
// (demo without a shared secret).
func NewMasterServer(collector *Collector, listenAddr, token string) *MasterServer {
	if collector == nil {
		collector = NewCollector()
	}
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	return &MasterServer{
		collector:  collector,
		listenAddr: listenAddr,
		token:      token,
		// Audit D-11: conservative per-IP quota for the collection endpoint.
		limiter:     kernel.NewRateLimiter(50, 100, nil),
		sem:         make(chan struct{}, maxInFlight),
		conns:       make(map[net.Conn]struct{}),
		ipCounts:    make(map[string]int),
		tokenCounts: make(map[string]int),
		seenSigs:    make(map[string]time.Time),
	}
}

// SetWriteToken requires a separate header for report writes. Empty keeps the
// legacy demo behavior (write with the read token) for compatibility.
func (m *MasterServer) SetWriteToken(token string) {
	m.mu.Lock()
	m.writeToken = token
	m.mu.Unlock()
}

// SetTokenFiles enables hot rotation: when set, the token is read from the
// file per request (falling back to the configured value on read errors).
func (m *MasterServer) SetTokenFiles(readFile, writeFile string) {
	m.mu.Lock()
	m.tokenFile, m.writeTokenFile = readFile, writeFile
	m.mu.Unlock()
}

func (m *MasterServer) currentToken(file, fallback string) string {
	if file == "" {
		return fallback
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return fallback
	}
	return strings.TrimSpace(string(b))
}

func (m *MasterServer) tokenValues() (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.currentToken(m.tokenFile, m.token), m.currentToken(m.writeTokenFile, m.writeToken)
}

// SetNodeSecrets enables per-node HMAC identity. When non-empty, every report
// must be signed with that node's secret (write_token remains transport auth).
func (m *MasterServer) SetNodeSecrets(secrets map[string]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(secrets) == 0 {
		m.nodeSecrets = nil
		return
	}
	m.nodeSecrets = make(map[string]string, len(secrets))
	for k, v := range secrets {
		m.nodeSecrets[k] = v
	}
}

// SetAllowedNodes restricts accepted report node IDs. Empty means
// compatibility mode (any validated node ID); production masters should set a
// node allowlist so a bearer write token cannot impersonate arbitrary domains.
func (m *MasterServer) SetAllowedNodes(nodes []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(nodes) == 0 {
		m.allowed = nil
		return
	}
	m.allowed = make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n = strings.TrimSpace(n); n != "" {
			m.allowed[n] = true
		}
	}
}

func (m *MasterServer) nodeAllowed(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.allowed == nil || m.allowed[id]
}

func (m *MasterServer) trackConn(c net.Conn, state http.ConnState) {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	switch state {
	case http.StateNew:
		if len(m.conns) >= maxConnections {
			_ = c.Close()
			return
		}
		m.conns[c] = struct{}{}
	case http.StateClosed, http.StateHijacked:
		delete(m.conns, c)
	}
}

// SetTLS enables HTTPS for the federation listener when both paths are set.
func (m *MasterServer) SetTLS(certFile, keyFile string) {
	m.mu.Lock()
	m.tlsCert, m.tlsKey = certFile, keyFile
	m.mu.Unlock()
}

// SetTTL expires stale node reports.
func (m *MasterServer) SetTTL(ttl time.Duration) {
	if m.collector != nil {
		m.collector.SetTTL(ttl)
	}
}

// Collector exposes the collector (the kernel plugin hands it to the CLI).
func (m *MasterServer) Collector() *Collector { return m.collector }

// Start binds the listener and launches the HTTP server in the background. It
// returns once the listener is bound; it does not wait for the kernel.
func (m *MasterServer) Start() error {
	ln, err := net.Listen("tcp", m.listenAddr)
	if err != nil {
		return fmt.Errorf("federation: listen %s: %w", m.listenAddr, err)
	}
	srv := &http.Server{
		Handler:           m.Handler(),
		ConnState:         m.trackConn,
		MaxHeaderBytes:    maxHeaderBytes,
		ReadHeaderTimeout: 5 * time.Second,
		// Audit D-06: bound the whole exchange, not just headers. Without
		// these a slow/idle client can pin a connection (slowloris).
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	m.mu.Lock()
	m.ln = ln
	m.srv = srv
	m.mu.Unlock()

	cert, key := m.tlsCert, m.tlsKey
	go func() {
		if cert != "" && key != "" {
			_ = srv.ServeTLS(ln, cert, key)
			return
		}
		// Serve only fails when the listener dies (or on Shutdown, which is
		// the expected path); the plugin health check surfaces a dead server.
		_ = srv.Serve(ln)
	}()
	return nil
}

// Addr returns the bound address (useful with listen_addr=:0 in tests).
func (m *MasterServer) Addr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ln == nil {
		return m.listenAddr
	}
	return m.ln.Addr().String()
}

// Stop gracefully shuts the server down, bounded by ctx.
func (m *MasterServer) Stop(ctx context.Context) error {
	m.mu.Lock()
	srv := m.srv
	m.srv = nil
	m.mu.Unlock()
	if m.limiter != nil {
		m.limiter.Stop()
	}
	if srv == nil {
		return nil
	}
	err := srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler returns the HTTP handler (exported for httptest in unit tests).
func (m *MasterServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(ReportPath, m.handleReport)
	mux.HandleFunc(NodesPath, m.handleNodes)
	mux.HandleFunc("/federation/check", m.handleCheck)
	mux.HandleFunc("/federation/export", m.handleExport)
	return m.limitedConcurrency(m.rateLimited(mux))
}

func inflightTokenKey(r *http.Request) string {
	tok := r.Header.Get(WriteTokenHeader)
	if tok == "" {
		tok = r.Header.Get(TokenHeader)
	}
	if tok == "" {
		return "anon"
	}
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:8])
}

func (m *MasterServer) limitedConcurrency(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ip = h
		}
		tok := inflightTokenKey(r)
		m.ipMu.Lock()
		if m.ipCounts[ip] >= maxPerIP {
			m.ipMu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many in-flight requests for this client", http.StatusTooManyRequests)
			return
		}
		if m.tokenCounts[tok] >= maxPerToken {
			m.ipMu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many in-flight requests for this token", http.StatusTooManyRequests)
			return
		}
		m.ipCounts[ip]++
		m.tokenCounts[tok]++
		m.ipMu.Unlock()
		defer func() {
			m.ipMu.Lock()
			if m.ipCounts[ip] <= 1 {
				delete(m.ipCounts, ip)
			} else {
				m.ipCounts[ip]--
			}
			if m.tokenCounts[tok] <= 1 {
				delete(m.tokenCounts, tok)
			} else {
				m.tokenCounts[tok]--
			}
			m.ipMu.Unlock()
		}()
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
			next.ServeHTTP(w, r)
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many in-flight requests", http.StatusTooManyRequests)
		}
	})
}

// rateLimited applies a per-IP token bucket to every federation endpoint.
func (m *MasterServer) rateLimited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := r.RemoteAddr
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			ip = host
		}
		if m.limiter != nil && !m.limiter.Allow(ip) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (m *MasterServer) verifySignature(r *http.Request, body []byte, nodeID string) error {
	_, secret := m.tokenValues()
	m.mu.Lock()
	perNode := len(m.nodeSecrets) > 0
	if perNode {
		secret = m.nodeSecrets[nodeID]
	}
	m.mu.Unlock()
	if perNode && secret == "" {
		return fmt.Errorf("unknown node identity")
	}
	if secret == "" {
		return nil // legacy demo mode
	}
	ts := r.Header.Get(TimestampHeader)
	if ts == "" {
		return fmt.Errorf("missing federation timestamp")
	}
	n, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid federation timestamp")
	}
	if d := time.Since(time.Unix(n, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return fmt.Errorf("federation timestamp outside 5m window")
	}
	sig := r.Header.Get(SignatureHeader)
	if sig == "" {
		return fmt.Errorf("missing federation signature")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("\n"))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return fmt.Errorf("invalid federation signature")
	}
	now := time.Now()
	m.mu.Lock()
	for s, at := range m.seenSigs {
		if now.Sub(at) > 5*time.Minute {
			delete(m.seenSigs, s)
		}
	}
	if _, ok := m.seenSigs[sig]; ok {
		m.mu.Unlock()
		return fmt.Errorf("replayed federation signature")
	}
	if len(m.seenSigs) >= 4096 {
		m.mu.Unlock()
		return fmt.Errorf("federation replay cache full")
	}
	m.seenSigs[sig] = now
	m.mu.Unlock()
	return nil
}

func (m *MasterServer) authorizedWrite(r *http.Request) bool {
	_, writeToken := m.tokenValues()
	if writeToken == "" {
		return m.authorized(r)
	}
	got := r.Header.Get(WriteTokenHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(writeToken)) == 1
}

func (m *MasterServer) authorized(r *http.Request) bool {
	token, _ := m.tokenValues()
	if token == "" {
		return true
	}
	got := r.Header.Get(TokenHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func (m *MasterServer) handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed: use POST")
		return
	}
	if !m.authorizedWrite(r) {
		_, wt := m.tokenValues()
		configured := wt != ""
		if configured {
			writeJSONError(w, http.StatusForbidden, "invalid federation write token")
		} else {
			writeJSONError(w, http.StatusUnauthorized, "invalid federation token")
		}
		return
	}

	if _, wt := m.tokenValues(); wt != "" {
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
			writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReportBody))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	var report NodeReport
	if err := json.Unmarshal(raw, &report); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid report JSON: "+err.Error())
		return
	}
	if err := m.verifySignature(r, raw, report.NodeID); err != nil {
		writeJSONError(w, http.StatusForbidden, err.Error())
		return
	}
	if err := ValidateNodeReport(report); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid report: "+err.Error())
		return
	}
	if !m.nodeAllowed(report.NodeID) {
		writeJSONError(w, http.StatusForbidden, "node_id is not in the federation allowlist")
		return
	}
	if err := m.collector.Apply(report); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"node_id": report.NodeID,
		"nodes":   m.collector.Count(),
	})
}

func (m *MasterServer) handleNodes(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		if !m.authorizedWrite(r) {
			writeJSONError(w, http.StatusForbidden, "invalid federation write token")
			return
		}
		id := r.URL.Query().Get("node_id")
		if id == "" {
			writeJSONError(w, http.StatusBadRequest, "missing node_id")
			return
		}
		if !m.collector.Delete(id) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": id})
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, DELETE")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed: use GET or DELETE")
		return
	}
	if !m.authorized(r) {
		writeJSONError(w, http.StatusUnauthorized, "invalid federation token")
		return
	}

	nodes := m.collector.Nodes()
	limit, offset := pageParams(r)
	end := offset + limit
	if offset > len(nodes) {
		offset = len(nodes)
	}
	if end > len(nodes) {
		end = len(nodes)
	}
	page := nodes[offset:end]
	next := 0
	if end < len(nodes) {
		next = end
	}
	writeJSONStream(w, http.StatusOK, map[string]any{
		"count":      len(page),
		"total":      len(nodes),
		"limit":      limit,
		"offset":     offset,
		"next":       next,
		"updated_at": m.collector.LastUpdated(),
		"nodes":      page,
	})
}

func pageParams(r *http.Request) (limit, offset int) {
	limit = defaultPageLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxPageLimit {
		limit = maxPageLimit
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			offset = n
		}
	}
	return limit, offset
}

type limitedWriter struct {
	w       io.Writer
	remain  int
	tooLong bool
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.tooLong || len(p) > l.remain {
		l.tooLong = true
		return 0, fmt.Errorf("federation response exceeds %d bytes", maxResponseBytes)
	}
	n, err := l.w.Write(p)
	l.remain -= n
	return n, err
}

func writeJSONStream(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	lw := &limitedWriter{w: w, remain: maxResponseBytes}
	if err := json.NewEncoder(lw).Encode(v); err != nil {
		// The status is already 200; close the connection so the client sees a
		// truncated body instead of an unbounded/amplified response.
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, herr := hj.Hijack(); herr == nil {
				_ = conn.Close()
			}
		}
	}
}

func writeJSONBounded(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
		return
	}
	if len(b) > maxResponseBytes {
		http.Error(w, "response too large; use pagination", http.StatusRequestEntityTooLarge)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// handleCheck 在合并图上回答跨节点可达性：GET /federation/check?src=&dst=。
func (m *MasterServer) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !m.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	src := r.URL.Query().Get("src")
	dst := r.URL.Query().Get("dst")
	if src == "" || dst == "" {
		http.Error(w, "missing src/dst", http.StatusBadRequest)
		return
	}
	if len(src) > 512 || len(dst) > 512 {
		http.Error(w, "src/dst too long (max 512)", http.StatusBadRequest)
		return
	}
	var reports []NodeReport
	if m.collector != nil {
		reports = m.collector.Nodes()
	}
	res := CheckMerged(BuildMergedGraph(reports), src, dst, 5)
	res.Nodes = len(reports)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

// handleExport 导出主端合并图（供离线评分/可视化）：GET /federation/export。
func (m *MasterServer) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !m.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var reports []NodeReport
	if m.collector != nil {
		reports = m.collector.Nodes()
	}
	limit, offset := pageParams(r)
	if offset > len(reports) {
		offset = len(reports)
	}
	end := offset + limit
	if end > len(reports) {
		end = len(reports)
	}
	reports = reports[offset:end]
	writeJSONStream(w, http.StatusOK, MergedTopology(reports))
}
