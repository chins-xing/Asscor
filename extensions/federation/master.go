package federation

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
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
	collector  *Collector
	listenAddr string
	token      string
	writeToken string

	limiter *kernel.RateLimiter
	sem     chan struct{}
	allowed map[string]bool
	connMu  sync.Mutex
	conns   map[net.Conn]struct{}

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
		limiter: kernel.NewRateLimiter(50, 100, nil),
		sem:     make(chan struct{}, maxInFlight),
		conns:   make(map[net.Conn]struct{}),
	}
}

// SetWriteToken requires a separate header for report writes. Empty keeps the
// legacy demo behavior (write with the read token) for compatibility.
func (m *MasterServer) SetWriteToken(token string) {
	m.mu.Lock()
	m.writeToken = token
	m.mu.Unlock()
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

	go func() {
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

func (m *MasterServer) limitedConcurrency(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case m.sem <- struct{}{}:
			defer func() { <-m.sem }()
			next.ServeHTTP(w, r)
		default:
			http.Error(w, "too many in-flight requests", http.StatusServiceUnavailable)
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

func (m *MasterServer) authorizedWrite(r *http.Request) bool {
	m.mu.Lock()
	writeToken := m.writeToken
	m.mu.Unlock()
	if writeToken == "" {
		return m.authorized(r)
	}
	got := r.Header.Get(WriteTokenHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(writeToken)) == 1
}

func (m *MasterServer) authorized(r *http.Request) bool {
	if m.token == "" {
		return true
	}
	got := r.Header.Get(TokenHeader)
	return subtle.ConstantTimeCompare([]byte(got), []byte(m.token)) == 1
}

func (m *MasterServer) handleReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed: use POST")
		return
	}
	if !m.authorizedWrite(r) {
		m.mu.Lock()
		configured := m.writeToken != ""
		m.mu.Unlock()
		if configured {
			writeJSONError(w, http.StatusForbidden, "invalid federation write token")
		} else {
			writeJSONError(w, http.StatusUnauthorized, "invalid federation token")
		}
		return
	}

	body := http.MaxBytesReader(w, r.Body, maxReportBody)
	defer body.Close()

	var report NodeReport
	dec := json.NewDecoder(body)
	if err := dec.Decode(&report); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid report JSON: "+err.Error())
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
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed: use GET")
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
	writeJSONBounded(w, http.StatusOK, map[string]any{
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
	writeJSONBounded(w, http.StatusOK, MergedTopology(reports))
}
