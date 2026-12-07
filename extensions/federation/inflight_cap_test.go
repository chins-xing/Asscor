package federation

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLimitedWriterRejectsOverCap(t *testing.T) {
	var buf bytes.Buffer
	lw := &limitedWriter{w: &buf, remain: 8}
	if n, err := lw.Write([]byte("01234567")); err != nil || n != 8 {
		t.Fatalf("fit write n=%d err=%v", n, err)
	}
	if _, err := lw.Write([]byte("x")); err == nil {
		t.Fatal("over-cap write must fail")
	}
	if buf.Len() != 8 {
		t.Fatalf("buffered %d, want 8", buf.Len())
	}
}

func TestPerTokenInFlightDoesNotStarveOtherToken(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "read")
	started := make(chan struct{}, 64)
	release := make(chan struct{})
	h := m.limitedConcurrency(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	var wg sync.WaitGroup
	for i := 0; i < maxPerToken; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/federation/nodes", nil)
			req.RemoteAddr = fmt.Sprintf("10.1.0.%d:1", i+1)
			req.Header.Set(TokenHeader, "shared")
			h.ServeHTTP(httptest.NewRecorder(), req)
		}(i)
	}
	for i := 0; i < maxPerToken; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for token holders")
		}
	}
	blocked := httptest.NewRequest(http.MethodGet, "/federation/nodes", nil)
	blocked.RemoteAddr = "10.9.0.1:1"
	blocked.Header.Set(TokenHeader, "shared")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, blocked)
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("same token over cap = %d, want 429", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "token") {
		t.Fatalf("body = %q", rr.Body.String())
	}

	otherStarted := make(chan struct{}, 1)
	go func() {
		req := httptest.NewRequest(http.MethodGet, "/federation/nodes", nil)
		req.RemoteAddr = "10.9.0.2:1"
		req.Header.Set(TokenHeader, "other")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}()
	select {
	case <-started:
		otherStarted <- struct{}{}
	case <-time.After(2 * time.Second):
		t.Fatal("other token was starved by the shared token")
	}
	close(release)
	wg.Wait()
}

type closeConn struct {
	net.Conn
	closed chan struct{}
}

func (c closeConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return c.Conn.Close()
}

type hijackRW struct {
	h      http.Header
	code   int
	buf    bytes.Buffer
	conn   net.Conn
	closed chan struct{}
}

func (h *hijackRW) Header() http.Header {
	if h.h == nil {
		h.h = http.Header{}
	}
	return h.h
}
func (h *hijackRW) WriteHeader(code int)        { h.code = code }
func (h *hijackRW) Write(p []byte) (int, error) { return h.buf.Write(p) }
func (h *hijackRW) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return closeConn{Conn: h.conn, closed: h.closed}, nil, nil
}

func TestWriteJSONStreamClosesOverCap(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	closed := make(chan struct{})
	rw := &hijackRW{conn: c2, closed: closed}
	go func() { _, _ = io.Copy(io.Discard, c1) }()
	writeJSONStream(rw, http.StatusOK, map[string]string{"data": strings.Repeat("a", maxResponseBytes)})
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("over-cap stream did not close the connection")
	}
	if rw.buf.Len() > maxResponseBytes {
		t.Fatalf("wrote %d, cap %d", rw.buf.Len(), maxResponseBytes)
	}
}
