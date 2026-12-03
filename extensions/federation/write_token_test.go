package federation

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func signedReportRequest(body, writeToken string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, ReportPath, strings.NewReader(body))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(writeToken))
	mac.Write([]byte(ts))
	mac.Write([]byte("\n"))
	mac.Write([]byte(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(WriteTokenHeader, writeToken)
	req.Header.Set(TimestampHeader, ts)
	req.Header.Set(SignatureHeader, hex.EncodeToString(mac.Sum(nil)))
	return req
}

func TestReportRequiresWriteTokenWhenConfigured(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "read")
	m.SetWriteToken("write")
	body := `{"node_id":"n1","avg_ssam":99}`

	req := httptest.NewRequest(http.MethodPost, ReportPath, strings.NewReader(body))
	req.Header.Set(TokenHeader, "read")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("read token write status = %d, want 403", rr.Code)
	}

	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, signedReportRequest(body, "write"))
	if rr.Code != http.StatusOK {
		t.Fatalf("write token status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}

func TestReportSignatureRejectsTamper(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "read")
	m.SetWriteToken("write")
	body := `{"node_id":"n1","avg_ssam":99}`
	req := signedReportRequest(body, "write")
	req.Header.Set(SignatureHeader, "00")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("bad signature = %d, want 403", rr.Code)
	}
}

func TestPerNodeSecretIdentity(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "read")
	m.SetWriteToken("write")
	m.SetNodeSecrets(map[string]string{"n1": "s1"})
	body := `{"node_id":"n1","avg_ssam":1}`

	req := signedReportRequest(body, "s1")
	req.Header.Set(WriteTokenHeader, "write")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("node secret good = %d: %s", rr.Code, rr.Body.String())
	}

	req = signedReportRequest(body, "write")
	req.Header.Set(WriteTokenHeader, "write")
	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("shared secret must not sign node report: %d", rr.Code)
	}

	req = signedReportRequest(`{"node_id":"n2","avg_ssam":1}`, "s1")
	req.Header.Set(WriteTokenHeader, "write")
	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unknown node = %d, want 403", rr.Code)
	}
}

func TestReportReplayRejected(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "read")
	m.SetWriteToken("write")
	m.SetNodeSecrets(map[string]string{"n1": "s1"})
	body := `{"node_id":"n1","avg_ssam":1}`
	req := signedReportRequest(body, "s1")
	req.Header.Set(WriteTokenHeader, "write")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("first = %d", rr.Code)
	}
	req2 := signedReportRequest(body, "s1")
	req2.Header.Set(WriteTokenHeader, "write")
	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req2)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("replay = %d, want 403", rr.Code)
	}
}
