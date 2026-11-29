package federation

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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

	req = httptest.NewRequest(http.MethodPost, ReportPath, strings.NewReader(body))
	req.Header.Set(WriteTokenHeader, "write")
	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("write token status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
}
