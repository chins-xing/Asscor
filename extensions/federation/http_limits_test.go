package federation

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMasterCheckRejectsOversizedParams(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "tok")
	req := httptest.NewRequest(http.MethodGet, "/federation/check?src="+strings.Repeat("a", 513)+"&dst=b", nil)
	req.Header.Set("X-Federation-Token", "tok")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rr.Code)
	}
}
