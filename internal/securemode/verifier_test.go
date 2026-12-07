package securemode

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVerifierHandlerBasics(t *testing.T) {
	v := &Verifier{}
	h := v.Handler()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/verify", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{}`)))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("empty = %d", rr.Code)
	}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{"attestation":{}}`)))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("unconfigured verifier = %d, want 403", rr.Code)
	}
}
