package securemode

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

func TestVerifierClientCertAllowlist(t *testing.T) {
	raw := []byte("client-cert")
	sum := sha256.Sum256(raw)
	v := &Verifier{AllowedClientFingerprints: []string{hex.EncodeToString(sum[:])}}
	h := v.Handler()
	req := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{"attestation":{}}`))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: raw}}}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("allowed cert should reach verifier (403): %d", rr.Code)
	}
	bad := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{"attestation":{}}`))
	bad.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("other")}}}
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, bad)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong cert = %d, want 401", rr.Code)
	}
}
