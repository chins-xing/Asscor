package securemode

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// Verifier combines a pinned reference-value policy with an AK registry.
// It is a library/endpoint primitive, not an authenticated remote service:
// deploy it behind mTLS or equivalent.
type Verifier struct {
	Policy   *AttestationPolicy
	Registry *AKRegistry
	Roots    *x509.CertPool
}

// Verify checks the AK certificate/registry (when configured) and the
// reference-value policy (when configured).
func (v *Verifier) Verify(att *Attestation, certPEM, nonce []byte) error {
	if v == nil {
		return fmt.Errorf("nil verifier")
	}
	if v.Registry != nil {
		if err := v.Registry.VerifyRegistered(att, certPEM, v.Roots); err != nil {
			return err
		}
	}
	if v.Policy != nil {
		if err := v.Policy.Verify(att, nonce); err != nil {
			return err
		}
	} else if v.Registry == nil {
		return fmt.Errorf("verifier has neither policy nor registry")
	}
	return nil
}

type verifyRequest struct {
	Attestation *Attestation `json:"attestation"`
	CertPEM     []byte       `json:"cert_pem"`
	Nonce       []byte       `json:"nonce"`
}

// Handler exposes POST /verify for a JSON verifyRequest. It enforces a 1MiB
// body cap and returns 200 {"ok":true} or 403 with the verification error.
func (v *Verifier) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req verifyRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			http.Error(w, "invalid JSON", http.StatusBadRequest)
			return
		}
		if req.Attestation == nil {
			http.Error(w, "missing attestation", http.StatusBadRequest)
			return
		}
		if err := v.Verify(req.Attestation, req.CertPEM, req.Nonce); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
}
