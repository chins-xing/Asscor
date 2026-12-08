//go:build integrity

package integrity

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/chins-xing/asscor/internal/logger"
	"github.com/chins-xing/asscor/internal/model"
	"github.com/chins-xing/asscor/internal/securemode"
)

type Signer struct {
	mu  sync.RWMutex
	key []byte
}

var (
	signer     *Signer
	signerOnce sync.Once
	// keyDir is where the assessment signing key is persisted. Audit M-3:
	// defaulting to a cwd-relative "certs" breaks under systemd (working
	// directory differs → fresh key every start, signatures unverifiable
	// across restarts). cmd/kernel injects its --cert-dir value via
	// SetKeyDir; the "certs" fallback preserves default-mode behavior when
	// nothing was injected.
	keyDir   = "certs"
	keyDirMu sync.RWMutex
)

// SetKeyDir overrides the directory used to persist the assessment signing
// key (audit M-3). Call before the first GetSigner; a later call only affects
// keys created afterwards.
func SetKeyDir(dir string) {
	keyDirMu.Lock()
	defer keyDirMu.Unlock()
	if dir != "" {
		keyDir = dir
	}
}

func currentKeyDir() string {
	keyDirMu.RLock()
	defer keyDirMu.RUnlock()
	return keyDir
}

func GetSigner() *Signer {
	signerOnce.Do(func() {
		signer = &Signer{}
		signer.loadOrCreateKey()
	})
	return signer
}

func (s *Signer) loadOrCreateKey() {
	dir := currentKeyDir()
	keyPath := filepath.Join(dir, "ASSCOR-assessment-key")
	if os.Getenv("ASSCOR_TPM_KEYS") == "1" {
		key, err := securemode.LoadOrCreateTPMKey(keyPath, 32)
		if err != nil {
			logger.WithComponent("integrity").Error("TPM-sealed assessment key unavailable; signing disabled", "error", err)
			return
		}
		s.mu.Lock()
		s.key = key
		s.mu.Unlock()
		logger.WithComponent("integrity").Info("assessment result signing enabled (TPM-sealed key)", "key_dir", dir)
		return
	}
	if data, err := os.ReadFile(keyPath); err == nil && len(data) >= 32 {
		s.mu.Lock()
		s.key = data
		s.mu.Unlock()
		return
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		logger.WithComponent("integrity").Error("failed to generate assessment signing key", "error", err)
		return
	}
	os.MkdirAll(dir, 0700)
	os.WriteFile(keyPath, key, 0600)
	s.mu.Lock()
	s.key = key
	s.mu.Unlock()
	logger.WithComponent("integrity").Info("assessment result signing enabled", "key_dir", dir)
}

func canonicalPayload(r *model.AssessmentResult) []byte {
	var b strings.Builder
	fmt.Fprintf(&b,
		"v2|%s|%s|%d|%.6f|%t|%.6f|%.4f|%.4f|%.4f|%.4f|%.4f|%.6f|%d|",
		r.HostID, r.Hostname, r.Timestamp.UnixNano(),
		r.FinalScore, r.Acceptable, r.Threshold,
		r.DomainScores.AttackSurface, r.DomainScores.BusinessContinuity,
		r.DomainScores.OperationTrust, r.DomainScores.Resilience,
		r.DomainScores.KernelSecurity, r.SPCScore, len(r.Checks),
	)
	b.WriteString(checksDigest(r.Checks))
	return []byte(b.String())
}

// checksDigest binds the signature to the per-check evidence (audit I-2).
// The v1 payload covered only len(Checks), so every detail/delta/verdict could
// be rewritten while the signature stayed valid. Order is significant: it is
// the order the assessor produced, so reordering the slice also breaks the
// signature.
func checksDigest(checks []model.CheckResult) string {
	h := sha256.New()
	for _, c := range checks {
		fmt.Fprintf(h, "%s|%s|%t|%.6f|%s|%s|%.6f\n",
			c.CheckID, c.Domain, c.Passed, c.Delta, c.Source, c.Detail, c.EffectiveConfidence)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Signer) Sign(r *model.AssessmentResult) {
	if !IsSigningEnabled() {
		return
	}
	// Audit I-4: with a recorded algorithm violation the calibration constants
	// are untrusted, so refuse to mint a signature that would make tampered
	// scores look authoritative. Callers see an empty signature and must treat
	// the result as unverifiable.
	if AlgoViolated() {
		if r != nil {
			r.Signature = ""
		}
		return
	}
	s.mu.RLock()
	key := s.key
	s.mu.RUnlock()
	if len(key) == 0 || r == nil {
		return
	}
	r.Signature = ""
	mac := hmac.New(sha256.New, key)
	mac.Write(canonicalPayload(r))
	r.Signature = hex.EncodeToString(mac.Sum(nil))
}

func (s *Signer) Verify(r *model.AssessmentResult) bool {
	s.mu.RLock()
	key := s.key
	s.mu.RUnlock()
	if len(key) == 0 || r == nil || r.Signature == "" {
		return false
	}
	provided, err := hex.DecodeString(r.Signature)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonicalPayload(r))
	return hmac.Equal(provided, mac.Sum(nil))
}

// canonicalJSON returns a byte-stable form of a JSON document with its
// top-level "signature" member removed. Signing the in-memory report and
// verifying the on-disk file must hash the same bytes; numbers are decoded
// with UseNumber so nothing is silently reformatted through float64.
func canonicalJSON(data []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v map[string]interface{}
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	delete(v, "signature")
	return json.Marshal(v)
}

// SignJSON returns a hex HMAC-SHA256 over the canonical form of data, or ""
// when signing is disabled. It covers any JSON document carrying an optional
// top-level "signature" member (audit I-1: latest-assessment.json was written
// unsigned, so a tampered dashboard was indistinguishable from a real one).
func (s *Signer) SignJSON(data []byte) string {
	if !IsSigningEnabled() || AlgoViolated() {
		return ""
	}
	s.mu.RLock()
	key := s.key
	s.mu.RUnlock()
	if len(key) == 0 {
		return ""
	}
	canon, err := canonicalJSON(data)
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canon)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyJSON checks sig against the canonical form of data.
func (s *Signer) VerifyJSON(data []byte, sig string) error {
	s.mu.RLock()
	key := s.key
	s.mu.RUnlock()
	if len(key) == 0 {
		return fmt.Errorf("integrity: signing key unavailable")
	}
	if sig == "" {
		return fmt.Errorf("integrity: missing signature")
	}
	provided, err := hex.DecodeString(sig)
	if err != nil {
		return fmt.Errorf("integrity: malformed signature: %w", err)
	}
	canon, err := canonicalJSON(data)
	if err != nil {
		return fmt.Errorf("integrity: canonicalize: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canon)
	if !hmac.Equal(provided, mac.Sum(nil)) {
		return fmt.Errorf("integrity: signature mismatch")
	}
	return nil
}

// VerifyDocument verifies a JSON document written with SignJSON, reading the
// signature from its top-level "signature" member.
func VerifyDocument(data []byte) error {
	var probe struct {
		Signature string `json:"signature"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return fmt.Errorf("integrity: decode document: %w", err)
	}
	return GetSigner().VerifyJSON(data, probe.Signature)
}
