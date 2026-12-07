package securemode

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// AKRegistration is one registered AK certificate. The registry is local;
// revocation is authoritative only for this deployment.
type AKRegistration struct {
	AKPublicHash string     `json:"ak_public_hash"`
	CertHash     string     `json:"cert_hash"`
	Subject      string     `json:"subject"`
	RegisteredAt time.Time  `json:"registered_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
}

// AKRegistry stores registered AK certificates and their revocation state.
type AKRegistry struct {
	Version int                       `json:"version"`
	Entries map[string]AKRegistration `json:"entries"`
}

func NewAKRegistry() *AKRegistry {
	return &AKRegistry{Version: 1, Entries: map[string]AKRegistration{}}
}

func certHash(certPEM []byte) string {
	sum := sha256.Sum256(certPEM)
	return hex.EncodeToString(sum[:])
}

// Register verifies the AK certificate chain, then records the AK hash.
func (r *AKRegistry) Register(att *Attestation, certPEM []byte, roots *x509.CertPool) error {
	if r.Entries == nil {
		r.Entries = map[string]AKRegistration{}
	}
	if err := VerifyAKCertificate(att, certPEM, roots); err != nil {
		return err
	}
	hash := AKPublicHash(att.AKPublic)
	r.Entries[hash] = AKRegistration{
		AKPublicHash: hash,
		CertHash:     certHash(certPEM),
		RegisteredAt: time.Now().UTC(),
	}
	return nil
}

// Revoke marks a registered AK as revoked. It does not delete the record.
func (r *AKRegistry) Revoke(akHash string) error {
	e, ok := r.Entries[akHash]
	if !ok {
		return fmt.Errorf("AK not registered")
	}
	now := time.Now().UTC()
	e.RevokedAt = &now
	r.Entries[akHash] = e
	return nil
}

// VerifyRegistered checks the certificate chain and that this exact AK/cert is
// registered and not revoked.
func (r *AKRegistry) VerifyRegistered(att *Attestation, certPEM []byte, roots *x509.CertPool) error {
	if err := VerifyAKCertificate(att, certPEM, roots); err != nil {
		return err
	}
	hash := AKPublicHash(att.AKPublic)
	e, ok := r.Entries[hash]
	if !ok {
		return fmt.Errorf("AK not registered")
	}
	if e.RevokedAt != nil {
		return fmt.Errorf("AK revoked at %s", e.RevokedAt.Format(time.RFC3339))
	}
	if e.CertHash != certHash(certPEM) {
		return fmt.Errorf("AK certificate does not match registration")
	}
	return nil
}

func (r *AKRegistry) Save(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func LoadAKRegistry(path string) (*AKRegistry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r AKRegistry
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.Version != 1 {
		return nil, fmt.Errorf("unsupported AK registry version %d", r.Version)
	}
	if r.Entries == nil {
		r.Entries = map[string]AKRegistration{}
	}
	return &r, nil
}
