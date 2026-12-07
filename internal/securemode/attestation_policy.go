package securemode

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
)

// AttestationPolicy pins the AK public key and the expected PCR values. It is
// the local equivalent of a verifier reference-value set; it does not
// establish platform identity by itself (the AK hash must be provisioned out
// of band).
type AttestationPolicy struct {
	Version      int            `json:"version"`
	AKPublicHash string         `json:"ak_public_hash"`
	PCRs         map[int]string `json:"pcrs"`
	SignerKey    string         `json:"signer_key,omitempty"`
	Signature    string         `json:"signature,omitempty"`
}

func AKPublicHash(ak []byte) string {
	sum := sha256.Sum256(ak)
	return hex.EncodeToString(sum[:])
}

// NewAttestationPolicy enrolls the current AK and PCR values.
func NewAttestationPolicy(att *Attestation) (*AttestationPolicy, error) {
	if att == nil || len(att.AKPublic) == 0 {
		return nil, fmt.Errorf("empty attestation")
	}
	p := &AttestationPolicy{Version: 1, AKPublicHash: AKPublicHash(att.AKPublic), PCRs: map[int]string{}}
	for k, v := range att.PCRs {
		p.PCRs[k] = hex.EncodeToString(v)
	}
	return p, nil
}

// Verify checks the quote against the pinned AK and expected PCR values.
func (p *AttestationPolicy) Verify(att *Attestation, nonce []byte) error {
	if p == nil || p.Version != 1 {
		return fmt.Errorf("unsupported attestation policy")
	}
	if AKPublicHash(att.AKPublic) != p.AKPublicHash {
		return fmt.Errorf("AK public key is not the pinned key")
	}
	pcrs := make([]int, 0, len(p.PCRs))
	for k := range p.PCRs {
		pcrs = append(pcrs, k)
	}
	sort.Ints(pcrs)
	if err := VerifyAttestation(att, nonce, pcrs); err != nil {
		return err
	}
	for _, k := range pcrs {
		if hex.EncodeToString(att.PCRs[k]) != p.PCRs[k] {
			return fmt.Errorf("PCR %d does not match policy", k)
		}
	}
	return nil
}

func (p *AttestationPolicy) Save(path string) error {
	if p == nil {
		return fmt.Errorf("nil policy")
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func LoadAttestationPolicy(path string) (*AttestationPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p AttestationPolicy
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
