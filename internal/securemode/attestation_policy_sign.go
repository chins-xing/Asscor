package securemode

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

func policyPayload(p *AttestationPolicy) []byte {
	type body struct {
		Version      int            `json:"version"`
		AKPublicHash string         `json:"ak_public_hash"`
		PCRs         map[int]string `json:"pcrs"`
	}
	b, _ := json.Marshal(body{Version: p.Version, AKPublicHash: p.AKPublicHash, PCRs: p.PCRs})
	return b
}

// SignPolicy attaches an Ed25519 signature over the reference values.
func SignPolicy(p *AttestationPolicy, priv ed25519.PrivateKey) error {
	if p == nil || len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("invalid policy or signing key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	p.SignerKey = hex.EncodeToString(pub)
	p.Signature = hex.EncodeToString(ed25519.Sign(priv, policyPayload(p)))
	return nil
}

// VerifyPolicySignature checks the policy's Ed25519 signature. If pub is
// non-nil it must also match the embedded SignerKey.
func VerifyPolicySignature(p *AttestationPolicy, pub ed25519.PublicKey) error {
	if p == nil || p.SignerKey == "" || p.Signature == "" {
		return fmt.Errorf("policy is unsigned")
	}
	rawPub, err := hex.DecodeString(p.SignerKey)
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid policy signer key")
	}
	key := ed25519.PublicKey(rawPub)
	if pub != nil && !bytes.Equal(key, pub) {
		return fmt.Errorf("policy signer key mismatch")
	}
	sig, err := hex.DecodeString(p.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid policy signature")
	}
	if !ed25519.Verify(key, policyPayload(p), sig) {
		return fmt.Errorf("invalid policy signature")
	}
	return nil
}
