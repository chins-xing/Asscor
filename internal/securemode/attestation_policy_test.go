package securemode

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestAttestationPolicySignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &AttestationPolicy{
		Version:      1,
		AKPublicHash: "ak-hash",
		PCRs:         map[int]string{7: "pcr7", 11: "pcr11", 14: "pcr14"},
	}
	if err := SignPolicy(p, priv); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPolicySignature(p, pub); err != nil {
		t.Fatalf("signed policy: %v", err)
	}
	p.PCRs[7] = "tampered"
	if err := VerifyPolicySignature(p, pub); err == nil {
		t.Fatal("tampered policy must fail")
	}
}
