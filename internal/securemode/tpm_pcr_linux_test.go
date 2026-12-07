//go:build linux

package securemode

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// TestRealTPMPCRPolicyRejectsChange seals under PCR 23, extends PCR 23, and
// requires Unseal to fail. Run with ASSCOR_TPM_PCRS=23.
func TestRealTPMPCRPolicyRejectsChange(t *testing.T) {
	path := os.Getenv("ASSCOR_TPM_PATH")
	if path == "" || os.Getenv("ASSCOR_TPM_PCRS") != "23" {
		t.Skip("requires ASSCOR_TPM_PATH and ASSCOR_TPM_PCRS=23")
	}
	b, err := NewTPM(path)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := b.Seal([]byte("pcr-bound"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Unseal(blob); err != nil {
		t.Fatalf("baseline unseal failed: %v", err)
	}
	rwc, err := tpm2.OpenTPM(path)
	if err != nil {
		t.Fatal(err)
	}
	defer rwc.Close()
	sum := sha256.Sum256([]byte("tampered-boot"))
	if err := tpm2.PCRExtend(rwc, tpmutil.Handle(23), tpm2.AlgSHA256, sum[:], ""); err != nil {
		t.Fatalf("extend PCR 23: %v", err)
	}
	if _, err := b.Unseal(blob); err == nil {
		t.Fatal("unseal must fail after the bound PCR changes")
	}
}

func TestRealTPMAttestQuote(t *testing.T) {
	path := os.Getenv("ASSCOR_TPM_PATH")
	if path == "" {
		t.Skip("ASSCOR_TPM_PATH not set")
	}
	akPath := filepath.Join(t.TempDir(), "ak.tpm")
	t.Setenv("ASSCOR_TPM_AK_PATH", akPath)
	b, err := NewTPM(path)
	if err != nil {
		t.Fatal(err)
	}
	att, err := b.(interface {
		Attest([]byte, []int) (*Attestation, error)
	}).Attest([]byte("nonce-123"), []int{7})
	if err != nil {
		t.Fatal(err)
	}
	if len(att.Quote) == 0 || len(att.Signature) == 0 || len(att.AKPublic) == 0 {
		t.Fatalf("incomplete evidence: quote=%d sig=%d ak=%d", len(att.Quote), len(att.Signature), len(att.AKPublic))
	}
	if len(att.PCRs[7]) != 32 {
		t.Fatalf("PCR 7 length = %d", len(att.PCRs[7]))
	}
	if err := VerifyAttestation(att, []byte("nonce-123"), []int{7}); err != nil {
		t.Fatalf("verified quote: %v", err)
	}
	if err := VerifyAttestation(att, []byte("wrong-nonce"), []int{7}); err == nil {
		t.Fatal("wrong nonce must fail")
	}
	att2, err := b.(interface {
		Attest([]byte, []int) (*Attestation, error)
	}).Attest([]byte("nonce-456"), []int{7})
	if err != nil {
		t.Fatal(err)
	}
	if string(att.AKPublic) != string(att2.AKPublic) {
		t.Fatal("persistent AK public key changed between quotes")
	}
	if _, err := os.Stat(akPath); err != nil {
		t.Fatalf("AK blob missing: %v", err)
	}
	pol, err := NewAttestationPolicy(att)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.Verify(att, []byte("nonce-123")); err != nil {
		t.Fatalf("policy verify: %v", err)
	}
	polPath := filepath.Join(t.TempDir(), "attestation-policy.json")
	if err := pol.Save(polPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAttestationPolicy(polPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.Verify(att, []byte("nonce-123")); err != nil {
		t.Fatalf("loaded policy verify: %v", err)
	}
	badHash := *loaded
	badHash.AKPublicHash = "00"
	if err := badHash.Verify(att, []byte("nonce-123")); err == nil {
		t.Fatal("wrong pinned AK must fail")
	}
	badPCR := *loaded
	badPCR.PCRs = map[int]string{}
	for k, v := range loaded.PCRs {
		badPCR.PCRs[k] = v
	}
	badPCR.PCRs[7] = "00"
	if err := badPCR.Verify(att, []byte("nonce-123")); err == nil {
		t.Fatal("wrong PCR reference must fail")
	}
}
