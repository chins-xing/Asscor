package securemode

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"

	"github.com/google/go-tpm/legacy/tpm2"
)

// VerifyAttestation checks a TPM quote against the returned AK public key,
// the caller nonce, and the expected PCR selection. It establishes that the
// quote was signed by that AK over that nonce/PCR digest; it does NOT establish
// that the AK belongs to a trusted platform (no AK certificate/registration).
func VerifyAttestation(att *Attestation, expectedNonce []byte, expectedPCRs []int) error {
	if att == nil || len(att.Quote) == 0 || len(att.Signature) == 0 || len(att.AKPublic) == 0 {
		return fmt.Errorf("incomplete attestation")
	}
	pub, err := tpm2.DecodePublic(att.AKPublic)
	if err != nil {
		return fmt.Errorf("decode AK public: %w", err)
	}
	if pub.Type != tpm2.AlgRSA || pub.RSAParameters == nil {
		return fmt.Errorf("unsupported AK type %v", pub.Type)
	}
	sig, err := tpm2.DecodeSignature(bytes.NewBuffer(att.Signature))
	if err != nil {
		return fmt.Errorf("decode quote signature: %w", err)
	}
	if (sig.Alg != tpm2.AlgRSA && sig.Alg != tpm2.AlgRSASSA) || sig.RSA == nil {
		return fmt.Errorf("unsupported quote signature %v", sig.Alg)
	}
	rsaPub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(pub.RSAParameters.ModulusRaw),
		E: int(pub.RSAParameters.Exponent()),
	}
	sum := sha256.Sum256(att.Quote)
	if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, sum[:], sig.RSA.Signature); err != nil {
		return fmt.Errorf("quote signature: %w", err)
	}
	ad, err := tpm2.DecodeAttestationData(att.Quote)
	if err != nil {
		return fmt.Errorf("decode attestation: %w", err)
	}
	if !bytes.Equal(ad.ExtraData, expectedNonce) || !bytes.Equal(att.Nonce, expectedNonce) {
		return fmt.Errorf("quote nonce mismatch")
	}
	if ad.AttestedQuoteInfo == nil {
		return fmt.Errorf("quote missing attested PCR info")
	}
	if len(expectedPCRs) == 0 {
		expectedPCRs = []int{7, 11, 14}
	}
	gotPCRs := ad.AttestedQuoteInfo.PCRSelection.PCRs
	if len(gotPCRs) != len(expectedPCRs) {
		return fmt.Errorf("PCR selection mismatch: got %v want %v", gotPCRs, expectedPCRs)
	}
	for i := range gotPCRs {
		if gotPCRs[i] != expectedPCRs[i] {
			return fmt.Errorf("PCR selection mismatch: got %v want %v", gotPCRs, expectedPCRs)
		}
	}
	// TPM quote digest = hash over concatenated selected PCR values.
	h := sha256.New()
	for _, p := range expectedPCRs {
		v, ok := att.PCRs[p]
		if !ok {
			return fmt.Errorf("missing PCR %d value", p)
		}
		h.Write(v)
	}
	if !bytes.Equal(h.Sum(nil), ad.AttestedQuoteInfo.PCRDigest) {
		return fmt.Errorf("PCR digest mismatch")
	}
	return nil
}
