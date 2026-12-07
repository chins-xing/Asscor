package securemode

// Attestation is TPM quote evidence: the TPM's signed attestation over a
// caller nonce and the selected PCR values. Verification requires a verifier
// that trusts the returned AK public key; this module only produces evidence.
type Attestation struct {
	Quote     []byte         `json:"quote"`
	Signature []byte         `json:"signature"`
	AKPublic  []byte         `json:"ak_public"`
	PCRs      map[int][]byte `json:"pcrs"`
	Nonce     []byte         `json:"nonce"`
}
