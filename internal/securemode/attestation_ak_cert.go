package securemode

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"time"

	"github.com/google/go-tpm/legacy/tpm2"
)

// IssueAKCertificate signs an X.509 certificate for the AK public key in att.
// The CA key is supplied by the deployment; this function does not create or
// protect a CA.
func IssueAKCertificate(att *Attestation, caCertPEM, caKeyPEM []byte, subject string) ([]byte, error) {
	if att == nil || len(att.AKPublic) == 0 {
		return nil, fmt.Errorf("empty attestation")
	}
	pub, err := tpm2.DecodePublic(att.AKPublic)
	if err != nil || pub.Type != tpm2.AlgRSA || pub.RSAParameters == nil {
		return nil, fmt.Errorf("decode AK public: %w", err)
	}
	akPub := &rsa.PublicKey{N: new(big.Int).SetBytes(pub.RSAParameters.ModulusRaw), E: int(pub.RSAParameters.Exponent())}
	caCert, caKey, err := parseCA(caCertPEM, caKeyPEM)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: subject},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, akPub, caKey)
	if err != nil {
		return nil, fmt.Errorf("create AK certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func parseCA(certPEM, keyPEM []byte) (*x509.Certificate, crypto.Signer, error) {
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return nil, nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, nil, fmt.Errorf("invalid CA key PEM")
	}
	var key any
	switch kb.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(kb.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			key, err = x509.ParseECPrivateKey(kb.Bytes)
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("parse CA key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, nil, fmt.Errorf("CA key is not a signer")
	}
	return cert, signer, nil
}

// VerifyAKCertificate verifies the AK certificate chain and that the
// certificate's public key is the AK key that signed the quote.
func VerifyAKCertificate(att *Attestation, certPEM []byte, roots *x509.CertPool) error {
	if att == nil || len(att.AKPublic) == 0 {
		return fmt.Errorf("empty attestation")
	}
	pub, err := tpm2.DecodePublic(att.AKPublic)
	if err != nil || pub.RSAParameters == nil {
		return fmt.Errorf("decode AK public: %w", err)
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil {
		return fmt.Errorf("invalid AK certificate PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return fmt.Errorf("parse AK certificate: %w", err)
	}
	if roots == nil {
		return fmt.Errorf("CA roots required")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		return fmt.Errorf("verify AK certificate: %w", err)
	}
	akPub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("AK certificate is not RSA")
	}
	want := &rsa.PublicKey{N: new(big.Int).SetBytes(pub.RSAParameters.ModulusRaw), E: int(pub.RSAParameters.Exponent())}
	if akPub.N.Cmp(want.N) != 0 || akPub.E != want.E {
		return fmt.Errorf("AK certificate public key does not match quote AK")
	}
	return nil
}
