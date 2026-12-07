package securemode

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/legacy/tpm2"
)

func akPublicBlob(t *testing.T, key *rsa.PublicKey) []byte {
	t.Helper()
	pub := tpm2.Public{
		Type:       tpm2.AlgRSA,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth | tpm2.FlagRestricted | tpm2.FlagSign,
		RSAParameters: &tpm2.RSAParams{
			KeyBits:    2048,
			ModulusRaw: key.N.Bytes(),
		},
	}
	blob, err := pub.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestAKCertificateIssueAndVerify(t *testing.T) {
	akKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(caKey)})
	att := &Attestation{AKPublic: akPublicBlob(t, &akKey.PublicKey)}
	certPEM, err := IssueAKCertificate(att, caCertPEM, caKeyPEM, "ak-test")
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if err := VerifyAKCertificate(att, certPEM, roots); err != nil {
		t.Fatalf("verify: %v", err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad := &Attestation{AKPublic: akPublicBlob(t, &other.PublicKey)}
	if err := VerifyAKCertificate(bad, certPEM, roots); err == nil {
		t.Fatal("certificate for another AK must fail")
	}
}
