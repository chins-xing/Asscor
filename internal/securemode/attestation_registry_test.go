package securemode

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path/filepath"
	"testing"
	"time"
)

func testCA(t *testing.T) ([]byte, []byte, *x509.CertPool) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	ca, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return certPEM, keyPEM, roots
}

func TestAKRegistryRegisterRevoke(t *testing.T) {
	akKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	caCert, caKey, roots := testCA(t)
	att := &Attestation{AKPublic: akPublicBlob(t, &akKey.PublicKey)}
	certPEM, err := IssueAKCertificate(att, caCert, caKey, "ak-registry")
	if err != nil {
		t.Fatal(err)
	}
	reg := NewAKRegistry()
	if err := reg.Register(att, certPEM, roots); err != nil {
		t.Fatal(err)
	}
	if err := reg.VerifyRegistered(att, certPEM, roots); err != nil {
		t.Fatalf("registered: %v", err)
	}
	hash := AKPublicHash(att.AKPublic)
	if err := reg.Revoke(hash); err != nil {
		t.Fatal(err)
	}
	if err := reg.VerifyRegistered(att, certPEM, roots); err == nil {
		t.Fatal("revoked AK must fail")
	}
	path := filepath.Join(t.TempDir(), "ak-registry.json")
	if err := reg.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAKRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Entries[hash].RevokedAt == nil {
		t.Fatal("revocation must persist")
	}
}
