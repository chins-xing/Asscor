package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// testPKI is a throwaway CA used to exercise the agent's TLS verification
// settings against a real TLS server (audit U-16: unknown CA / expired /
// hostname mismatch must fail in a production configuration).
type testPKI struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "asscor-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testPKI{caCert: cert, caKey: key}
}

func (p *testPKI) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	return pool
}

func (p *testPKI) serverCert(t *testing.T, dnsNames []string, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "asscor-kernel"},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startTLSServer runs a TLS listener on 127.0.0.1 and returns its address.
func startTLSServer(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func dial(t *testing.T, addr string, cfg *tls.Config) error {
	t.Helper()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err == nil {
		_ = conn.Close()
	}
	return err
}

// TestBuildClientTLSConfigStrictByDefault pins U-16: verification is on unless
// the operator set TLSSkipVerify explicitly, and the SNI/ServerName is always
// applied.
func TestBuildClientTLSConfigStrictByDefault(t *testing.T) {
	cfg := buildClientTLSConfig(nil, tls.Certificate{}, "kernel.example", false)
	if cfg.InsecureSkipVerify {
		t.Fatal("InsecureSkipVerify must default to false")
	}
	if cfg.ServerName != "kernel.example" {
		t.Errorf("ServerName = %q, want kernel.example", cfg.ServerName)
	}
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x, want TLS 1.2", cfg.MinVersion)
	}
}

// TestBuildClientTLSConfigHonoursExplicitSkip keeps the documented escape
// hatch: TLSSkipVerify=true is the only path that disables verification.
func TestBuildClientTLSConfigHonoursExplicitSkip(t *testing.T) {
	cfg := buildClientTLSConfig(nil, tls.Certificate{}, "kernel.example", true)
	if !cfg.InsecureSkipVerify {
		t.Fatal("explicit TLSSkipVerify must be honoured")
	}
}

// TestTLSRejectsUnknownAuthority: a server whose CA is not trusted fails.
func TestTLSRejectsUnknownAuthority(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTLSServer(t, pki.serverCert(t, []string{"localhost"}, time.Now().Add(time.Hour)))

	cfg := buildClientTLSConfig(x509.NewCertPool(), tls.Certificate{}, "localhost", false)
	err := dial(t, addr, cfg)
	if err == nil {
		t.Fatal("handshake with an unknown CA must fail")
	}
	if !strings.Contains(err.Error(), "unknown authority") && !strings.Contains(err.Error(), "certificate") {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestTLSRejectsHostnameMismatch: trusting the CA is not enough when the
// certificate is issued for a different name.
func TestTLSRejectsHostnameMismatch(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTLSServer(t, pki.serverCert(t, []string{"localhost"}, time.Now().Add(time.Hour)))

	cfg := buildClientTLSConfig(pki.pool(), tls.Certificate{}, "wrong.example", false)
	err := dial(t, addr, cfg)
	if err == nil {
		t.Fatal("handshake with a mismatched hostname must fail")
	}
	if !strings.Contains(err.Error(), "not valid for") && !strings.Contains(err.Error(), "x509") {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestTLSRejectsExpiredCertificate: a trusted-but-expired certificate fails.
func TestTLSRejectsExpiredCertificate(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTLSServer(t, pki.serverCert(t, []string{"localhost"}, time.Now().Add(-time.Hour)))

	cfg := buildClientTLSConfig(pki.pool(), tls.Certificate{}, "localhost", false)
	err := dial(t, addr, cfg)
	if err == nil {
		t.Fatal("handshake with an expired certificate must fail")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("unexpected error: %v", err)
	}
}

// TestTLSDiagnosticDoesNotWeakenTrust documents the diagnoseTLS behavior:
// only the explicit TLSSkipVerify setting produces an unauthenticated probe.
func TestTLSDiagnosticDoesNotWeakenTrust(t *testing.T) {
	// The diagnostic config is derived in diagnoseTLS; the invariant we can
	// assert here is that buildClientTLSConfig is the single decision point
	// and that a strict config rejects an unknown CA (covered above).
	if cfg := buildClientTLSConfig(nil, tls.Certificate{}, "localhost", false); cfg.InsecureSkipVerify {
		t.Fatal("strict diagnostic path must verify the peer")
	}
}
