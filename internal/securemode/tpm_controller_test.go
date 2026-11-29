package securemode

import (
	"bytes"
	"fmt"
	"os"
	"testing"
)

type fakeTPM struct{ data []byte }

func (f *fakeTPM) Seal(data []byte) ([]byte, error) {
	f.data = append([]byte(nil), data...)
	return append([]byte(nil), data...), nil
}
func (f *fakeTPM) Unseal(blob []byte) ([]byte, error) {
	if !bytes.Equal(blob, f.data) {
		return nil, fmt.Errorf("sealed blob mismatch")
	}
	return append([]byte(nil), f.data...), nil
}

func TestTPMRequiredWithoutBinderFailsClosed(t *testing.T) {
	c := newTestController(t)
	c.TPMRequired = true
	if err := c.EnterRun("pw"); err == nil {
		t.Fatal("EnterRun must fail without a TPM binder")
	}
}

func TestControllerTPMBindingEnterUnlockExit(t *testing.T) {
	c := newTestController(t)
	tpm := &fakeTPM{}
	c.TPM = tpm
	c.TPMRequired = true
	if err := c.EnterRun("pw"); err != nil {
		t.Fatal(err)
	}
	if err := c.ExitRun("pw"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadMarker(MarkerPath(c.DataDir)); err != nil {
		t.Fatal(err)
	}

	// Restart in run mode with the same sealed TPM data.
	c.TPM = tpm
	if err := c.EnterRun("pw"); err != nil {
		t.Fatal(err)
	}
	c2 := NewController(c.DataDir, c.Vaults)
	c2.TPM = tpm
	c2.TPMRequired = true
	if err := c2.Startup(); err != nil {
		t.Fatal(err)
	}
	if err := c2.Unlock("pw"); err != nil {
		t.Fatal(err)
	}
	// A different TPM binding must be rejected even with the right password.
	tpm.data = []byte("other")
	if err := c2.ExitRun("pw"); err == nil {
		t.Fatal("exit must fail when TPM binding does not match")
	}
}

func TestRealTPMSealUnseal(t *testing.T) {
	path := os.Getenv("ASSCOR_TPM_PATH")
	if path == "" {
		t.Skip("ASSCOR_TPM_PATH not set")
	}
	b, err := NewTPM(path)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := b.Seal([]byte("tpm-secret"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Unseal(blob)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "tpm-secret" {
		t.Fatalf("unsealed = %q", got)
	}
}

func TestStartupRunRequiresSealedTPMBlob(t *testing.T) {
	c := newTestController(t)
	tpm := &fakeTPM{}
	c.TPM = tpm
	c.TPMRequired = true
	if err := c.EnterRun("pw"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(TPMSealedFile(c.DataDir)); err != nil {
		t.Fatal(err)
	}
	c2 := NewController(c.DataDir, c.Vaults)
	c2.TPM = tpm
	c2.TPMRequired = true
	if err := c2.Startup(); err == nil {
		t.Fatal("Startup in run mode must fail without a sealed TPM blob")
	}
}

func TestSetPasswordResealsTPM(t *testing.T) {
	c := newTestController(t)
	tpm := &fakeTPM{}
	c.TPM = tpm
	c.TPMRequired = true
	if err := c.EnterRun("old"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPassword("old", "new"); err != nil {
		t.Fatal(err)
	}
	if string(tpm.data) != "new" {
		t.Fatalf("sealed data = %q, want new", tpm.data)
	}
	if err := c.ExitRun("new"); err != nil {
		t.Fatal(err)
	}
}
