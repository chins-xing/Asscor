package securemode

import (
	"os"
	"testing"
)

func TestKernelBindingMismatchRequiresAdmin(t *testing.T) {
	c := newTestController(t)
	tpm := &fakeTPM{}
	c.TPM = tpm
	c.TPMRequired = true
	if err := c.EnterRun("admin"); err != nil {
		t.Fatal(err)
	}
	// Replace the sealed binding with a different hash.
	wrong, err := tpm.Seal([]byte(`{"kernel_hash":"deadbeef"}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(KernelBindingFile(c.DataDir), wrong, 0o600); err != nil {
		t.Fatal(err)
	}
	c2 := NewController(c.DataDir, c.Vaults)
	c2.TPM = tpm
	c2.TPMRequired = true
	if err := c2.Startup(); err == nil {
		t.Fatal("startup must reject a mismatched kernel binding")
	}
	if err := c2.RebindKernel("wrong"); err == nil {
		t.Fatal("rebind must reject a wrong admin password")
	}
	if err := c2.RebindKernel("admin"); err != nil {
		t.Fatalf("admin password must rebind: %v", err)
	}
	if err := c2.Startup(); err != nil {
		t.Fatalf("startup after rebind: %v", err)
	}
}
