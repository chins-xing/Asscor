package securemode

import (
	"testing"
	"time"
)

func TestKernelIntegrityGuardFiresOnMismatch(t *testing.T) {
	c := newTestController(t)
	tpm := &fakeTPM{}
	c.TPM = tpm
	c.TPMRequired = true
	if err := c.EnterRun("pw"); err != nil {
		t.Fatal(err)
	}
	c.StopKernelIntegrityGuard()
	fired := make(chan error, 1)
	if err := c.StartKernelIntegrityGuard(10*time.Millisecond, func(err error) { fired <- err }); err != nil {
		t.Fatal(err)
	}
	tpm.bad = true
	select {
	case err := <-fired:
		if err == nil {
			t.Fatal("expected an integrity error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("integrity guard did not fire")
	}
	c.StopKernelIntegrityGuard()
}
