package agent

import (
	"errors"
	"os"
	"testing"

	"github.com/chins-xing/asscor/internal/securemode"
)

type mismatchTPM struct{ data []byte }

func (m *mismatchTPM) Seal(data []byte) ([]byte, error) {
	m.data = append([]byte(nil), data...)
	return append([]byte(nil), data...), nil
}
func (m *mismatchTPM) Unseal(blob []byte) ([]byte, error) {
	if string(blob) != string(m.data) {
		return nil, errors.New("sealed blob mismatch")
	}
	return append([]byte(nil), m.data...), nil
}

func withAgentTPM(t *testing.T, binder securemode.TPMBinder) {
	t.Helper()
	oldReq, oldNew := requireAgentTPMBinding, newAgentTPM
	requireAgentTPMBinding = true
	newAgentTPM = func() (securemode.TPMBinder, error) { return binder, nil }
	t.Cleanup(func() { requireAgentTPMBinding, newAgentTPM = oldReq, oldNew })
}

func TestAgentTPMBindingBootstrapAndUnlock(t *testing.T) {
	tpm := &mismatchTPM{}
	withAgentTPM(t, tpm)
	v, _ := newSecureTestVault(t)
	a := NewAgent(DefaultConfig())
	if err := a.InitSecureMode(v); err != nil {
		t.Fatal(err)
	}
	if err := a.secureMaybeBootstrap(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(agentTPMPath(v)); err != nil {
		t.Fatalf("TPM blob missing: %v", err)
	}
	pw := a.secure.password

	v2 := &securemode.Vault{DataDir: v.DataDir, ConfigPath: v.ConfigPath, BootstrapHeader: v.BootstrapHeader}
	a2 := NewAgent(DefaultConfig())
	if err := a2.InitSecureMode(v2); err != nil {
		t.Fatal(err)
	}
	if !a2.secure.locked {
		t.Fatal("restart must be locked")
	}
	if err := a2.unlockWithPassword(pw); err != nil {
		t.Fatal(err)
	}
	tpm.data = []byte("different")
	a2.secure.locked = true
	if err := a2.unlockWithPassword(pw); err == nil {
		t.Fatal("unlock must fail when TPM binding differs")
	}
}

func TestAgentTPMRequiredFailsClosed(t *testing.T) {
	oldReq, oldNew := requireAgentTPMBinding, newAgentTPM
	requireAgentTPMBinding = true
	newAgentTPM = func() (securemode.TPMBinder, error) { return nil, errors.New("no TPM") }
	t.Cleanup(func() { requireAgentTPMBinding, newAgentTPM = oldReq, oldNew })

	v, _ := newSecureTestVault(t)
	a := NewAgent(DefaultConfig())
	if err := a.InitSecureMode(v); err == nil {
		t.Fatal("InitSecureMode must fail closed without TPM")
	}
}
