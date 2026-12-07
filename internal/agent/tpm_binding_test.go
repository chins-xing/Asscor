package agent

import (
	"errors"
	"os"
	"sync"
	"testing"

	apiv1 "github.com/chins-xing/asscor/api/v1"
	"github.com/chins-xing/asscor/internal/securemode"
)

type mismatchTPM struct {
	mu    sync.Mutex
	blobs map[string][]byte
}

func (m *mismatchTPM) Seal(data []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blobs == nil {
		m.blobs = map[string][]byte{}
	}
	blob := append([]byte(nil), data...)
	m.blobs[string(blob)] = append([]byte(nil), data...)
	return blob, nil
}
func (m *mismatchTPM) Unseal(blob []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.blobs[string(blob)]
	if !ok {
		return nil, errors.New("sealed blob mismatch")
	}
	return append([]byte(nil), data...), nil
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
	tpm.blobs = map[string][]byte{}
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

func TestAgentBinaryBindingRejectsReplacement(t *testing.T) {
	tpm := &mismatchTPM{}
	withAgentTPM(t, tpm)
	oldHash := currentAgentHash
	currentAgentHash = func() (string, error) { return "bound-hash", nil }
	t.Cleanup(func() { currentAgentHash = oldHash })
	v, _ := newSecureTestVault(t)
	a := NewAgent(DefaultConfig())
	if err := a.InitSecureMode(v); err != nil {
		t.Fatal(err)
	}
	if err := a.secureMaybeBootstrap(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(agentBinaryTPMPath(v)); err != nil {
		t.Fatal(err)
	}
	currentAgentHash = func() (string, error) { return "replaced-hash", nil }
	a2 := NewAgent(DefaultConfig())
	if err := a2.InitSecureMode(v); err == nil {
		t.Fatal("replaced agent binary must fail closed")
	}
}

func TestSecureModeHaltStopsAgent(t *testing.T) {
	stopped := false
	old := agentHalt
	agentHalt = func() { stopped = true }
	t.Cleanup(func() { agentHalt = old })
	a := NewAgent(DefaultConfig())
	if err := a.handleSecureModeResponse(&apiv1.HeartbeatResponse{SecureModeHalt: true}); err != nil {
		t.Fatal(err)
	}
	if !stopped {
		t.Fatal("halt must stop the agent")
	}
}
