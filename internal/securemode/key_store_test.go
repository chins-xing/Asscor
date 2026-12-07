package securemode

import (
	"os"
	"path/filepath"
	"testing"
)

type keyFakeTPM struct{ data []byte }

func (k *keyFakeTPM) Seal(d []byte) ([]byte, error) {
	k.data = append([]byte(nil), d...)
	return append([]byte("blob:"), d...), nil
}
func (k *keyFakeTPM) Unseal(b []byte) ([]byte, error) {
	if len(b) < 5 || string(b[:5]) != "blob:" {
		return nil, os.ErrInvalid
	}
	return append([]byte(nil), b[5:]...), nil
}

func TestLoadOrCreateTPMKeyMigratesLegacy(t *testing.T) {
	fake := &keyFakeTPM{}
	old := keyTPMFactory
	keyTPMFactory = func() (TPMBinder, error) { return fake, nil }
	t.Cleanup(func() { keyTPMFactory = old })

	dir := t.TempDir()
	path := filepath.Join(dir, "assessment-key")
	legacy := make([]byte, 32)
	for i := range legacy {
		legacy[i] = byte(i)
	}
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadOrCreateTPMKey(path, 32)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(legacy) {
		t.Fatal("legacy key must be preserved")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("legacy plaintext key must be removed after sealing")
	}
	if _, err := os.Stat(path + ".tpm"); err != nil {
		t.Fatal("sealed key missing")
	}
	again, err := LoadOrCreateTPMKey(path, 32)
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != string(legacy) {
		t.Fatal("sealed key must reload")
	}
}

func TestLoadOrCreateTPMStringKeyMigratesLegacy(t *testing.T) {
	fake := &keyFakeTPM{}
	old := keyTPMFactory
	keyTPMFactory = func() (TPMBinder, error) { return fake, nil }
	t.Cleanup(func() { keyTPMFactory = old })
	dir := t.TempDir()
	path := filepath.Join(dir, "hmac-key")
	if err := os.WriteFile(path, []byte("legacy-hmac-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadOrCreateTPMStringKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "legacy-hmac-key" {
		t.Fatalf("got %q", got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("plaintext HMAC key must be removed")
	}
	again, err := LoadOrCreateTPMStringKey(path)
	if err != nil || again != got {
		t.Fatalf("reload = %q, %v", again, err)
	}
}
