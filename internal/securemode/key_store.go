package securemode

import (
	"crypto/rand"
	"fmt"
	"os"
)

// keyTPMFactory is replaceable in tests.
var keyTPMFactory = NewPlatformTPM

// LoadOrCreateTPMKey returns a TPM-sealed application key.
//
// Path is the legacy plaintext key path; the sealed blob lives at path+".tpm".
// Migration: if only the legacy plaintext key exists, it is sealed and the
// plaintext file is removed. The TPM policy (PCR profile) applies, so a boot
// change makes the key unavailable until re-enrolled.
func LoadOrCreateTPMKey(path string, size int) ([]byte, error) {
	if size <= 0 {
		return nil, fmt.Errorf("invalid key size %d", size)
	}
	sealedPath := path + ".tpm"
	if blob, err := os.ReadFile(sealedPath); err == nil {
		tpm, err := keyTPMFactory()
		if err != nil {
			return nil, fmt.Errorf("TPM required for sealed key: %w", err)
		}
		key, err := tpm.Unseal(blob)
		if err != nil {
			return nil, fmt.Errorf("unseal application key: %w", err)
		}
		if len(key) != size {
			return nil, fmt.Errorf("sealed key length %d, want %d", len(key), size)
		}
		return key, nil
	}
	var key []byte
	if legacy, err := os.ReadFile(path); err == nil && len(legacy) == size {
		key = legacy
	}
	if len(key) == 0 {
		key = make([]byte, size)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generate application key: %w", err)
		}
	}
	tpm, err := keyTPMFactory()
	if err != nil {
		return nil, fmt.Errorf("TPM required for application key: %w", err)
	}
	blob, err := tpm.Seal(key)
	if err != nil {
		return nil, fmt.Errorf("seal application key: %w", err)
	}
	tmp := sealedPath + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return nil, fmt.Errorf("write sealed application key: %w", err)
	}
	if err := os.Rename(tmp, sealedPath); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("commit sealed application key: %w", err)
	}
	if _, err := os.Stat(path); err == nil {
		_ = os.Remove(path)
	}
	return key, nil
}
