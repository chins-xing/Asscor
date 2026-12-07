package securemode

import (
	"crypto/rand"
	"encoding/hex"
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

// LoadOrCreateTPMStringKey is the string-key variant used by the commander.
// Legacy plaintext keys are migrated; newly generated keys are 32 random bytes
// encoded as hex so agent-side configuration stays text-compatible.
func LoadOrCreateTPMStringKey(path string) (string, error) {
	sealedPath := path + ".tpm"
	if blob, err := os.ReadFile(sealedPath); err == nil {
		tpm, err := keyTPMFactory()
		if err != nil {
			return "", fmt.Errorf("TPM required for sealed key: %w", err)
		}
		raw, err := tpm.Unseal(blob)
		if err != nil {
			return "", fmt.Errorf("unseal string key: %w", err)
		}
		return string(raw), nil
	}
	var key string
	if legacy, err := os.ReadFile(path); err == nil && len(legacy) > 0 {
		key = string(legacy)
	} else {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("generate string key: %w", err)
		}
		key = hex.EncodeToString(buf)
	}
	if err := SealTPMStringKey(path, key); err != nil {
		return "", err
	}
	_ = os.Remove(path)
	return key, nil
}

// SealTPMStringKey seals a string key at path+".tpm".
func SealTPMStringKey(path, key string) error {
	tpm, err := keyTPMFactory()
	if err != nil {
		return fmt.Errorf("TPM required for string key: %w", err)
	}
	blob, err := tpm.Seal([]byte(key))
	if err != nil {
		return fmt.Errorf("seal string key: %w", err)
	}
	tmp := path + ".tpm.tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return fmt.Errorf("write sealed string key: %w", err)
	}
	if err := os.Rename(tmp, path+".tpm"); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit sealed string key: %w", err)
	}
	return nil
}
