package securemode

import (
	"crypto/subtle"
	"fmt"
	"os"
	"path/filepath"
)

// TPMSealedFile is the sealed run-mode password blob under DataDir.
func TPMSealedFile(dataDir string) string { return filepath.Join(dataDir, "securemode.tpm") }

// EnableTPM discovers the platform TPM and makes it mandatory for all
// password transitions. It fails closed when no TPM is available.
func (c *Controller) EnableTPM() error {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	binder, err := NewPlatformTPM()
	if err != nil {
		return fmt.Errorf("secure mode requires TPM: %w", err)
	}
	c.TPM = binder
	c.TPMRequired = true
	return nil
}

func (c *Controller) requireTPM() error {
	if c.TPMRequired && c.TPM == nil {
		return fmt.Errorf("secure mode requires TPM binding but no TPM is available")
	}
	return nil
}

func (c *Controller) sealTPMLocked(password string) error {
	if c.TPM == nil {
		return c.requireTPM()
	}
	blob, err := c.TPM.Seal([]byte(password))
	if err != nil {
		return fmt.Errorf("TPM seal: %w", err)
	}
	path := TPMSealedFile(c.DataDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return fmt.Errorf("write sealed TPM blob: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit sealed TPM blob: %w", err)
	}
	return nil
}

func (c *Controller) verifyTPMLocked(password string) error {
	if c.TPM == nil {
		return c.requireTPM()
	}
	blob, err := os.ReadFile(TPMSealedFile(c.DataDir))
	if err != nil {
		return fmt.Errorf("read sealed TPM blob: %w", err)
	}
	got, err := c.TPM.Unseal(blob)
	if err != nil {
		return fmt.Errorf("TPM unseal: %w", err)
	}
	if subtle.ConstantTimeCompare(got, []byte(password)) != 1 {
		return fmt.Errorf("TPM binding does not match the supplied password")
	}
	return nil
}

func (c *Controller) clearTPMLocked() {
	_ = os.Remove(TPMSealedFile(c.DataDir))
}
