package securemode

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// KernelBinding is the TPM-sealed record of the kernel binary that first
// entered run mode.
type KernelBinding struct {
	KernelHash string    `json:"kernel_hash"`
	BoundAt    time.Time `json:"bound_at"`
}

// KernelBindingFile returns the TPM-sealed kernel-binding blob path.
func KernelBindingFile(dataDir string) string {
	return filepath.Join(dataDir, "securemode-kernel.tpm")
}

// CurrentKernelHash returns the SHA-256 of the running executable.
func CurrentKernelHash() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable: %w", err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return "", fmt.Errorf("read executable: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func (c *Controller) bindKernelLocked() error {
	if c.TPM == nil {
		return c.requireTPM()
	}
	hash, err := CurrentKernelHash()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(KernelBinding{KernelHash: hash, BoundAt: time.Now().UTC()})
	if err != nil {
		return err
	}
	blob, err := c.TPM.Seal(payload)
	if err != nil {
		return fmt.Errorf("TPM seal kernel binding: %w", err)
	}
	path := KernelBindingFile(c.DataDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return fmt.Errorf("write kernel binding: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit kernel binding: %w", err)
	}
	c.kernelHash = hash
	return nil
}

func (c *Controller) verifyKernelLocked() error {
	if c.TPM == nil {
		return c.requireTPM()
	}
	blob, err := os.ReadFile(KernelBindingFile(c.DataDir))
	if err != nil {
		return fmt.Errorf("kernel binding missing: %w", err)
	}
	raw, err := c.TPM.Unseal(blob)
	if err != nil {
		return fmt.Errorf("TPM unseal kernel binding: %w", err)
	}
	var b KernelBinding
	if err := json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("decode kernel binding: %w", err)
	}
	hash, err := CurrentKernelHash()
	if err != nil {
		return err
	}
	if b.KernelHash != hash {
		return fmt.Errorf("kernel binary hash mismatch: bound=%s current=%s", b.KernelHash, hash)
	}
	c.kernelHash = hash
	return nil
}

// RebindKernel re-seals the current kernel hash after verifying the admin
// (run-mode) password. This is the only way to recover from a changed binary.
func (c *Controller) RebindKernel(adminPassword string) error {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	if !c.Password.Verify(adminPassword) {
		return fmt.Errorf("rebind kernel: incorrect admin password")
	}
	if err := c.bindKernelLocked(); err != nil {
		return err
	}
	return nil
}

// startKernelGuardLocked starts the guard; caller holds c.Mu.
func (c *Controller) startKernelGuardLocked() {
	if c.TPM == nil || c.monitorStop != nil {
		return
	}
	interval := c.IntegrityInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	stop := make(chan struct{})
	c.monitorStop = stop
	onFail := c.OnIntegrityFailure
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				c.Mu.Lock()
				err := c.verifyKernelLocked()
				c.Mu.Unlock()
				if err != nil {
					if onFail != nil {
						onFail(err)
					}
					return
				}
			}
		}
	}()
}

// stopKernelGuardLocked stops the guard; caller holds c.Mu.
func (c *Controller) stopKernelGuardLocked() {
	if c.monitorStop != nil {
		close(c.monitorStop)
		c.monitorStop = nil
	}
}

// StartKernelIntegrityGuard checks the running binary against the TPM-sealed
// binding at the given interval. onFail is invoked once on the first mismatch.
func (c *Controller) StartKernelIntegrityGuard(interval time.Duration, onFail func(error)) error {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	if c.TPM == nil {
		return c.requireTPM()
	}
	if interval > 0 {
		c.IntegrityInterval = interval
	}
	if onFail != nil {
		c.OnIntegrityFailure = onFail
	}
	c.startKernelGuardLocked()
	return nil
}

// StopKernelIntegrityGuard stops the periodic check.
func (c *Controller) StopKernelIntegrityGuard() {
	c.Mu.Lock()
	defer c.Mu.Unlock()
	c.stopKernelGuardLocked()
}

// KernelBindingHash returns the last verified kernel hash (empty before binding).
func (c *Controller) KernelBindingHash() string {
	c.Mu.RLock()
	defer c.Mu.RUnlock()
	return c.kernelHash
}

// VerifyKernelBinding re-checks the current binary against the TPM binding.
func (c *Controller) VerifyKernelBinding() error {
	c.Mu.RLock()
	defer c.Mu.RUnlock()
	return c.verifyKernelLocked()
}
