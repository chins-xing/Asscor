//go:build !integrity

package integrity

import (
	"fmt"

	"github.com/chins-xing/asscor/internal/model"
)

// Signer is a no-op signer used when the integrity module is disabled.
type Signer struct{}

// GetSigner returns a no-op signer.
func GetSigner() *Signer { return &Signer{} }

// Sign is a no-op.
func (s *Signer) Sign(r *model.AssessmentResult) {}

// Verify always returns false (no signature is generated when disabled).
func (s *Signer) Verify(r *model.AssessmentResult) bool { return false }

// SignJSON is a no-op when the integrity module is disabled.
func (s *Signer) SignJSON(data []byte) string { return "" }

// VerifyJSON always fails: nothing is signed when the module is disabled.
func (s *Signer) VerifyJSON(data []byte, sig string) error {
	return fmt.Errorf("integrity: module disabled at build time")
}

// VerifyDocument always fails: nothing is signed when the module is disabled.
func VerifyDocument(data []byte) error {
	return fmt.Errorf("integrity: module disabled at build time")
}

// VerifyAlgo always returns true (no algorithm integrity check when disabled).
func VerifyAlgo() bool { return true }

// SetKeyDir is a no-op when the integrity module is disabled.
func SetKeyDir(dir string) {}
