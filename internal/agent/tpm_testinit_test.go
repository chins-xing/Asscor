package agent

import "github.com/chins-xing/asscor/internal/securemode"

type testTPM struct{}

func (testTPM) Seal(data []byte) ([]byte, error) { return append([]byte(nil), data...), nil }
func (testTPM) Unseal(blob []byte) ([]byte, error) {
	return append([]byte(nil), blob...), nil
}

func init() {
	// Most agent tests exercise the password/mTLS state machine without a
	// platform TPM. TPM-specific tests flip this back to true.
	requireAgentTPMBinding = false
	newAgentTPM = func() (securemode.TPMBinder, error) { return testTPM{}, nil }
}
