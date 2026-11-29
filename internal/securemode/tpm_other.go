//go:build !linux

package securemode

import "errors"

type TPMBinder interface {
	Seal(data []byte) ([]byte, error)
	Unseal(blob []byte) ([]byte, error)
}

func NewTPM(path string) (TPMBinder, error) {
	return nil, errors.New("TPM binding is only supported on Linux")
}

func NewPlatformTPM() (TPMBinder, error) {
	return nil, errors.New("TPM binding is only supported on Linux")
}
