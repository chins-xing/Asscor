//go:build linux

package securemode

import (
	"encoding/binary"
	"fmt"
	"os"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// TPMBinder seals/unseals the run-mode password to the platform TPM.
type TPMBinder interface {
	Seal(data []byte) ([]byte, error)
	Unseal(blob []byte) ([]byte, error)
}

type tpmBinder struct {
	path string
}

// NewTPM opens an explicit TPM device or Unix socket (e.g. swtpm).
func NewTPM(path string) (TPMBinder, error) {
	if path == "" {
		return nil, fmt.Errorf("empty TPM path")
	}
	rwc, err := tpm2.OpenTPM(path)
	if err != nil {
		return nil, fmt.Errorf("open TPM %q: %w", path, err)
	}
	_ = rwc.Close()
	return &tpmBinder{path: path}, nil
}

// NewPlatformTPM opens the first available TPM resource manager/device.
// ASSCOR_TPM_PATH overrides discovery (useful for swtpm in validation).
func NewPlatformTPM() (TPMBinder, error) {
	if p := os.Getenv("ASSCOR_TPM_PATH"); p != "" {
		return NewTPM(p)
	}
	for _, path := range []string{"/dev/tpmrm0", "/dev/tpm0"} {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		rwc, err := tpm2.OpenTPM(path)
		if err != nil {
			continue
		}
		_ = rwc.Close()
		return &tpmBinder{path: path}, nil
	}
	return nil, fmt.Errorf("no TPM device (/dev/tpmrm0 or /dev/tpm0)")
}

var srkTemplate = tpm2.Public{
	Type:       tpm2.AlgRSA,
	NameAlg:    tpm2.AlgSHA256,
	Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth | tpm2.FlagRestricted | tpm2.FlagDecrypt | tpm2.FlagNoDA,
	RSAParameters: &tpm2.RSAParams{
		Symmetric:  &tpm2.SymScheme{Alg: tpm2.AlgAES, KeyBits: 128, Mode: tpm2.AlgCFB},
		KeyBits:    2048,
		ModulusRaw: make([]byte, 256),
	},
}

func (b *tpmBinder) Seal(data []byte) ([]byte, error) {
	rwc, err := tpm2.OpenTPM(b.path)
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}
	defer rwc.Close()
	primary, _, err := tpm2.CreatePrimary(rwc, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", srkTemplate)
	if err != nil {
		return nil, fmt.Errorf("create primary: %w", err)
	}
	defer tpm2.FlushContext(rwc, primary)
	sealedTemplate := tpm2.Public{
		Type:       tpm2.AlgKeyedHash,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagUserWithAuth,
	}
	priv, pub, _, _, _, err := tpm2.CreateKeyWithSensitive(rwc, primary, tpm2.PCRSelection{}, "", "asscor-seal", sealedTemplate, data)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	out := make([]byte, 8+len(priv)+len(pub))
	binary.BigEndian.PutUint32(out[0:4], uint32(len(priv)))
	binary.BigEndian.PutUint32(out[4:8], uint32(len(pub)))
	copy(out[8:], priv)
	copy(out[8+len(priv):], pub)
	return out, nil
}

func (b *tpmBinder) Unseal(blob []byte) ([]byte, error) {
	if len(blob) < 8 {
		return nil, fmt.Errorf("sealed blob too short")
	}
	plen := int(binary.BigEndian.Uint32(blob[0:4]))
	qlen := int(binary.BigEndian.Uint32(blob[4:8]))
	if plen < 0 || qlen < 0 || 8+plen+qlen != len(blob) {
		return nil, fmt.Errorf("sealed blob malformed")
	}
	priv := blob[8 : 8+plen]
	pub := blob[8+plen:]
	rwc, err := tpm2.OpenTPM(b.path)
	if err != nil {
		return nil, fmt.Errorf("open TPM: %w", err)
	}
	defer rwc.Close()
	primary, _, err := tpm2.CreatePrimary(rwc, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", srkTemplate)
	if err != nil {
		return nil, fmt.Errorf("create primary: %w", err)
	}
	defer tpm2.FlushContext(rwc, primary)
	item, _, err := tpm2.Load(rwc, primary, "", pub, priv)
	if err != nil {
		return nil, fmt.Errorf("load sealed object: %w", err)
	}
	defer func(h tpmutil.Handle) { _ = tpm2.FlushContext(rwc, h) }(item)
	out, err := tpm2.Unseal(rwc, item, "asscor-seal")
	if err != nil {
		return nil, fmt.Errorf("unseal: %w", err)
	}
	return out, nil
}
