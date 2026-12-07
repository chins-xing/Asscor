//go:build linux

package securemode

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

// TPMBinder seals/unseals the run-mode password to the platform TPM.
type TPMBinder interface {
	Seal(data []byte) ([]byte, error)
	Unseal(blob []byte) ([]byte, error)
}

type tpmBinder struct {
	path   string
	pcrs   []int
	akPath string
}

var sealMagic = []byte("ASSCORP1")

// parsePCRs reads ASSCOR_TPM_PCRS. Empty/default = PCR 7 (Secure Boot
// policy); "off"/"none" disables PCR binding; otherwise a comma list.
func parsePCRs() []int {
	v := strings.TrimSpace(os.Getenv("ASSCOR_TPM_PCRS"))
	switch strings.ToLower(v) {
	case "off", "none", "0":
		return nil
	case "":
		// systemd's well-known policy suggests 7 (Secure Boot), 11 (kernel
		// boot) and 14 (shim/MOK). Sealing to all three binds measured boot,
		// not just the Secure Boot switch.
		return []int{7, 11, 14}
	}
	var out []int
	for _, p := range strings.Split(v, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 0 || n > 23 {
			continue
		}
		out = append(out, n)
	}
	return out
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
	return &tpmBinder{path: path, pcrs: parsePCRs(), akPath: akPath()}, nil
}

func akPath() string {
	if p := os.Getenv("ASSCOR_TPM_AK_PATH"); p != "" {
		return p
	}
	return "/var/lib/asscor/securemode-ak.tpm"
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
		return &tpmBinder{path: path, pcrs: parsePCRs(), akPath: akPath()}, nil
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

	if len(b.pcrs) == 0 {
		return b.sealLegacy(rwc, primary, data)
	}
	sel := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: b.pcrs}
	session, _, err := tpm2.StartAuthSession(rwc, tpm2.HandleNull, tpm2.HandleNull, make([]byte, 32), nil, tpm2.SessionPolicy, tpm2.AlgNull, tpm2.AlgSHA256)
	if err != nil {
		return nil, fmt.Errorf("start policy session: %w", err)
	}
	defer tpm2.FlushContext(rwc, session)
	if err := tpm2.PolicyPCR(rwc, session, nil, sel); err != nil {
		return nil, fmt.Errorf("policy PCR: %w", err)
	}
	digest, err := tpm2.PolicyGetDigest(rwc, session)
	if err != nil {
		return nil, fmt.Errorf("policy digest: %w", err)
	}
	tmpl := tpm2.Public{
		Type:       tpm2.AlgKeyedHash,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagAdminWithPolicy,
		AuthPolicy: digest,
	}
	priv, pub, _, _, _, err := tpm2.CreateKeyWithSensitive(rwc, primary, tpm2.PCRSelection{}, "", "", tmpl, data)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	out := make([]byte, 0, 8+2+len(b.pcrs)+8+len(priv)+len(pub))
	out = append(out, sealMagic...)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(b.pcrs)))
	out = append(out, u16[:]...)
	for _, p := range b.pcrs {
		out = append(out, byte(p))
	}
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], uint32(len(priv)))
	out = append(out, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], uint32(len(pub)))
	out = append(out, u32[:]...)
	out = append(out, priv...)
	out = append(out, pub...)
	return out, nil
}

func (b *tpmBinder) sealLegacy(rwc interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}, primary tpmutil.Handle, data []byte) ([]byte, error) {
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

func digestSet(sel []int) tpm2.PCRSelection {
	return tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: sel}
}

func (b *tpmBinder) Unseal(blob []byte) ([]byte, error) {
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

	if len(blob) >= len(sealMagic) && string(blob[:len(sealMagic)]) == string(sealMagic) {
		p := blob[len(sealMagic):]
		if len(p) < 2 {
			return nil, fmt.Errorf("sealed blob malformed")
		}
		n := int(binary.BigEndian.Uint16(p))
		p = p[2:]
		if len(p) < n+8 {
			return nil, fmt.Errorf("sealed blob malformed")
		}
		pcrs := make([]int, n)
		for i := 0; i < n; i++ {
			pcrs[i] = int(p[i])
		}
		p = p[n:]
		plen := int(binary.BigEndian.Uint32(p))
		qlen := int(binary.BigEndian.Uint32(p[4:]))
		p = p[8:]
		if plen < 0 || qlen < 0 || plen+qlen != len(p) {
			return nil, fmt.Errorf("sealed blob malformed")
		}
		item, _, err := tpm2.Load(rwc, primary, "", p[plen:], p[:plen])
		if err != nil {
			return nil, fmt.Errorf("load sealed object: %w", err)
		}
		defer func(h tpmutil.Handle) { _ = tpm2.FlushContext(rwc, h) }(item)
		if len(pcrs) == 0 {
			return tpm2.Unseal(rwc, item, "")
		}
		session, _, err := tpm2.StartAuthSession(rwc, tpm2.HandleNull, tpm2.HandleNull, make([]byte, 32), nil, tpm2.SessionPolicy, tpm2.AlgNull, tpm2.AlgSHA256)
		if err != nil {
			return nil, fmt.Errorf("start policy session: %w", err)
		}
		defer tpm2.FlushContext(rwc, session)
		if err := tpm2.PolicyPCR(rwc, session, nil, digestSet(pcrs)); err != nil {
			return nil, fmt.Errorf("policy PCR: %w", err)
		}
		out, err := tpm2.UnsealWithSession(rwc, session, item, "")
		if err != nil {
			return nil, fmt.Errorf("unseal (PCR policy): %w", err)
		}
		return out, nil
	}

	if len(blob) < 8 {
		return nil, fmt.Errorf("sealed blob too short")
	}
	plen := int(binary.BigEndian.Uint32(blob[0:4]))
	qlen := int(binary.BigEndian.Uint32(blob[4:8]))
	if plen < 0 || qlen < 0 || 8+plen+qlen != len(blob) {
		return nil, fmt.Errorf("sealed blob malformed")
	}
	item, _, err := tpm2.Load(rwc, primary, "", blob[8+plen:], blob[8:8+plen])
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

// Attest creates a TPM quote over nonce and the selected PCRs with an
// ephemeral AK under the SRK. Returned AKPublic must be trusted by a verifier;
// this function does not claim remote attestation by itself.
func (b *tpmBinder) Attest(nonce []byte, pcrs []int) (*Attestation, error) {
	if len(pcrs) == 0 {
		pcrs = b.pcrs
	}
	if len(pcrs) == 0 {
		pcrs = []int{7, 11, 14}
	}
	sel := tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: pcrs}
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
	akTemplate := tpm2.Public{
		Type:       tpm2.AlgRSA,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth | tpm2.FlagRestricted | tpm2.FlagSign,
		RSAParameters: &tpm2.RSAParams{
			KeyBits: 2048,
			Sign:    &tpm2.SigScheme{Alg: tpm2.AlgRSASSA, Hash: tpm2.AlgSHA256},
		},
	}
	var priv, pub []byte
	if raw, rerr := os.ReadFile(b.akPath); rerr == nil && len(raw) >= 8 {
		plen := int(binary.BigEndian.Uint32(raw[0:4]))
		qlen := int(binary.BigEndian.Uint32(raw[4:8]))
		if plen >= 0 && qlen >= 0 && 8+plen+qlen == len(raw) {
			priv = raw[8 : 8+plen]
			pub = raw[8+plen:]
		}
	}
	if len(priv) == 0 {
		var err error
		priv, pub, _, _, _, err = tpm2.CreateKey(rwc, primary, tpm2.PCRSelection{}, "", "asscor-ak", akTemplate)
		if err != nil {
			return nil, fmt.Errorf("create AK: %w", err)
		}
		if b.akPath != "" {
			out := make([]byte, 8+len(priv)+len(pub))
			binary.BigEndian.PutUint32(out[0:4], uint32(len(priv)))
			binary.BigEndian.PutUint32(out[4:8], uint32(len(pub)))
			copy(out[8:], priv)
			copy(out[8+len(priv):], pub)
			_ = os.MkdirAll(filepath.Dir(b.akPath), 0o700)
			if werr := os.WriteFile(b.akPath, out, 0o600); werr != nil {
				return nil, fmt.Errorf("persist AK: %w", werr)
			}
		}
	}
	ak, _, err := tpm2.Load(rwc, primary, "", pub, priv)
	if err != nil {
		return nil, fmt.Errorf("load AK: %w", err)
	}
	defer tpm2.FlushContext(rwc, ak)
	quote, sig, err := tpm2.Quote(rwc, ak, "asscor-ak", "", nonce, sel, tpm2.AlgNull)
	if err != nil {
		return nil, fmt.Errorf("quote: %w", err)
	}
	encoded, err := sig.Encode()
	if err != nil {
		return nil, fmt.Errorf("encode quote signature: %w", err)
	}
	values, err := tpm2.ReadPCRs(rwc, sel)
	if err != nil {
		return nil, fmt.Errorf("read PCRs: %w", err)
	}
	return &Attestation{
		Quote: quote, Signature: encoded, AKPublic: pub, PCRs: values, Nonce: append([]byte(nil), nonce...),
	}, nil
}
