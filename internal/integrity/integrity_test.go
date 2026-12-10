//go:build integrity

package integrity

import (
	"os"
	"testing"

	"github.com/chins-xing/asscor/internal/model"
)

func TestSigner_SignVerifies(t *testing.T) {
	EnableSigning(true)
	s := GetSigner()

	r := &model.AssessmentResult{
		HostID:     "test-host",
		Hostname:   "test",
		FinalScore: 85.5,
		Acceptable: true,
		Threshold:  80,
		SPCScore:   0.95,
		DomainScores: model.DomainScores{
			AttackSurface:      90,
			BusinessContinuity: 85,
			OperationTrust:     80,
			Resilience:         75,
			KernelSecurity:     95,
		},
		Checks: make([]model.CheckResult, 10),
	}

	s.Sign(r)
	if r.Signature == "" {
		t.Fatal("expected non-empty signature after Sign")
	}
	if !s.Verify(r) {
		t.Fatal("Verify failed on freshly signed result")
	}

	// Tamper: change final_score without re-signing.
	r.FinalScore = 100
	if s.Verify(r) {
		t.Fatal("Verify should fail after tampering final_score")
	}
}

func TestSigner_DisabledSkips(t *testing.T) {
	EnableSigning(false)
	s := GetSigner()

	r := &model.AssessmentResult{HostID: "test", FinalScore: 50, Checks: []model.CheckResult{{}}}
	s.Sign(r)
	if r.Signature != "" {
		t.Fatal("expected empty signature when signing disabled")
	}
	EnableSigning(true)
}

func TestSigner_NilResult(t *testing.T) {
	s := GetSigner()
	s.Sign(nil) // must not panic
	if s.Verify(nil) {
		t.Fatal("Verify on nil should return false")
	}
}

func TestGetSigner_Singleton(t *testing.T) {
	a := GetSigner()
	b := GetSigner()
	if a != b {
		t.Fatal("GetSigner() should return the same instance")
	}
}

func TestConfigToggles(t *testing.T) {
	EnableSigning(false)
	if IsSigningEnabled() {
		t.Fatal("signing should be disabled")
	}
	EnableSigning(true)
	if !IsSigningEnabled() {
		t.Fatal("signing should be enabled")
	}

	EnableAlgoVerify(false)
	if IsAlgoVerifyEnabled() {
		t.Fatal("algo verify should be disabled")
	}
	EnableAlgoVerify(true)
	if !IsAlgoVerifyEnabled() {
		t.Fatal("algo verify should be enabled")
	}

	EnableAntiDebug(false)
	if IsAntiDebugEnabled() {
		t.Fatal("anti-debug should default to disabled")
	}
	EnableAntiDebug(true)
	if !IsAntiDebugEnabled() {
		t.Fatal("anti-debug should be enabled")
	}
	EnableAntiDebug(false)
}

func TestVerifyAlgo(t *testing.T) {
	EnableAlgoVerify(true)
	if !VerifyAlgo() {
		t.Fatal("VerifyAlgo should pass in record mode (expectedAlgoDigest is empty)")
	}
}

func TestIsDebugged_Stub(t *testing.T) {
	_ = IsDebugged() // must not panic on any platform
}

// Audit I-2: the signature must cover per-check evidence, not just len(Checks).
func TestSigner_CoversCheckDetails(t *testing.T) {
	EnableSigning(true)
	s := GetSigner()
	base := func() *model.AssessmentResult {
		return &model.AssessmentResult{
			HostID: "h", FinalScore: 80,
			Checks: []model.CheckResult{
				{CheckID: "OT-001", Domain: "operation_trust", Passed: true, Delta: 10, Detail: "ok"},
				{CheckID: "OT-002", Domain: "operation_trust", Passed: false, Delta: -5, Detail: "fail"},
			},
		}
	}

	fresh := base()
	s.Sign(fresh)
	if !s.Verify(fresh) {
		t.Fatal("freshly signed result must verify")
	}

	cases := map[string]func(*model.AssessmentResult){
		"detail":  func(x *model.AssessmentResult) { x.Checks[0].Detail = "rewritten" },
		"passed":  func(x *model.AssessmentResult) { x.Checks[1].Passed = true },
		"delta":   func(x *model.AssessmentResult) { x.Checks[1].Delta = 0 },
		"checkid": func(x *model.AssessmentResult) { x.Checks[0].CheckID = "OT-999" },
		"domain":  func(x *model.AssessmentResult) { x.Checks[0].Domain = "resilience" },
		"order": func(x *model.AssessmentResult) {
			x.Checks[0], x.Checks[1] = x.Checks[1], x.Checks[0]
		},
	}
	for name, mutate := range cases {
		x := base()
		s.Sign(x)
		mutate(x)
		if s.Verify(x) {
			t.Fatalf("Verify must fail after mutating %s", name)
		}
	}
}

// Audit I-1: JSON documents (latest-assessment.json) must be signable and
// tamper-evident.
func TestSignJSON_RoundTripAndTamper(t *testing.T) {
	EnableSigning(true)
	doc := []byte(`{"host_id":"h1","final_score":87.5,"acceptable":true}`)
	sig := GetSigner().SignJSON(doc)
	if sig == "" {
		t.Fatal("expected a non-empty signature")
	}

	withSig := []byte(`{"host_id":"h1","final_score":87.5,"acceptable":true,"signature":"` + sig + `"}`)
	if err := VerifyDocument(withSig); err != nil {
		t.Fatalf("VerifyDocument on signed document: %v", err)
	}

	// Canonical JSON: member order must not affect the verdict.
	reordered := []byte(`{"signature":"` + sig + `","acceptable":true,"final_score":87.5,"host_id":"h1"}`)
	if err := VerifyDocument(reordered); err != nil {
		t.Fatalf("member order must not matter: %v", err)
	}

	tampered := []byte(`{"host_id":"h1","final_score":99.0,"acceptable":true,"signature":"` + sig + `"}`)
	if err := VerifyDocument(tampered); err == nil {
		t.Fatal("tampered document must not verify")
	}

	if err := VerifyDocument(doc); err == nil {
		t.Fatal("unsigned document must fail closed")
	}
}

// Audit I-4: an algorithm integrity violation must suppress signatures, not
// merely log.
func TestAlgoViolationSuppressesSignature(t *testing.T) {
	EnableSigning(true)
	SetAlgoViolation(false)
	s := GetSigner()

	r := &model.AssessmentResult{HostID: "h", FinalScore: 90, Checks: []model.CheckResult{{CheckID: "c"}}}
	s.Sign(r)
	if r.Signature == "" {
		t.Fatal("baseline: expected a signature before the violation")
	}

	SetAlgoViolation(true)
	defer SetAlgoViolation(false)

	r2 := &model.AssessmentResult{HostID: "h", FinalScore: 90, Checks: []model.CheckResult{{CheckID: "c"}}}
	s.Sign(r2)
	if r2.Signature != "" {
		t.Fatal("Sign must refuse while an algorithm violation is recorded")
	}
	if got := s.SignJSON([]byte(`{"a":1}`)); got != "" {
		t.Fatal("SignJSON must refuse while an algorithm violation is recorded")
	}
	if !AlgoViolated() {
		t.Fatal("AlgoViolated should report the recorded violation")
	}
}

func TestMain(m *testing.M) {
	// Isolate the signing key: the default key dir is cwd-relative, which
	// dropped certs/ into the package directory on every test run.
	keyDir, err := os.MkdirTemp("", "asscor-integrity-keys")
	if err != nil {
		panic(err)
	}
	SetKeyDir(keyDir)
	code := m.Run()
	os.RemoveAll(keyDir)
	os.Exit(code)
}
