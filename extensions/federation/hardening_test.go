package federation

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodesPaginationAndAllowlist(t *testing.T) {
	m := NewMasterServer(nil, "127.0.0.1:0", "tok")
	m.SetAllowedNodes([]string{"n1", "n2"})
	for _, id := range []string{"n1", "n2"} {
		body := fmt.Sprintf(`{"node_id":%q,"avg_ssam":1}`, id)
		req := httptest.NewRequest(http.MethodPost, ReportPath, strings.NewReader(body))
		req.Header.Set(TokenHeader, "tok")
		rr := httptest.NewRecorder()
		m.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("report %s: %d", id, rr.Code)
		}
	}
	bad := httptest.NewRequest(http.MethodPost, ReportPath, strings.NewReader(`{"node_id":"evil","avg_ssam":100}`))
	bad.Header.Set(TokenHeader, "tok")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, bad)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("disallowed node = %d, want 403", rr.Code)
	}

	req := httptest.NewRequest(http.MethodGet, NodesPath+"?limit=1&offset=1", nil)
	req.Header.Set(TokenHeader, "tok")
	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("nodes = %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{`"count":1`, `"total":2`, `"next":0`, `"n2"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("body %s missing %s", body, want)
		}
	}
}

func TestValidateFieldCaps(t *testing.T) {
	subs := make([]string, 33)
	for i := range subs {
		subs[i] = "10.0.0.0/24"
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "ok", HostFacts: []HostFact{{ID: "h", Subnets: subs}}}); err == nil {
		t.Fatal("too many subnets must be rejected")
	}
	zones := map[string]ZoneSummary{}
	for i := 0; i < 257; i++ {
		zones[fmt.Sprintf("z%d", i)] = ZoneSummary{}
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "ok", Zones: zones}); err == nil {
		t.Fatal("too many zones must be rejected")
	}
}

func TestParseAllowedNodes(t *testing.T) {
	cfg, err := ParseConfig(func(k string) string {
		if k == "federation.role" {
			return "master"
		}
		if k == "federation.allowed_nodes" {
			return "nk1, nk2,nk3"
		}
		if k == "federation.token" {
			return "tok"
		}
		if k == "federation.allow_plaintext" {
			return "true"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AllowedNodes) != 3 || cfg.AllowedNodes[1] != "nk2" {
		t.Fatalf("allowed nodes = %#v", cfg.AllowedNodes)
	}
}

func TestCollectorTTLAndDelete(t *testing.T) {
	c := NewCollector()
	c.SetTTL(time.Millisecond)
	if err := c.Apply(NodeReport{NodeID: "old", ReportedAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if c.Count() != 0 {
		t.Fatal("expired node must be pruned")
	}
	if err := c.Apply(NodeReport{NodeID: "keep"}); err != nil {
		t.Fatal(err)
	}
	if !c.Delete("keep") || c.Count() != 0 {
		t.Fatal("delete failed")
	}
}

func TestTokenFileHotRotation(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "token")
	if err := os.WriteFile(f, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := NewMasterServer(nil, "127.0.0.1:0", "old")
	m.SetTokenFiles(f, "")
	req := httptest.NewRequest(http.MethodGet, NodesPath, nil)
	req.Header.Set(TokenHeader, "old")
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("old token = %d, want 401", rr.Code)
	}
	req = httptest.NewRequest(http.MethodGet, NodesPath, nil)
	req.Header.Set(TokenHeader, "new")
	rr = httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("new token = %d, want 200", rr.Code)
	}
}

func TestRequireNodeSecrets(t *testing.T) {
	master := map[string]string{
		"federation.role":                 "master",
		"federation.listen_addr":          "127.0.0.1:0",
		"federation.token":                "tok",
		"federation.require_node_secrets": "true",
	}
	if _, err := ParseConfig(cfgGetter(master)); err == nil {
		t.Fatal("master without node_secrets must fail when required")
	}
	master["federation.node_secrets"] = "nk1:s1"
	if _, err := ParseConfig(cfgGetter(master)); err != nil {
		t.Fatal(err)
	}
	node := map[string]string{
		"federation.role":                 "node",
		"federation.master_url":           "https://m:5099",
		"federation.node_id":              "nk1",
		"federation.require_node_secrets": "true",
	}
	if _, err := ParseConfig(cfgGetter(node)); err == nil {
		t.Fatal("node without node_secret must fail when required")
	}
	node["federation.node_secret"] = "s1"
	if _, err := ParseConfig(cfgGetter(node)); err != nil {
		t.Fatal(err)
	}
}
