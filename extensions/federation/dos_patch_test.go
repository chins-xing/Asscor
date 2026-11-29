package federation

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidateNodeReportBounds(t *testing.T) {
	if err := ValidateNodeReport(NodeReport{NodeID: strings.Repeat("a", MaxNodeIDLen+1)}); err == nil {
		t.Fatal("long node_id must be rejected")
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "bad/id"}); err == nil {
		t.Fatal("path separators in node_id must be rejected")
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "ok", Hosts: -1}); err == nil {
		t.Fatal("negative hosts must be rejected")
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "ok", AvgSSAM: -1}); err == nil {
		t.Fatal("negative avg_ssam must be rejected")
	}
}

func TestCollectorNodeCap(t *testing.T) {
	c := NewCollector()
	for i := 0; i < MaxCollectedNodes; i++ {
		if err := c.Apply(NodeReport{NodeID: fmt.Sprintf("node-%03d", i)}); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	if err := c.Apply(NodeReport{NodeID: "overflow"}); err == nil {
		t.Fatal("collector must reject beyond MaxCollectedNodes")
	}
}

func TestValidateFactCaps(t *testing.T) {
	hosts := make([]HostFact, MaxHostFacts+1)
	for i := range hosts {
		hosts[i] = HostFact{ID: "h"}
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "ok", HostFacts: hosts}); err == nil {
		t.Fatal("host_facts over cap must be rejected")
	}
	pols := make([]PolicyFact, MaxPolicyFacts+1)
	for i := range pols {
		pols[i] = PolicyFact{Allow: true}
	}
	if err := ValidateNodeReport(NodeReport{NodeID: "ok", PolicyFacts: pols}); err == nil {
		t.Fatal("policy_facts over cap must be rejected")
	}
}
