package federation

import (
	"fmt"
	"math"
	"net"
	"strings"
)

const (
	// MaxNodeIDLen bounds the master collector key and the JSON export.
	MaxNodeIDLen = 128
	// MaxCollectedNodes bounds the in-memory node registry. Reports above
	// this cap are rejected instead of growing without limit.
	MaxCollectedNodes = 64
)

// ValidateNodeReport rejects structurally invalid facts before they enter the
// master collector (audit LayeredGraph 3.2). It is intentionally conservative:
// malformed facts are rejected rather than silently merged.
func ValidateNodeReport(r NodeReport) error {
	if strings.TrimSpace(r.NodeID) == "" {
		return fmt.Errorf("node_id is required")
	}
	if len(r.NodeID) > MaxNodeIDLen {
		return fmt.Errorf("node_id too long: %d > %d", len(r.NodeID), MaxNodeIDLen)
	}
	if !validNodeID(r.NodeID) {
		return fmt.Errorf("node_id contains unsupported characters")
	}
	if len(r.ConfigHash) > 256 {
		return fmt.Errorf("config_hash too long")
	}
	if r.Hosts < 0 || r.Hosts > 1_000_000 {
		return fmt.Errorf("hosts out of range: %d", r.Hosts)
	}
	if math.IsNaN(r.AvgSSAM) || math.IsInf(r.AvgSSAM, 0) || r.AvgSSAM < 0 || r.AvgSSAM > 100 {
		return fmt.Errorf("avg_ssam out of range: %v", r.AvgSSAM)
	}
	if len(r.Zones) > 256 {
		return fmt.Errorf("too many zones: %d > 256", len(r.Zones))
	}
	if len(r.HostFacts) > MaxHostFacts {
		return fmt.Errorf("too many host facts: %d > %d", len(r.HostFacts), MaxHostFacts)
	}
	if len(r.PolicyFacts) > MaxPolicyFacts {
		return fmt.Errorf("too many policy facts: %d > %d", len(r.PolicyFacts), MaxPolicyFacts)
	}
	for i, h := range r.HostFacts {
		if strings.TrimSpace(h.ID) == "" {
			return fmt.Errorf("host_facts[%d].id is required", i)
		}
		if len(h.ID) > 128 {
			return fmt.Errorf("host_facts[%d].id too long", i)
		}
		if len(h.IPs) > 16 {
			return fmt.Errorf("host %q: too many ips", h.ID)
		}
		if len(h.Subnets) > 32 {
			return fmt.Errorf("host %q: too many subnets", h.ID)
		}
		for _, ip := range h.IPs {
			if net.ParseIP(strings.TrimSpace(ip)) == nil {
				return fmt.Errorf("host %q: invalid ip %q", h.ID, ip)
			}
		}
		if h.Confidence < 0 || h.Confidence > 1 {
			return fmt.Errorf("host %q: confidence %v outside [0,1]", h.ID, h.Confidence)
		}
		for i, nat := range h.NAT {
			if err := validateCIDR(nat.External); err != nil {
				return fmt.Errorf("host %q nat[%d] external: %w", h.ID, i, err)
			}
			if nat.Internal != "" {
				if err := validateCIDR(nat.Internal); err != nil {
					return fmt.Errorf("host %q nat[%d] internal: %w", h.ID, i, err)
				}
			}
		}
		for _, sn := range h.Subnets {
			if err := validateCIDR(sn); err != nil {
				return fmt.Errorf("host %q: %w", h.ID, err)
			}
		}
		for _, p := range h.Inbound {
			if err := validatePolicyFact(p); err != nil {
				return fmt.Errorf("host %q inbound: %w", h.ID, err)
			}
		}
		for _, p := range h.Outbound {
			if err := validatePolicyFact(p); err != nil {
				return fmt.Errorf("host %q outbound: %w", h.ID, err)
			}
		}
	}
	for i, p := range r.PolicyFacts {
		if err := validatePolicyFact(p); err != nil {
			return fmt.Errorf("policy_facts[%d]: %w", i, err)
		}
	}
	return nil
}

func validateCIDR(s string) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return fmt.Errorf("empty CIDR")
	}
	if ip := net.ParseIP(strings.TrimSuffix(s, "/32")); ip != nil && !strings.Contains(s, "/") {
		return nil
	}
	if _, _, err := net.ParseCIDR(s); err != nil {
		return fmt.Errorf("invalid CIDR %q", s)
	}
	return nil
}

func validatePolicyFact(p PolicyFact) error {
	if p.From != "" {
		if err := validateCIDR(p.From); err != nil {
			return fmt.Errorf("from: %w", err)
		}
	}
	if p.To != "" {
		if err := validateCIDR(p.To); err != nil {
			return fmt.Errorf("to: %w", err)
		}
	}
	proto := strings.ToLower(strings.TrimSpace(p.Protocol))
	if proto != "" && proto != "tcp" && proto != "udp" && proto != "icmp" {
		return fmt.Errorf("unsupported protocol %q", p.Protocol)
	}
	if p.SrcPort < 0 || p.SrcPort > 65535 || p.DstPort < 0 || p.DstPort > 65535 {
		return fmt.Errorf("port out of range: %d/%d", p.SrcPort, p.DstPort)
	}
	if p.Confidence < 0 || p.Confidence > 1 {
		return fmt.Errorf("confidence %v outside [0,1]", p.Confidence)
	}
	return nil
}

func validNodeID(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}
