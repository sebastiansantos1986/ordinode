package posture

import (
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestAgentRecordsSecurityComplianceAndSerialTrust(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	tr, fa := true, false
	base := core.Agent{ID: "agt1", DeviceID: "dev1", Platform: core.PlatformMacOS, SerialNumber: "C02ABC", Hostname: "mac-1",
		Status: core.AgentStatusActive, LastSeenAt: &now,
		Health: core.AgentHealth{Security: &core.AgentSecurity{Firewall: &fa, Gatekeeper: &tr, SIP: &tr},
			Compliance: &core.AgentCompliance{Baseline: "cis_lvl1", MacOS: "26", CheckedAt: &now, Checked: 90, Failed: []string{"os_a", "os_b"}}}}
	rs := AgentRecords([]core.Agent{base}, nil)
	r := rs[0]
	if r.Security.Firewall == nil || *r.Security.Firewall || r.Security.Gatekeeper == nil || !*r.Security.Gatekeeper {
		t.Fatalf("security %+v", r.Security)
	}
	if len(r.ExtensionAttributes) != 1 || r.ExtensionAttributes[0].Name != core.ComplianceEAName ||
		!strings.Contains(r.ExtensionAttributes[0].Value, "baseline=cis_lvl1 macos=26") || !strings.HasSuffix(r.ExtensionAttributes[0].Value, "failed=os_a,os_b") {
		t.Fatalf("compliance EA %+v", r.ExtensionAttributes)
	}
	// An agent's key is always its own, trusted or not: serial matching of
	// agent-only devices is Merge's corroborated join
	// (joinAgentOnlyDevices), which reads TrustSerial.
	if k := DeviceKey(r); k != "src:agent:agt1" || r.TrustSerial {
		t.Fatalf("untrusted key %q %v", k, r.TrustSerial)
	}
	base.TrustSerial = true
	r = AgentRecords([]core.Agent{base}, nil)[0]
	if k := DeviceKey(r); k != "src:agent:agt1" || !r.TrustSerial {
		t.Fatalf("trusted key %q %v", k, r.TrustSerial)
	}
	base.SerialNumber = ""
	if k := DeviceKey(AgentRecords([]core.Agent{base}, nil)[0]); k != "src:agent:agt1" {
		t.Fatalf("trusted agent without serial must not match by hostname: %q", k)
	}
	// A pending (unconfirmed) link is never trusted, and its serial is blank.
	base.SerialNumber = "C02ABC"
	base.PendingLink = &core.AgentPendingLink{CandidateDeviceID: "x", ClaimedSerial: "C02ABC", RequestedAt: now}
	if r := AgentRecords([]core.Agent{base}, nil)[0]; r.TrustSerial || r.SerialNumber != "" {
		t.Fatalf("pending link trusted: %+v", r)
	}
}
