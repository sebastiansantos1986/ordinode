package agentapi

import (
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestSanitizeSecurityUpdatesCompliance(t *testing.T) {
	tr := true
	age, bad := 3, -5
	hb := core.AgentHeartbeat{
		Security:       &core.AgentSecurity{Firewall: &tr, SignaturesAge: &age},
		PendingUpdates: []core.AgentPendingUpdate{{Name: " macOS Tahoe 26.2 ", Version: "26.2", Restart: true}, {Name: ""}},
		Compliance:     &core.AgentCompliance{Baseline: "cis_lvl1", MacOS: "26", Checked: 90, Failed: []string{"os_a", "os_a", "Bad Rule!", strings.Repeat("x", 300)}},
	}
	out := SanitizeHeartbeat(hb)
	if out.Security == nil || *out.Security.SignaturesAge != 3 || len(out.PendingUpdates) != 1 || out.PendingUpdates[0].Name != "macOS Tahoe 26.2" {
		t.Fatalf("%+v %+v", out.Security, out.PendingUpdates)
	}
	if c := out.Compliance; c == nil || len(c.Failed) != 1 || c.Failed[0] != "os_a" || c.Checked != 90 {
		t.Fatalf("compliance %+v", out.Compliance)
	}
	hb.Security.SignaturesAge = &bad
	if SanitizeHeartbeat(hb).Security.SignaturesAge != nil {
		t.Fatal("negative age dropped")
	}
	if SanitizeHeartbeat(core.AgentHeartbeat{Compliance: &core.AgentCompliance{}}).Compliance != nil {
		t.Fatal("compliance without a baseline is dropped")
	}
	p := ClampPolicy(core.AgentPolicy{ComplianceBaseline: "cis_lvl1; rm -rf"})
	if p.ComplianceBaseline != "" || ClampPolicy(core.AgentPolicy{ComplianceBaseline: "800-53r5_moderate"}).ComplianceBaseline != "800-53r5_moderate" {
		t.Fatal("baseline validation")
	}
}

func TestCleanBodyKeepsLines(t *testing.T) {
	got := cleanBody("Hi **you**\r\n\r\n\r\n\r\n- one\x07\n- two  ", 1000)
	if got != "Hi **you**\n\n- one\n- two" {
		t.Fatalf("%q", got)
	}
	if len(cleanBody(strings.Repeat("é", 800), 1000)) > 1000 {
		t.Fatal("not clipped")
	}
}
