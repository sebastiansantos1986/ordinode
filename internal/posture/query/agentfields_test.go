package query

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestAgentSearchFields(t *testing.T) {
	now := time.Now()
	old := now.Add(-20 * 24 * time.Hour)
	f := false
	d := &core.FleetDevice{Platform: "macos", LastRebootAt: &old, UpdatesAt: &now,
		PendingUpdates: []core.AgentPendingUpdate{{Name: "macOS 26.2"}}, Security: core.SourceSecurity{Firewall: &f},
		AgentCompliance: &core.AgentCompliance{Failed: []string{"a", "b"}}}
	for src, want := range map[string]bool{
		"rebooted:>14d": true, "rebooted:<14d": false, "uptime:>30d": false, "firewall:no": true, "firewall:yes": false,
		"updates:>0": true, "updates:0": false, "failing:>1": true, "failing:>5": false, "os:macos rebooted:>7d": true,
	} {
		q, err := Parse(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		if got := MatchDevice(q, d, now); got != want {
			t.Errorf("%s = %v, want %v", src, got, want)
		}
	}
}
