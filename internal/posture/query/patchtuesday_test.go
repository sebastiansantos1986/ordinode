package query

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestPatchTuesdayQuery(t *testing.T) {
	q := `e/ Device f/ CrowdstrikeFalconOSDistribution = 11 f/ FalconSpotlightOSType = windows f/ LastSeenAt < 7d f/ AzureActiveDirectoryOSVersion !contains_any (.9911,.9968,.9974,.10068,.10075,.3501,.3620,.7711) f/ IntuneOSVersion !contains_any (.9911,.9968,.9974,.10068,.10075,.3501,.3620,.7711)`
	pq, err := Parse(q)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	seen := now.Add(-time.Hour)
	mk := func(v string) *core.FleetDevice {
		return &core.FleetDevice{Platform: "windows", OS: core.SourceOS{Name: "Windows 11", Version: v}, LastCheckIn: &seen,
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceIntune: {OSVersion: v}}}
	}
	if !MatchDevice(pq, mk("10.0.26100.7000"), now) {
		t.Fatal("unpatched build must match")
	}
	if MatchDevice(pq, mk("10.0.26100.7711"), now) {
		t.Fatal("patched build must not match")
	}
	if _, err := Parse(`e/ Device f/ Hostname !~ x`); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(`e/ Device f/ Hostname !> x`); err == nil {
		t.Fatal("!> must fail")
	}
}
