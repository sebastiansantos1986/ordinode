package posture

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestComputeCorrelatesMDMAndAgentBySerial(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-time.Hour)
	recs := []core.SourceRecord{
		{Source: core.SourceMDM, SourceID: "dev-1", SerialNumber: "C02XG2JHJG5H", Platform: "macos", OS: core.SourceOS{Version: "26.1"}, LastCheckIn: &seen},
		{Source: core.SourceAgent, SourceID: "agt-1", SerialNumber: "c02xg2jhjg5h", Platform: "macos", LastCheckIn: &seen, AppsCollected: true},
		{Source: core.SourceJamf, SourceID: "17", SerialNumber: "C02XG2JHJG5H", Platform: "macos"},
	}
	snap, err := Compute(recs, Input{Now: now, DeviceIDs: map[string]string{"mdm:dev-1": "dev-1", "agent:agt-1": "dev-1"}})
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Devices) != 1 || snap.Devices[0].ID != "dev-1" || len(snap.Devices[0].Sources) != 3 {
		t.Fatalf("devices = %+v", snap.Devices)
	}
}
