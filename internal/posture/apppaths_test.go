package posture

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestWriteAppPathsCSV(t *testing.T) {
	at := func(s string) *time.Time { v, _ := time.Parse(time.RFC3339, s); return &v }
	devs := []core.FleetDevice{
		{Hostname: "PC-2", Platform: "windows", AppsSource: core.SourceCrowdStrike,
			Apps: []core.SourceApp{{Name: "BeyondTrust Privilege Management", Version: "24.3", Path: `C:\Program Files\Avecto\`}},
			Sources: map[core.SourceKind]core.SourcePresence{
				core.SourceIntune:      {LastCheckIn: at("2026-12-01T14:14:00Z")},
				core.SourceCrowdStrike: {LastCheckIn: at("2026-12-01T16:02:00Z")}}},
		{Hostname: "mac-1", Platform: "macos", AppsSource: core.SourceJamf, Apps: []core.SourceApp{{Name: "Slack"}},
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceJamf: {LastCheckIn: at("2026-11-28T19:05:00Z")}}},
		{Hostname: "=cmd", Platform: "windows"},
	}
	chi, _ := time.LoadLocation("America/Chicago")
	var buf bytes.Buffer
	if err := WriteAppPathsCSV(devs, AppPathsQuery{App: "beyondtrust", Location: chi}, &buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("rows %v", rows)
	}
	if r := rows[1]; r[0] != "'=cmd" || r[4] != "(no app inventory)" {
		t.Fatalf("formula cell or no-inventory row: %v", r)
	}
	if r := rows[3]; r[0] != "PC-2" || r[6] != `C:\Program Files\Avecto\` || r[8] != "" || r[9] != "2026-12-01 08:14" || r[10] != "2026-12-01 10:02" {
		t.Fatalf("installed row %v", r)
	}
	if r := rows[2]; r[4] != "(not installed)" || r[8] != "2026-11-28 13:05" {
		t.Fatalf("missing row %v", r)
	}
	buf.Reset()
	if err := WriteAppPathsCSV(devs, AppPathsQuery{App: "beyondtrust", Show: "installed", Platform: "windows"}, &buf); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "\n"); n != 2 {
		t.Fatalf("installed only: %q", buf.String())
	}
	if err := WriteAppPathsCSV(devs, AppPathsQuery{}, &buf); err == nil {
		t.Fatal("empty app must be rejected")
	}
}
