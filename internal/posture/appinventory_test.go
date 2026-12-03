package posture

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestAppInventoryFilters(t *testing.T) {
	devs := []core.FleetDevice{
		{ID: "1", Hostname: "pc-b", Platform: "windows", AppsSource: core.SourceCrowdStrike, Apps: []core.SourceApp{{Name: "Okta Verify", Version: "4.10.2", Path: `C:\Okta\`}, {Name: "Zoom", Version: "6.1"}}},
		{ID: "2", Hostname: "pc-a", Platform: "windows", AppsSource: core.SourceCrowdStrike, Apps: []core.SourceApp{{Name: "Okta Verify", Version: "4.9.0"}}},
		{ID: "3", Hostname: "mac-1", Platform: "macos", AppsSource: core.SourceJamf, Apps: []core.SourceApp{{Name: "Okta Verify", Version: "9.4.0"}}},
		{ID: "4", Hostname: "pc-c", Platform: "windows"},
	}
	r, err := AppInventory(devs, AppInventoryQuery{App: "okta"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Total != 3 || r.Computers != 3 || r.ByPlatform["windows"] != 2 || r.WithoutApps["windows"] != 1 || !r.SingleApp || len(r.Versions) != 3 {
		t.Fatalf("%+v", r)
	}
	if r.Rows[0].Computer != "mac-1" || r.Rows[2].Computer != "pc-b" || r.Rows[2].Path != `C:\Okta\` {
		t.Fatalf("sorted rows %+v", r.Rows)
	}
	for v, want := range map[string]int{"=4.9.0,=9.4.0": 2, "4.10, 9": 2, "4.": 2, "<4.10": 1, ">=4.10": 2, "=4.9.0": 1, "9": 1} {
		r, err := AppInventory(devs, AppInventoryQuery{App: "okta", Version: v})
		if err != nil || r.Total != want {
			t.Fatalf("version %q: %d %v", v, r.Total, err)
		}
	}
	r, _ = AppInventory(devs, AppInventoryQuery{Platform: "windows", Limit: 1, Offset: 1})
	if r.Total != 3 || len(r.Rows) != 1 || r.SingleApp {
		t.Fatalf("paging %+v", r)
	}
	r, _ = AppInventory(devs, AppInventoryQuery{Names: []string{"okta verify", "Zoom"}, App: "ignored"})
	if r.Total != 4 || !r.SingleApp || r.Computers != 3 {
		t.Fatalf("names %+v", r)
	}
	r, _ = AppInventory(devs, AppInventoryQuery{Names: []string{"Okta Verify"}, Version: ">=4.10", Missing: true})
	// pc-a has 4.9.0 (other version), mac-1 has 9.4.0 (passes), pc-c has no inventory; pc-b passes.
	if r.Total != 2 || r.Rows[0].Computer != "pc-a" || r.Rows[0].Status != "other_version" || r.Rows[1].Status != "no_inventory" {
		t.Fatalf("missing %+v", r.Rows)
	}
	r, _ = AppInventory(devs, AppInventoryQuery{Names: []string{"Zoom"}, Missing: true})
	// Zoom exists only on Windows: Macs are not listed.
	if r.Total != 2 || r.MissingBy["macos"] != 0 {
		t.Fatalf("zoom missing %+v", r.Rows)
	}
	if _, err := AppInventory(devs, AppInventoryQuery{Missing: true}); err == nil {
		t.Fatal("missing needs apps")
	}
	if r, _ := AppInventory(devs, AppInventoryQuery{App: "okta", Version: "=4.9.0"}); len(r.Versions) != 3 {
		t.Fatalf("versions must stay listed while filtering: %+v", r.Versions)
	}
	var buf bytes.Buffer
	if err := WriteAppInventoryCSV(devs, AppInventoryQuery{App: "zoom"}, nil, &buf); err != nil || strings.Count(buf.String(), "\n") != 2 {
		t.Fatalf("csv %q %v", buf.String(), err)
	}
}
