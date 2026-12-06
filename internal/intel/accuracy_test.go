package intel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Issue #15: NVD CPE target_sw and sw_edition, recorded-shape configurations.

func TestParseNVDTargetSoftwareAndEdition(t *testing.T) {
	cutoff := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	// Zoom: one CVE with builds per OS in target_sw (NVD writes Zoom so).
	_, entries, _, err := parseNVD(nvdJSON(3, 0,
		vuln("CVE-2025-49457", "2025-08-12T18:15:00.000", "Analyzed", 9.8,
			m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:windows:*:*", "versionEndExcluding", "6.3.10"),
			m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:android:*:*", "versionEndExcluding", "6.4.0"),
			m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:iphone_os:*:*", "versionEndExcluding", "6.4.0"),
			m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:linux:*:*", "versionEndExcluding", "6.4.0")),
		vuln("CVE-2025-30663", "2025-05-14T18:15:00.000", "Analyzed", 7.1,
			m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:android:*:*", "versionEndExcluding", "6.4.0")),
		vuln("CVE-2025-27001", "2025-03-11T18:15:00.000", "Analyzed", 6.5,
			m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:macos:*:*", "versionEndExcluding", "6.3.5"))),
		"zoom:workplace_desktop", cutoff)
	if err != nil {
		t.Fatal(err)
	}
	e := entries["CVE-2025-49457"]
	if e == nil || len(e.Ranges) != 1 || len(e.Ranges[0].Platforms) != 1 || e.Ranges[0].Platforms[0] != "windows" {
		t.Fatalf("Windows build only: %+v", e)
	}
	if entries["CVE-2025-30663"] != nil {
		t.Fatal("Android-only CVE must not apply to Macs or PCs")
	}
	if e := entries["CVE-2025-27001"]; e == nil || e.Ranges[0].Platforms[0] != "macos" {
		t.Fatalf("macOS build: %+v", e)
	}

	// Acrobat Reader: continuous and classic tracks in sw_edition.
	_, entries, _, _ = parseNVD(nvdJSON(1, 0,
		vuln("CVE-2025-43578", "2025-09-09T18:15:00.000", "Analyzed", 7.8,
			m("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:continuous:*:*:*", "versionEndExcluding", "25.001.20693"),
			m("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:classic:*:*:*", "versionStartIncluding", "20.001.30002", "versionEndExcluding", "20.005.30793"),
			m("cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:classic:*:*:*", "versionStartIncluding", "24.001.30001", "versionEndExcluding", "24.001.30264"))),
		"adobe:acrobat_reader", cutoff)
	r := entries["CVE-2025-43578"]
	if r == nil || len(r.Ranges) != 3 || r.Ranges[0].Ed != "continuous" || r.Ranges[1].Ed != "classic" {
		t.Fatalf("editions %+v", r)
	}

	s := New(Config{})
	s.nvd.Products["acrobat-reader"] = map[string]*appCVE{"CVE-2025-43578": {ID: "CVE-2025-43578", Severity: "high", ByCPE: map[string][]vrange{"adobe:acrobat_reader": r.Ranges}}}
	s.nvd.Products["zoom"] = map[string]*appCVE{"CVE-2025-49457": {ID: "CVE-2025-49457", Severity: "critical", ByCPE: map[string][]vrange{"zoom:workplace_desktop": entries2(t, cutoff)}}}
	reader := func(v string) core.SourceApp {
		return core.SourceApp{Name: "Adobe Acrobat Reader DC MUI", Version: v, Publisher: "Adobe Systems Incorporated"}
	}
	for v, want := range map[string]int{
		"25.001.20531": 1, // continuous, before the fix
		"25.001.20693": 0, // continuous, fixed
		"20.005.30774": 1, // Classic 2020 track, before its fix
		"20.005.30793": 0, // Classic 2020, fixed: the continuous range (< 25.x) must not apply
		"24.001.30264": 0, // Classic 2024, fixed
	} {
		if got := s.AppVulnerabilities("windows", reader(v)); len(got) != want {
			t.Errorf("Reader %s: %d findings, want %d", v, len(got), want)
		}
	}
	zoom := core.SourceApp{Name: "Zoom Workplace (64-bit)", Version: "6.3.6 (56144)", Publisher: "Zoom Communications, Inc."}
	if got := s.AppVulnerabilities("macos", zoom); len(got) != 0 {
		t.Fatalf("Windows-only Zoom CVE on a Mac: %+v", got)
	}
	if got := s.AppVulnerabilities("windows", zoom); len(got) != 1 {
		t.Fatalf("Zoom on Windows: %+v", got)
	}
}

// Echo review: an unrecognised target_sw ("x64", a typo, a new OS name)
// must not drop a range; only known non-desktop OSes do.
func TestTargetPlatformUnknownIsAny(t *testing.T) {
	for tsw, want := range map[string][2]any{
		"*": {"", true}, "-": {"", true}, "": {"", true}, "x64": {"", true}, "desktop": {"", true},
		"windows": {"windows", true}, "mac_os_x": {"macos", true}, "osx": {"macos", true},
		"android": {"", false}, "iphone_os": {"", false}, "linux": {"", false},
	} {
		p, ok := targetPlatform(tsw)
		if p != want[0] || ok != want[1] {
			t.Errorf("%q: %q %v", tsw, p, ok)
		}
	}
	cutoff := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	_, entries, _, _ := parseNVD(nvdJSON(1, 0, vuln("CVE-2025-1111", "2025-08-12T18:15:00.000", "Analyzed", 8.8,
		m("cpe:2.3:a:teamviewer:teamviewer:*:*:*:*:*:x64:*:*", "versionEndExcluding", "15.60"))), "teamviewer:teamviewer", cutoff)
	if e := entries["CVE-2025-1111"]; e == nil || len(e.Ranges) != 1 || len(e.Ranges[0].Platforms) != 0 {
		t.Fatalf("unknown target_sw kept for every platform: %+v", e)
	}
}

func entries2(t *testing.T, cutoff time.Time) []vrange {
	_, e, _, _ := parseNVD(nvdJSON(1, 0, vuln("CVE-2025-49457", "2025-08-12T18:15:00.000", "Analyzed", 9.8,
		m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:windows:*:*", "versionEndExcluding", "6.3.10"),
		m("cpe:2.3:a:zoom:workplace_desktop:*:*:*:*:*:android:*:*", "versionEndExcluding", "6.4.0"))), "zoom:workplace_desktop", cutoff)
	return e["CVE-2025-49457"].Ranges
}

func TestNVDSchemaUpgradeResyncs(t *testing.T) {
	old := nvdState{Products: map[string]map[string]*appCVE{"chrome": {"CVE-2025-1": {ID: "CVE-2025-1", Ranges: []vrange{{EE: "140"}}}}},
		Synced: map[string]time.Time{"google:chrome": time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}}
	data, _ := json.Marshal(old)
	store := &memStore{m: map[core.FeedKind]*core.FeedState{core.FeedNVD: {Kind: core.FeedNVD, Data: data}}}
	s := New(Config{Enabled: true, Store: store})
	if err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.nvd.Synced) != 0 || s.nvd.Schema != nvdSchema || len(s.nvd.Products["chrome"]) != 1 {
		t.Fatalf("old schema: data kept and served, every CPE due for a full download: %+v", s.nvd)
	}
}

func TestExplainApp(t *testing.T) {
	s := New(Config{})
	s.nvd.Products["chrome"] = map[string]*appCVE{
		"CVE-2025-13223": {ID: "CVE-2025-13223", ByCPE: map[string][]vrange{"google:chrome": {{EE: "142.0.7444.175"}}}},
		"CVE-2025-9999":  {ID: "CVE-2025-9999", ByCPE: map[string][]vrange{"google:chrome": {{EE: "140.0", Platforms: []string{"macos"}}}}},
	}
	s.nvd.Products["edge"] = map[string]*appCVE{"CVE-2025-13224": {ID: "CVE-2025-13224"}}
	s.nvd.Synced["google:chrome"] = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	app := core.SourceApp{Name: "Google Chrome", Version: "142.0.7444.162", Publisher: "Google LLC", BundleID: "Google Chrome"}
	product, compared, ev := s.ExplainApp("windows", app, []string{"CVE-2025-13223", "CVE-2025-9999", "CVE-2025-13224"})
	if product != "Google Chrome" || compared != "142.0.7444.162" || len(ev) != 3 {
		t.Fatal(product, compared, ev)
	}
	if !ev[0].Matched || ev[0].FixedIn != "142.0.7444.175" || !strings.Contains(ev[0].Ranges[0], "(contains)") || ev[0].Synced["google:chrome"] == "" {
		t.Fatalf("open %+v", ev[0])
	}
	if ev[1].Matched || !strings.Contains(ev[1].Ranges[0], "[macos]") {
		t.Fatalf("mac-only %+v", ev[1])
	}
	if ev[2].Matched || len(ev[2].OtherProducts) != 1 || ev[2].OtherProducts[0] != "Microsoft Edge" || !strings.Contains(ev[2].Reason, "no usable range") {
		t.Fatalf("other product %+v", ev[2])
	}
	if p, _, ev := s.ExplainApp("windows", core.SourceApp{Name: "Contoso Tool", Version: "1.0"}, []string{"CVE-1"}); p != "" || !strings.Contains(ev[0].Reason, "not a curated product") {
		t.Fatal(p, ev)
	}
}
