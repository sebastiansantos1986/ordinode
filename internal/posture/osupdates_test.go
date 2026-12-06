package posture

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/feeds"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// macOS updates (issue #27): status, targets, CVEs closed and hardware from
// the feed baselines, the merged OS CVEs and SOFA's supported models.
func TestMacOSUpdates(t *testing.T) {
	feeds := feedFake{kev: map[string]bool{"CVE-2026-111497": true}}
	pub := feeds.Baselines()
	pub.MacLatestByMajor = map[int]string{14: "14.8.9"}
	for m, v := range fixtureBaselines.MacLatestByMajor {
		pub.MacLatestByMajor[m] = v
	}
	pub.MacModelMajors = map[string][]int{
		"mac14,2": {27, 26, 15}, "macbook air (m2, 2022)": {27, 26, 15},
		"macbookpro11,4": {12}, // Mid 2015: Monterey at most
		"macbookpro15,1": {15, 14},
		"macbookair8,1":  {14, 13, 12}, // 2018: Sonoma at most
	}
	in := Input{Feeds: feeds, Published: pub}
	snap := compute(t, []core.SourceRecord{
		mac("SEC001", "26.7.1", nil, func(r *core.SourceRecord) {
			r.ModelIdentifier = "Mac14,2"
			r.User.Email = "alex@acme.example"
			r.SourceID = "42"
		}),
		mac("CUR002", "27.2.1", nil, func(r *core.SourceRecord) { r.Model = "MacBook Air (M2, 2022)" }),
		mac("OLD003", "12.7.4", nil, func(r *core.SourceRecord) { r.ModelIdentifier = "MacBookPro11,4" }),
		mac("MAJ004", "14.7", nil, func(r *core.SourceRecord) {
			r.Source, r.SourceID = core.SourceAgent, "ag4"
			r.Model = "MacBook Pro (14-inch, M3)"
		}),
		mac("MAJ005", "14.8", nil, func(r *core.SourceRecord) { r.ModelIdentifier = "MacBookPro15,1" }),
		mac("NOV006", "", nil, nil),
		mac("AIR008", "14.7.2", nil, func(r *core.SourceRecord) { r.ModelIdentifier = "MacBookAir8,1" }),
		win("WIN007", "10.0.26200.9711", nil),
	}, in)
	h := byHost(snap)
	sec := h["SEC001"].MacOSUpdate
	if sec == nil || sec.Status != core.MacSecurityUpdate || sec.Target != "26.7.3" || sec.SecurityTarget != "26.7.3" || sec.MajorTarget != "27.2.1" ||
		sec.CVEsClosed != 2 || sec.ExploitedClosed != 1 || sec.Hardware != "supported" || sec.HardwareMaxMajor != 27 ||
		sec.MajorSupported == nil || !*sec.MajorSupported || sec.CurrentSource != core.SourceJamf || sec.TargetFrom != "apple" {
		t.Fatalf("security update = %+v", sec)
	}
	if cur := h["CUR002"].MacOSUpdate; cur.Status != core.MacUpToDate || cur.Target != "" || cur.CVEsClosed != 0 || cur.Hardware != "supported" {
		t.Fatalf("current = %+v", cur)
	}
	old := h["OLD003"].MacOSUpdate
	if old.Status != core.MacUnsupported || old.Hardware != "unsupported" || old.HardwareMaxMajor != 12 || *old.MajorSupported || old.Target != "" {
		t.Fatalf("unsupported hardware = %+v", old)
	}
	maj := h["MAJ004"].MacOSUpdate
	// Hardware unknown on an unsupported major: no major the Mac may not
	// run; the last release of its own major, and "check hardware".
	if maj.Status != core.MacMajorUpgrade || maj.Target != "14.8.9" || maj.MajorTarget != "27.2.1" || !maj.CheckHardware || maj.Hardware != "unknown" || maj.CurrentSource != core.SourceAgent {
		t.Fatalf("major upgrade, hardware unknown = %+v", maj)
	}
	// Hardware stops at 15: the newest it can run is Sequoia's latest.
	if m := h["MAJ005"].MacOSUpdate; m.Status != core.MacMajorUpgrade || m.Target != "15.8.3" || m.Hardware != "supported" {
		t.Fatalf("hardware-limited major upgrade = %+v", m)
	}
	if n := h["NOV006"].MacOSUpdate; n.Status != core.MacUpdateUnknown || n.Target != "" || n.MajorSupported != nil {
		t.Fatalf("no version = %+v", n)
	}
	// Cannot leave Sonoma: at least its last release.
	if a := h["AIR008"].MacOSUpdate; a.Status != core.MacUnsupported || a.Target != "14.8.9" || a.MajorTarget != "" || a.SecurityTarget != "14.8.9" {
		t.Fatalf("unsupported, own line = %+v", a)
	}
	if h["WIN007"].MacOSUpdate != nil {
		t.Fatal("Windows has no macOS update")
	}

	// Query fields (dashboards, smart groups, criteria rows).
	for q, want := range map[string][]string{
		"e/ Device f/ MacOSUpdate = security_update":                 {"SEC001"},
		"e/ Device f/ MacOSUpdate in (major_upgrade, unsupported)":   {"AIR008", "MAJ004", "MAJ005", "OLD003"},
		"e/ Device f/ MacOSCVEsClosed >= 2":                          {"SEC001"},
		"e/ Device f/ MacOSExploitedClosed > 0":                      {"SEC001"},
		"e/ Device f/ MacOSUpdate exists":                            {"AIR008", "CUR002", "MAJ004", "MAJ005", "NOV006", "OLD003", "SEC001"},
		"e/ Device f/ MacOSCVEsClosed exists":                        {"AIR008", "CUR002", "MAJ004", "MAJ005", "OLD003", "SEC001"},
		"e/ Device f/ Platform = macos f/ MacOSUpdate != up_to_date": {"AIR008", "MAJ004", "MAJ005", "NOV006", "OLD003", "SEC001"},
	} {
		if got := run(t, q, snap.Devices); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s = %v, want %v", q, got, want)
		}
	}
	for simple, want := range map[string]string{"macos.update:security_update": "MacOSUpdate", "macos.cves:>=10": "MacOSCVEsClosed >= 10"} {
		if got, err := query.Translate(simple); err != nil || !strings.Contains(got, want) {
			t.Errorf("%s -> %q %v", simple, got, err)
		}
	}

	// Without the feed: targets from the newest version in the fleet.
	snap2 := compute(t, []core.SourceRecord{mac("A", "26.6", nil, nil), mac("B", "26.7.1", nil, nil)}, Input{})
	if u := byHost(snap2)["A"].MacOSUpdate; u.Status != core.MacSecurityUpdate || u.Target != "26.7.1" || u.TargetFrom != "fleet" || u.Hardware != "unknown" {
		t.Fatalf("fleet baseline = %+v", u)
	}

	// The page: counts, filters, order, Jamf links, CSVs.
	opts := OSUpdatesOptions{JamfURL: "https://acme.jamfcloud.com/", Published: pub}
	res, err := OSUpdates(snap.Devices, OSUpdatesQuery{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	a := res.All
	if a.Total != 7 || a.UpToDate != 1 || a.SecurityUpdate != 1 || a.MajorUpgrade != 2 || a.Unsupported != 2 || a.Unknown != 1 || a.Exploited != 1 || a.MajorNotSupported != 4 || a.HardwareUnknown != 2 {
		t.Fatalf("counts = %+v", a)
	}
	if res.Rows[0].Computer != "AIR008" || res.Rows[len(res.Rows)-1].Computer != "CUR002" || res.LatestMajor != 27 || res.Latest["26"] != "26.7.3" || res.From != "apple" || !res.ModelData || !res.JamfLinks {
		t.Fatalf("order/meta = %v … %v, %+v", res.Rows[0].Computer, res.Rows[len(res.Rows)-1].Computer, res)
	}
	var secRow *OSUpdateRow
	for i := range res.Rows {
		if res.Rows[i].Computer == "SEC001" {
			secRow = &res.Rows[i]
		}
	}
	if secRow == nil || secRow.JamfURL != "https://acme.jamfcloud.com/computers.html?id=42&o=r" || secRow.JamfID != "42" || secRow.User != "alex@acme.example" {
		t.Fatalf("row = %+v", secRow)
	}
	for q, want := range map[OSUpdatesQuery]int{
		{Status: "needs_update"}: 5, {Status: "security_update"}: 1, {Status: "unsupported"}: 2, {Source: "agent"}: 1, {Source: "jamf"}: 6,
		{Exploited: true}: 1, {MinCVEs: 2}: 1, {Major: 14}: 3, {Major: 26}: 1, {MinCVEs: 3}: 0, {Search: "maj"}: 2, {Search: "alex@"}: 1,
	} {
		r, err := OSUpdates(snap.Devices, q, opts)
		if err != nil || r.Total != want {
			t.Errorf("%+v: %d (%v), want %d", q, r.Total, err, want)
		}
	}
	for _, q := range []OSUpdatesQuery{{Status: "bogus"}, {Source: "sccm"}, {Search: strings.Repeat("x", 201)}} {
		if _, err := OSUpdates(snap.Devices, q, opts); err == nil {
			t.Errorf("%+v accepted", q)
		}
	}
	var buf bytes.Buffer
	if err := WriteOSUpdatesCSV(snap.Devices, OSUpdatesQuery{Status: "security_update"}, opts, nil, &buf); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "SEC001,SEC001,alex@acme.example,,26.7.1,Jamf,Needs a security update,26.7.3,26.7.3,27.2.1,2,1,Yes,Yes,Jamf,42,https://acme.jamfcloud.com/computers.html?id=42&o=r,") {
		t.Fatalf("csv = %q", buf.String())
	}
	buf.Reset()
	if err := WriteJamfSerialsCSV(snap.Devices, OSUpdatesQuery{Status: "needs_update"}, opts, &buf); err != nil {
		t.Fatal(err)
	}
	// MAJ004 is agent-only (not in Jamf): not in Jamf's list.
	if got := buf.String(); got != "Serial Number\nAIR008\nOLD003\nMAJ005\nSEC001\n" {
		t.Fatalf("serials = %q", got)
	}
}

func TestJamfComputerURL(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"https://acme.jamfcloud.com", "42"}:     "https://acme.jamfcloud.com/computers.html?id=42&o=r",
		{"https://jamf.acme.example:8443/", "7"}: "https://jamf.acme.example:8443/computers.html?id=7&o=r",
		{"", "42"}:                               "",
		{"https://acme.jamfcloud.com", ""}:       "",
		{"https://acme.jamfcloud.com", "42&x=1"}: "",
		{"javascript:alert(1)//", "42"}:          "",
		{"http://acme.jamfcloud.com", "42"}:      "",
	} {
		if got := JamfComputerURL(in[0], in[1]); got != want {
			t.Errorf("%v = %q, want %q", in, got, want)
		}
	}
}

// No target, nothing closed: an unsupported Mac already on the last release
// its hardware runs, and a Mac without a version, list no "CVEs closed"
// (CrowdStrike may still report OS CVEs on them).
func TestMacOSUpdateNoTargetClosesNothing(t *testing.T) {
	b := osBaseline{macLatest: "27.2.1", macLatestMajor: 27, macLatestByMajor: map[int]string{27: "27.2.1", 12: "12.7.6"}, macPublished: true}
	models := map[string][]int{"macbookpro11,4": {12}}
	vulns := []core.Vulnerability{{CVE: "CVE-2026-0001", Feed: string(core.FeedApple), KEV: true}, {CVE: "CVE-2026-0002", Product: "macOS Monterey"}}
	d := &core.FleetDevice{Platform: "macos", ModelIdentifier: "MacBookPro11,4", OS: core.SourceOS{Version: "12.7.6"}, Vulnerabilities: vulns}
	if u := macOSUpdate(d, b, newMacModelIndex(models)); u.Status != core.MacUnsupported || u.Target != "" || u.CVEsClosed != 0 || u.ExploitedClosed != 0 {
		t.Fatalf("unsupported, no target = %+v", u)
	}
	d.OS.Version = "12.7.4"
	if u := macOSUpdate(d, b, newMacModelIndex(models)); u.Status != core.MacUnsupported || u.Target != "12.7.6" || u.CVEsClosed != 2 || u.ExploitedClosed != 1 {
		t.Fatalf("unsupported, own line = %+v", u)
	}
	d.OS.Version = ""
	if u := macOSUpdate(d, b, newMacModelIndex(models)); u.Status != core.MacUpdateUnknown || u.CVEsClosed != 0 || u.ExploitedClosed != 0 {
		t.Fatalf("no version = %+v", u)
	}
}

// Hardware support with the live SOFA model list (feeds testdata: the
// v1 feed's SupportedModels for macOS 12 to 27) and the model fields the
// sources really send: Jamf marketing names without the chip, CrowdStrike's
// identifier in system_product_name, Jamf's hardware.modelIdentifier only
// in the raw record (saved before the field was read).
func TestMacHardwareFromLiveModelList(t *testing.T) {
	data, err := os.ReadFile("../feeds/testdata/sofa-macos-models-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	sofa, err := feeds.ParseSOFA(data)
	if err != nil {
		t.Fatal(err)
	}
	idx := newMacModelIndex(feeds.MacModelMajors(sofa))
	b := osBaseline{macLatest: "27.2.1", macLatestMajor: 27, macPublished: true, macModels: idx, macLatestByMajor: feeds.LatestMacByMajor(sofa)}
	raw := func(k core.SourceKind, js string) map[core.SourceKind]json.RawMessage {
		return map[core.SourceKind]json.RawMessage{k: json.RawMessage(js)}
	}
	for _, c := range []struct {
		name      string
		d         core.FleetDevice
		hw        string
		max       int
		status    string
		target    string
		checkHW   bool
		fromModel string
	}{
		{"Jamf name without the chip", core.FleetDevice{Model: "MacBook Pro (16-inch, 2021)", OS: core.SourceOS{Version: "26.7.3"}},
			"supported", 27, core.MacUpToDate, "", false, "MacBook Pro (16-inch, 2021)"},
		{"Jamf name, exact", core.FleetDevice{Model: "MacBook Air (13-inch, M4, 2025)", OS: core.SourceOS{Version: "26.7.1"}},
			"supported", 27, core.MacSecurityUpdate, "26.7.3", false, "MacBook Air (13-inch, M4, 2025)"},
		{"Jamf name, M5 without a year", core.FleetDevice{Model: "MacBook Air (13-inch, M5)", OS: core.SourceOS{Version: "27.2.1"}},
			"supported", 27, core.MacUpToDate, "", false, "MacBook Air (13-inch, M5)"},
		{"punctuation and spacing", core.FleetDevice{Model: "Mac mini (M1,  2020)", OS: core.SourceOS{Version: "27.2.1"}},
			"supported", 27, core.MacUpToDate, "", false, "Mac mini (M1,  2020)"},
		// Live: CrowdStrike-only 2017 MacBook Pro on 13.6 was offered 27.2.1.
		{"CrowdStrike identifier in model", core.FleetDevice{Model: "MacBookPro14,1", OS: core.SourceOS{Version: "13.6"}},
			"unsupported", 13, core.MacUnsupported, "13.7.8", false, "MacBookPro14,1"},
		{"CrowdStrike identifier under a Jamf name", core.FleetDevice{Model: "MacBook Pro", OS: core.SourceOS{Version: "13.6"},
			Raw: raw(core.SourceCrowdStrike, `{"system_product_name":"MacBookPro14,1"}`)},
			"unsupported", 13, core.MacUnsupported, "13.7.8", false, "MacBookPro14,1"},
		{"Jamf raw modelIdentifier", core.FleetDevice{Model: "MacBook Pro", OS: core.SourceOS{Version: "14.7"},
			Raw: raw(core.SourceJamf, `{"hardware":{"model":"MacBook Pro","modelIdentifier":"MacBookPro15,1"}}`)},
			"supported", 15, core.MacMajorUpgrade, "15.8.3", false, "MacBookPro15,1"},
		{"identifier older than every listed one", core.FleetDevice{ModelIdentifier: "MacBookPro11,1", OS: core.SourceOS{Version: "11.7.10"}},
			"unsupported", 11, core.MacUnsupported, "", false, "MacBookPro11,1"},
		// Two 2020 13-inch models stop at 15 and 26: ambiguous.
		{"ambiguous name", core.FleetDevice{Model: "MacBook Pro (13-inch, 2020)", OS: core.SourceOS{Version: "14.7"}},
			"unknown", 0, core.MacMajorUpgrade, "14.8.9", true, ""},
		{"too vague", core.FleetDevice{Model: "MacBook Pro", OS: core.SourceOS{Version: "14.8.9"}},
			"unknown", 0, core.MacMajorUpgrade, "", true, ""},
		{"unlisted newer identifier stays unknown", core.FleetDevice{ModelIdentifier: "Mac19,1", OS: core.SourceOS{Version: "27.2.1"}},
			"unknown", 0, core.MacUpToDate, "", false, ""},
	} {
		c.d.Platform = "macos"
		u := macOSUpdate(&c.d, b, idx)
		if u.Hardware != c.hw || u.HardwareMaxMajor != c.max || u.Status != c.status || u.Target != c.target || u.CheckHardware != c.checkHW || u.HardwareModel != c.fromModel {
			t.Errorf("%s: %+v", c.name, u)
		}
	}
	if newMacModelIndex(nil).lookup(&core.FleetDevice{Model: "MacBookPro14,1"}).maxMajor != 0 {
		t.Error("no model list: unknown")
	}
}
