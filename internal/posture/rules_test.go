package posture

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// fleet.test.mjs "cumulative KBs are inferred from the Windows build revision".
func TestTrackedKBInference(t *testing.T) {
	patch, err := SanitizeTrackedPatch(core.TrackedPatch{KB: "5099701", Builds: []string{"10.0.26100.7171, 26200.7171"}})
	if err != nil {
		t.Fatal(err)
	}
	if patch.KB != "KB5099701" || !reflect.DeepEqual(patch.Builds, []string{"26100.7171", "26200.7171"}) || patch.Severity != "high" {
		t.Fatalf("patch = %+v", patch)
	}
	winDev := func(v string, kbs []string) *core.FleetDevice {
		return &core.FleetDevice{Platform: "windows", OS: core.SourceOS{Version: v}, ReportedKBs: kbs}
	}
	cases := []struct {
		p      core.TrackedPatch
		d      *core.FleetDevice
		status string
		method string
	}{
		{patch, winDev("10.0.26100.7171", nil), "installed", "build"},
		{patch, winDev("10.0.26100.7300", nil), "installed", "build"},
		{patch, winDev("10.0.26100.6899", nil), "missing", "build"},
		{patch, winDev("10.0.22631.6199", nil), "not_applicable", ""},
		{patch, winDev("10.0.26100.6899", []string{"KB5099701"}), "installed", "reported"},
		{patch, &core.FleetDevice{Platform: "macos"}, "not_applicable", ""},
	}
	dotnet, _ := SanitizeTrackedPatch(core.TrackedPatch{KB: "KB5098950"})
	cases = append(cases,
		struct {
			p      core.TrackedPatch
			d      *core.FleetDevice
			status string
			method string
		}{dotnet, winDev("10.0.26100.1", nil), "unknown", ""},
		struct {
			p      core.TrackedPatch
			d      *core.FleetDevice
			status string
			method string
		}{dotnet, winDev("10.0.26100.1", []string{}), "missing", "reported"})
	for i, c := range cases {
		got := EvaluateTrackedPatch(c.p, c.d)
		if got.Status != c.status || got.Method != c.method || got.KB != c.p.KB {
			t.Errorf("case %d: %+v", i, got)
		}
	}
	if got := EvaluateTrackedPatch(patch, winDev("10.0.26100.6899", nil)); got.RequiredBuild != "26100.7171" {
		t.Fatal(got.RequiredBuild)
	}
	for _, bad := range []string{"not-a-kb", "KB12345", "KB123456789", ""} {
		if _, err := SanitizeTrackedPatch(core.TrackedPatch{KB: bad}); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	p, _ := SanitizeTrackedPatch(core.TrackedPatch{KB: " kb5099701 ", Builds: []string{"1.2", "26100.7171", "a,b,c,d,e,f,g,h,26200.1"}, Severity: "bogus", Released: "2026-11-11", Title: strings.Repeat("x", 200)})
	if p.KB != "KB5099701" || !reflect.DeepEqual(p.Builds, []string{"26100.7171"}) || p.Severity != "high" || p.Released != "2026-11-11" || len(p.Title) != 120 {
		t.Fatalf("p = %+v", p)
	}
}

// fleet.test.mjs "software rules report installed, missing and unknown inventory".
func TestSoftwareRuleStatuses(t *testing.T) {
	rule, _ := UpgradeLegacyRule(json.RawMessage(`{"name":"Okta Verify","macos":["Okta Verify"],"windows":["Okta Verify"]}`))
	rule, err := SanitizeSoftwareRule(rule)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(platform string, src core.SourceKind, apps ...string) *core.FleetDevice {
		d := &core.FleetDevice{Platform: platform, AppsSource: src}
		for _, a := range apps {
			d.Apps = append(d.Apps, core.SourceApp{Name: a})
		}
		return d
	}
	if got := EvaluateSoftwareRule(rule, mk("macos", core.SourceJamf, "Okta Verify"), now); got.Status != "installed" || got.Match.Name != "Okta Verify" {
		t.Fatal(got)
	}
	if got := EvaluateSoftwareRule(rule, mk("macos", core.SourceJamf), now); got.Status != "missing" {
		t.Fatal(got)
	}
	if got := EvaluateSoftwareRule(rule, mk("macos", ""), now); got.Status != "unknown" {
		t.Fatal(got)
	}
	x, _ := SanitizeSoftwareRule(core.SoftwareRule{Name: "x", Detect: map[string]string{"macos": PatternsToCondition([]string{"x"})}})
	if got := EvaluateSoftwareRule(x, mk("windows", core.SourceAgent), now); got.Status != "not_applicable" {
		t.Fatal(got)
	}
}

// fleet.test.mjs "rules v2: version conditions, scope, sensor detection and legacy migration".
func TestRulesV2(t *testing.T) {
	legacy, _ := UpgradeLegacyRule(json.RawMessage(`{"name":"Okta Verify","macos":["Okta Verify"],"windows":"Okta Verify"}`))
	legacy, err := SanitizeSoftwareRule(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Detect["windows"] != PatternsToCondition([]string{"Okta Verify"}) || legacy.DetectSource != "" || legacy.Kind != "software" || legacy.Severity != "high" {
		t.Fatalf("legacy = %+v", legacy)
	}
	if !strings.HasPrefix(legacy.ID, "rule_") || len(legacy.ID) != 17 {
		t.Fatal(legacy.ID)
	}

	falconIn, _ := UpgradeLegacyRule(json.RawMessage(`{"name":"CrowdStrike Falcon","windows":["CrowdStrike Windows Sensor"]}`))
	falcon, _ := SanitizeSoftwareRule(falconIn)
	if falcon.DetectSource != "crowdstrike" || !falcon.Platforms["macos"] {
		t.Fatalf("falcon = %+v", falcon)
	}
	if got := EvaluateSoftwareRule(falcon, &core.FleetDevice{Platform: "windows", AppsSource: core.SourceIntune, CrowdStrikeReporting: true, CrowdStrike: &core.SensorInfo{Version: "7.30"}}, now); got.Status != "installed" || got.Match.Version != "7.30" {
		t.Fatal(got)
	}
	if got := EvaluateSoftwareRule(falcon, &core.FleetDevice{Platform: "windows", CrowdStrikeConnected: true}, now); got.Status != "missing" {
		t.Fatal(got)
	}
	if got := EvaluateSoftwareRule(falcon, &core.FleetDevice{Platform: "windows"}, now); got.Status != "unknown" {
		t.Fatal(got)
	}
	// A CrowdStrike record on the device no longer makes the exported
	// variant guess that CrowdStrike is connected.
	if got := EvaluateSoftwareRule(falcon, &core.FleetDevice{Platform: "windows", Sources: map[core.SourceKind]core.SourcePresence{core.SourceCrowdStrike: {}}}, now); got.Status != "unknown" {
		t.Fatal(got)
	}
	// Compute copies the connection state onto every device.
	snap, err := Compute([]core.SourceRecord{{Source: core.SourceIntune, SourceID: "i1", SerialNumber: "SER1", Hostname: "PC1", Platform: "windows"}},
		Input{Now: now, Rules: []core.SoftwareRule{falcon}, Connected: map[core.SourceKind]bool{core.SourceIntune: true, core.SourceCrowdStrike: true}})
	if err != nil || len(snap.Devices) != 1 || !snap.Devices[0].CrowdStrikeConnected || len(snap.Devices[0].Rules) != 1 || snap.Devices[0].Rules[0].Status != "missing" {
		t.Fatalf("compute: %v %+v", err, snap)
	}

	// detect_source tri-state: absent = infer, "crowdstrike" = on, "off" /
	// null / legacy "none" = off (survives re-sanitizing).
	for _, body := range []string{`"off"`, `null`, `"none"`} {
		var in core.SoftwareRule
		if err := json.Unmarshal([]byte(`{"name":"Falcon Firewall","detect_source":`+body+`,"detect":{"macos":"e/ App f/ Name = x"}}`), &in); err != nil {
			t.Fatal(err)
		}
		off, _ := SanitizeSoftwareRule(in)
		if off.DetectSource != core.DetectSourceOff {
			t.Fatalf("%s: %q", body, off.DetectSource)
		}
		if again, _ := SanitizeSoftwareRule(off); again.DetectSource != core.DetectSourceOff {
			t.Fatal("opt-out must survive re-sanitizing")
		}
		b, _ := json.Marshal(off)
		if !strings.Contains(string(b), `"detect_source":"off"`) {
			t.Fatal(string(b))
		}
	}
	var unset core.SoftwareRule
	_ = json.Unmarshal([]byte(`{"name":"Falcon Firewall","detect":{"macos":"e/ App f/ Name = x"}}`), &unset)
	if r, _ := SanitizeSoftwareRule(unset); r.DetectSource != core.DetectSourceCrowdStrike {
		t.Fatalf("unset must infer the sensor: %q", r.DetectSource)
	}
	if r, _ := SanitizeSoftwareRule(core.SoftwareRule{Name: "Okta", Detect: map[string]string{"macos": `e/ App f/ Name = x`}}); r.DetectSource != core.DetectSourceUnset {
		t.Fatalf("non-Falcon rule: %q", r.DetectSource)
	}

	// Legacy name patterns arriving in an API body (decoded straight into
	// core.SoftwareRule) are converted, not lost.
	var api core.SoftwareRule
	if err := json.Unmarshal([]byte(`{"name":"BeyondTrust EPM","macos":"PrivilegeManagement, BeyondTrust","windows":["Privilege Management"],"detect":{"windows":"e/ Software f/ Name = \"EPM\""}}`), &api); err != nil {
		t.Fatal(err)
	}
	conv, err := SanitizeSoftwareRule(api)
	if err != nil || conv.Detect["macos"] != PatternsToCondition([]string{"PrivilegeManagement", "BeyondTrust"}) ||
		conv.Detect["windows"] != `e/ Software f/ Name = "EPM"` || conv.MacOS != nil || conv.Windows != nil || !conv.Platforms["macos"] {
		t.Fatalf("legacy patterns: %v %+v", err, conv)
	}

	forcepoint, err := SanitizeSoftwareRule(core.SoftwareRule{Name: "Forcepoint DLP", Scope: "e/ Device f/ CrowdStrikeHostType = Workstation",
		Detect: map[string]string{"windows": `e/ Software f/ Name contains "Forcepoint" f/ Version >= 30.9`, "macos": `e/ Software f/ Name = "Forcepoint DLP Endpoint"`}})
	if err != nil {
		t.Fatal(err)
	}
	pc := func(version, hostType string) *core.FleetDevice {
		return &core.FleetDevice{Platform: "windows", AppsSource: core.SourceIntune, Apps: []core.SourceApp{{Name: "Forcepoint Agent", Version: version}},
			CrowdStrike: &core.SensorInfo{ProductType: hostType}}
	}
	if EvaluateSoftwareRule(forcepoint, pc("30.9.750", "Workstation"), now).Status != "installed" ||
		EvaluateSoftwareRule(forcepoint, pc("30.1.2", "Workstation"), now).Status != "missing" ||
		EvaluateSoftwareRule(forcepoint, pc("30.9.750", "Server"), now).Status != "not_applicable" {
		t.Fatal("forcepoint")
	}
	_, err = SanitizeSoftwareRule(core.SoftwareRule{Name: "Bad", Detect: map[string]string{"windows": "e/ Software f/ Colour = red"}})
	if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "Windows detection") || isIncomplete(err) {
		t.Fatal(err)
	}
	if _, err := SanitizeSoftwareRule(core.SoftwareRule{Name: "Bad", Scope: "e/ Device r/ ( e/ SoftwareRule )", Detect: map[string]string{"macos": "e/ App"}}); err == nil || !strings.Contains(err.Error(), "Applies to: can't refer to software rules") {
		t.Fatal(err)
	}
	if _, err := SanitizeSoftwareRule(core.SoftwareRule{Name: " "}); !isIncomplete(err) || !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := SanitizeSoftwareRule(core.SoftwareRule{Name: "Nothing"}); !isIncomplete(err) {
		t.Fatal(err)
	}
	p, _ := SanitizeSoftwareRule(core.SoftwareRule{ID: "rule_keep", Name: "Old", Mode: "prohibited", Detect: map[string]string{"macos": "e/ App f/ Name = x"}})
	if p.ID != "rule_keep" || p.Severity != "medium" || p.Mode != "prohibited" || p.Platforms["windows"] {
		t.Fatalf("prohibited = %+v", p)
	}
	if got := PatternsToCondition([]string{"com.vendor.app", `Some "App"`}); got != `e/ Software ( f/ BundleId contains "com.vendor.app" ) OR ( f/ Name contains "Some App" )` {
		t.Fatal(got)
	}
	if PatternsToCondition([]string{" ", "“”"}) != "" {
		t.Fatal("empty patterns")
	}
	rules, err := DecodeSoftwareRules([]byte(`[{"name":"Zoom","macos":["zoom.us"],"windows":"Zoom"},{"name":""},{"name":"Bad","detect":{"windows":"e/ App f/ Nope = 1"}}]`))
	if err != nil || len(rules) != 1 || rules[0].Detect["macos"] != `e/ Software f/ Name contains "zoom.us"` {
		t.Fatalf("decoded = %+v, %v", rules, err)
	}
}

// fleet.test.mjs "OS rules: per-platform device conditions, unknown without an OS version".
func TestOSRules(t *testing.T) {
	rule, err := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "Supported OS", Detect: map[string]string{"windows": "e/ Device f/ OSBuild >= 26100", "macos": "e/ Device f/ OSVersion >= 15.7"}})
	if err != nil || rule.Kind != "os" || rule.Mode != "required" {
		t.Fatal(rule, err)
	}
	cases := []struct {
		platform, version, want string
	}{{"windows", "10.0.26100.7171", "installed"}, {"windows", "10.0.19045.6456", "missing"}, {"macos", "14.8.2", "missing"}, {"macos", "26.1", "installed"}, {"macos", "", "unknown"}}
	for _, c := range cases {
		got := EvaluateSoftwareRule(rule, &core.FleetDevice{Platform: c.platform, OS: core.SourceOS{Version: c.version}}, now)
		if got.Status != c.want {
			t.Errorf("%s %s = %s", c.platform, c.version, got.Status)
		}
	}
	if _, err := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "x", Detect: map[string]string{"windows": "e/ Device f/ Nope = 1"}}); err == nil || !strings.Contains(err.Error(), "Windows requirement") {
		t.Fatal(err)
	}
	if _, err := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "x"}); !isIncomplete(err) {
		t.Fatal(err)
	}
	winOnly, _ := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "W", Detect: map[string]string{"windows": "e/ Device f/ OSBuild >= 1"}})
	if EvaluateSoftwareRule(winOnly, &core.FleetDevice{Platform: "macos", OS: core.SourceOS{Version: "26.1"}}, now).Status != "not_applicable" {
		t.Fatal("no condition for the platform")
	}
}

func TestDescribeRule(t *testing.T) {
	r, _ := SanitizeSoftwareRule(core.SoftwareRule{Name: "Okta", Scope: "e/ Device f/ Platform = windows",
		Detect: map[string]string{"windows": PatternsToCondition([]string{"Okta Verify", "Okta"}), "macos": `e/ Software f/ Name contains "Okta Verify" or f/ BundleId contains "Okta Verify"`}})
	scope, detect := DescribeRule(r)
	if scope != "Windows devices" {
		t.Fatal(scope)
	}
	if detect["windows"] != "software (whose name contains “Okta Verify” or whose name contains “Okta”)" {
		t.Fatal(detect["windows"])
	}
	if detect["macos"] != "software named like “Okta Verify”" {
		t.Fatal(detect["macos"])
	}
	os, _ := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "OS", Detect: map[string]string{"windows": "e/ Device f/ OSBuild >= 26100", "macos": "e/ Device f/ Platform = macos f/ OSVersion >= 15.7"}})
	_, detect = DescribeRule(os)
	if detect["windows"] != "whose Windows build is at least “26100”" || detect["macos"] != "whose OS version is at least “15.7”" {
		t.Fatal(detect)
	}
}

// fleet.test.mjs "dashboards are validated and invalid widgets are dropped".
func TestSanitizeDashboard(t *testing.T) {
	d, err := SanitizeDashboard(core.Dashboard{Name: "  Mine ", Widgets: []core.Widget{
		{Title: "A", Type: "weird", Series: []core.WidgetSeries{{Label: "x", Query: "e/ Device"}}},
		{Title: "empty"},
		{Type: "breakdown", ID: "w_keep_me", Size: "wide", Series: []core.WidgetSeries{{Query: " e/ Device ", Tone: "odd"}, {Query: ""}, {Label: "two", Query: "e/ Device", Tone: "bad"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name != "Mine" || len(d.Widgets) != 2 || d.Widgets[0].Type != "donut" || !regexp.MustCompile(`^dash_[0-9a-f]{10}$`).MatchString(d.ID) || !strings.HasPrefix(d.Widgets[0].ID, "w_") {
		t.Fatalf("dashboard = %+v", d)
	}
	w := d.Widgets[1]
	if w.ID != "w_keep_me" || w.Title != "Series 1" && w.Title != "Untitled widget" || w.GroupBy != "Platform" || w.Size != "wide" || len(w.Series) != 2 || w.Series[0].Label != "Series 1" || w.Series[0].Tone != "neutral" || w.Series[0].Query != "e/ Device" {
		t.Fatalf("widget = %+v", w)
	}
	if w.Title != "Untitled widget" {
		t.Fatal("title falls back to the first series label (empty) then Untitled widget")
	}
	if _, err := SanitizeDashboard(core.Dashboard{Name: ""}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
	many := core.Dashboard{Name: "x"}
	for i := 0; i < 45; i++ {
		many.Widgets = append(many.Widgets, core.Widget{Series: make([]core.WidgetSeries, 10)})
		for j := range many.Widgets[i].Series {
			many.Widgets[i].Series[j].Query = "e/ Device"
		}
	}
	m, _ := SanitizeDashboard(many)
	if len(m.Widgets) != 40 || len(m.Widgets[0].Series) != 8 {
		t.Fatal("limits")
	}
}

// Issue #25: widgets keep the order they are saved in, sizes are small /
// medium / wide (or the legacy "normal"), anything else is "normal", and a
// repeated widget ID gets a new one.
func TestSanitizeDashboardLayout(t *testing.T) {
	q := []core.WidgetSeries{{Label: "x", Query: "e/ Device"}}
	in := core.Dashboard{Name: "Layout", Widgets: []core.Widget{
		{ID: "w_third", Title: "C", Size: "small", Series: q},
		{ID: "w_first", Title: "A", Size: " Medium ", Series: q},
		{ID: "w_second", Title: "B", Size: "wide", Series: q},
		{ID: "w_legacy", Title: "D", Series: q},
		{ID: "w_old", Title: "E", Size: "normal", Series: q},
		{ID: "w_bad", Title: "F", Size: "huge", Series: q},
		{ID: "w_first", Title: "G", Size: "small", Series: q},
	}}
	d, err := SanitizeDashboard(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ id, title, size string }{
		{"w_third", "C", "small"}, {"w_first", "A", "medium"}, {"w_second", "B", "wide"},
		{"w_legacy", "D", "normal"}, {"w_old", "E", "normal"}, {"w_bad", "F", "normal"}, {"", "G", "small"},
	}
	if len(d.Widgets) != len(want) {
		t.Fatalf("widgets = %+v", d.Widgets)
	}
	for i, w := range want {
		got := d.Widgets[i]
		if got.Title != w.title || got.Size != w.size || (w.id != "" && got.ID != w.id) {
			t.Errorf("widget %d = %+v, want %+v", i, got, w)
		}
	}
	if d.Widgets[6].ID == "w_first" || !strings.HasPrefix(d.Widgets[6].ID, "w_") {
		t.Errorf("repeated ID kept: %q", d.Widgets[6].ID)
	}
	// Saving the result again changes nothing (the layout round-trips).
	again, err := SanitizeDashboard(d)
	if err != nil {
		t.Fatal(err)
	}
	for i := range d.Widgets {
		if again.Widgets[i].ID != d.Widgets[i].ID || again.Widgets[i].Size != d.Widgets[i].Size {
			t.Errorf("round trip %d: %+v != %+v", i, again.Widgets[i], d.Widgets[i])
		}
	}
}

func TestDefaultDashboardsAndWidgets(t *testing.T) {
	rules := DefaultSoftwareRules()
	if len(rules) != 5 || rules[0].DetectSource != "crowdstrike" || rules[0].Severity != "critical" || rules[3].Mode != "prohibited" || rules[3].Severity != "medium" {
		t.Fatalf("rules = %+v", rules)
	}
	ds := DefaultDashboards(rules)
	if len(ds) != 3 || ds[0].ID != "dash_security_agents" || ds[0].Name != "IT - Security Agents Status" || len(ds[0].Widgets) != 5 {
		t.Fatalf("dashboards = %+v", ds)
	}
	if !reflect.DeepEqual(ds, DefaultDashboards(rules)) {
		t.Fatal("default dashboards must be stable (widget IDs)")
	}
	cov := ds[0].Widgets[0]
	if cov.Type != "donut" || cov.Title != "CrowdStrike Falcon Deployment" || len(cov.Series) != 6 || !strings.Contains(cov.Series[0].Query, `f/ Name = "CrowdStrike Falcon"`) {
		t.Fatalf("coverage = %+v", cov)
	}
	if ds[0].Widgets[3].Type != "trend" || ds[0].Widgets[3].Title != "Tenable Nessus Agent - Removal progress" {
		t.Fatal(ds[0].Widgets[3])
	}
	osr, _ := SanitizeSoftwareRule(core.SoftwareRule{Kind: "os", Name: "OS", Detect: map[string]string{"windows": "e/ Device f/ OSBuild >= 1"}})
	if w := CoverageWidget(osr); w.Title != "OS Compliance" || len(w.Series) != 3 || w.Series[1].Label != "Windows - Not compliant" {
		t.Fatal(w)
	}
	for _, d := range ds {
		for _, w := range d.Widgets {
			for _, s := range w.Series {
				if _, err := compileRule(core.SoftwareRule{Kind: "os", Detect: map[string]string{"x": s.Query}}); err != nil {
					t.Fatalf("%s: %v", s.Query, err)
				}
			}
		}
	}
	if len(SuggestedWidgets(rules, false)) != 5 || len(SuggestedWidgets(rules, true)) != 10 {
		t.Fatal("suggested widgets")
	}
}
