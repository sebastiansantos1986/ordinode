package patching

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // America/New_York for the DST test, independent of the host

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// must fails on err, except that a stubbed dependency skips the test.
func must(t *testing.T, err error) {
	t.Helper()
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// patch-engine.test.mjs

func TestCompareVersionsPatchOps(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"128.0.6613", "128.0.6613", 0},
		{"127.9", "128.0", -1},
		{"15.2.10", "15.2.9", 1},
		{"1.0b2", "1.0b10", -1},
	}
	for _, c := range cases {
		if got := core.CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestSoftwareIdentityStable(t *testing.T) {
	cases := []struct {
		name string
		in   core.CatalogInput
		want string
	}{
		{"macos bundle id", core.CatalogInput{Platform: "macos", Name: "Chrome", Identifier: "com.google.Chrome", ApprovedVersion: "1"}, "macos:com.google.chrome"},
		{"windows product code", core.CatalogInput{Platform: "windows", Name: "Chrome", Identifier: "{PRODUCT}", ApprovedVersion: "1"}, "windows:{product}"},
		{"platform case", core.CatalogInput{Platform: "MacOS", Name: "x", Identifier: " Org.Mozilla.Firefox ", ApprovedVersion: "1"}, "macos:org.mozilla.firefox"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, id, err := SanitizeCatalogInput(c.in)
			if err != nil || id != c.want {
				t.Fatalf("identity = %q, %v; want %q", id, err, c.want)
			}
		})
	}
	if got := AppIdentity("macos", core.SourceApp{Name: "Chrome", BundleID: "com.google.Chrome"}); got != "macos:com.google.chrome" {
		t.Errorf("AppIdentity mac = %q", got)
	}
	if got := AppIdentity("windows", core.SourceApp{Name: "Google Chrome"}); got != "windows:google chrome" {
		t.Errorf("AppIdentity windows = %q", got)
	}
}

func TestAssess(t *testing.T) {
	catalog := []core.CatalogEntry{
		{ID: "chrome", Identity: "macos:com.google.chrome", ApprovedVersion: "128.0", Severity: core.SeverityCritical},
		{ID: "firefox", Identity: "macos:org.mozilla.firefox", ApprovedVersion: "129.0", Severity: core.SeverityHigh},
		{ID: "slack", Identity: "macos:com.tinyspeck.slackmacgap", ApprovedVersion: "4.41.105", Severity: core.SeverityLow},
		{ID: "zoom", Identity: "windows:zoom workplace", ApprovedVersion: "6.2.0", Severity: core.SeverityMedium},
	}
	mac := func(apps ...core.SourceApp) *core.FleetDevice {
		return &core.FleetDevice{ID: "dev-1", Hostname: "MAC-1", Platform: "macos", AppsSource: core.SourceAgent, Apps: apps}
	}
	cases := []struct {
		name     string
		device   *core.FleetDevice
		statuses []string
		summary  core.DevicePatchSummary
	}{
		{
			name: "unmanaged outdated compliant (PatchOps)",
			device: mac(core.SourceApp{Name: "Chrome", BundleID: "com.google.Chrome", Version: "127.0"},
				core.SourceApp{Name: "Firefox", BundleID: "org.mozilla.firefox", Version: "130.0"},
				core.SourceApp{Name: "Notes", BundleID: "com.apple.Notes", Version: "1.0"}),
			statuses: []string{core.FindingOutdated, core.FindingCompliant, core.FindingUnmanaged},
			summary:  core.DevicePatchSummary{Installed: 3, Managed: 2, Outdated: 1, Compliant: 1, HighestSeverity: core.SeverityCritical},
		},
		{
			name:     "high wins over low",
			device:   mac(core.SourceApp{Name: "Firefox", BundleID: "org.mozilla.firefox", Version: "128.9"}, core.SourceApp{Name: "Slack", BundleID: "com.tinyspeck.slackmacgap", Version: "4.41.97"}),
			statuses: []string{core.FindingOutdated, core.FindingOutdated},
			summary:  core.DevicePatchSummary{Installed: 2, Managed: 2, Outdated: 2, HighestSeverity: core.SeverityHigh},
		},
		{
			name:     "low outdated counts as medium",
			device:   mac(core.SourceApp{Name: "Slack", BundleID: "com.tinyspeck.slackmacgap", Version: "4.41.97"}),
			statuses: []string{core.FindingOutdated},
			summary:  core.DevicePatchSummary{Installed: 1, Managed: 1, Outdated: 1, HighestSeverity: core.SeverityMedium},
		},
		{
			name:     "vendor-style equal versions are compliant",
			device:   mac(core.SourceApp{Name: "Chrome", BundleID: "com.google.Chrome", Version: "128"}),
			statuses: []string{core.FindingCompliant},
			summary:  core.DevicePatchSummary{Installed: 1, Managed: 1, Compliant: 1, HighestSeverity: "none"},
		},
		{
			name: "windows matches by name",
			device: &core.FleetDevice{ID: "pc", Platform: "windows", AppsSource: core.SourceIntune,
				Apps: []core.SourceApp{{Name: "Zoom Workplace", Version: "6.1.11"}}},
			statuses: []string{core.FindingOutdated},
			summary:  core.DevicePatchSummary{Installed: 1, Managed: 1, Outdated: 1, HighestSeverity: core.SeverityMedium},
		},
		{
			name: "same identifier on another platform is unmanaged",
			device: &core.FleetDevice{ID: "pc", Platform: "windows", AppsSource: core.SourceIntune,
				Apps: []core.SourceApp{{Name: "Chrome", BundleID: "com.google.Chrome", Version: "1"}}},
			statuses: []string{core.FindingUnmanaged},
			summary:  core.DevicePatchSummary{Installed: 1, HighestSeverity: "none"},
		},
		{
			name:     "no apps",
			device:   mac(),
			statuses: []string{},
			summary:  core.DevicePatchSummary{HighestSeverity: "none"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			findings, sum := Assess(c.device, catalog)
			if sum != c.summary {
				t.Errorf("summary = %+v, want %+v", sum, c.summary)
			}
			if len(findings) != len(c.statuses) {
				t.Fatalf("findings = %+v", findings)
			}
			for i, f := range findings {
				if f.Status != c.statuses[i] {
					t.Errorf("finding %d (%s) = %s, want %s", i, f.SoftwareName, f.Status, c.statuses[i])
				}
				if f.Status != core.FindingUnmanaged && (f.CatalogID == "" || f.ApprovedVersion == "" || f.Severity == "") {
					t.Errorf("finding %d lacks catalog data: %+v", i, f)
				}
				if f.DeviceID != c.device.ID {
					t.Errorf("finding device = %q", f.DeviceID)
				}
			}
		})
	}
}

func TestAssessOutdated(t *testing.T) {
	catalog := []core.CatalogEntry{{ID: "cat_1", Identity: "macos:com.google.chrome", Platform: core.PlatformMacOS,
		Name: "Google Chrome", Identifier: "com.google.Chrome", ApprovedVersion: "142.0.7444.162", Severity: core.SeverityHigh}}
	d := &core.FleetDevice{ID: "dev-1", Platform: "macos", AppsSource: core.SourceAgent,
		Apps: []core.SourceApp{{Name: "Google Chrome", BundleID: "com.google.Chrome", Version: "142.0.7444.59"}}}
	findings, sum := Assess(d, catalog)
	if len(findings) != 1 || findings[0].Status != core.FindingOutdated || sum.Outdated != 1 || sum.HighestSeverity != core.SeverityHigh {
		t.Fatalf("findings = %+v summary = %+v", findings, sum)
	}
}

// ---------------------------------------------------------------------------
// Catalog (store.mjs saveCatalogEntry)

func TestSanitizeCatalogInput(t *testing.T) {
	long := strings.Repeat("n", 130)
	cases := []struct {
		name     string
		in       core.CatalogInput
		wantErr  string
		severity string
	}{
		{"ok", core.CatalogInput{Platform: "macos", Name: " Chrome ", Identifier: "com.google.Chrome", ApprovedVersion: "128.0", Severity: "critical"}, "", "critical"},
		{"severity default", core.CatalogInput{Platform: "windows", Name: "Zoom", Identifier: "{X}", ApprovedVersion: "6"}, "", "medium"},
		{"unknown severity", core.CatalogInput{Platform: "windows", Name: "Zoom", Identifier: "{X}", ApprovedVersion: "6", Severity: "urgent"}, "", "medium"},
		{"bad platform", core.CatalogInput{Platform: "ios", Name: "a", Identifier: "b", ApprovedVersion: "1"}, "Platform", ""},
		{"no name", core.CatalogInput{Platform: "macos", Name: "  ", Identifier: "b", ApprovedVersion: "1"}, "name", ""},
		{"no identifier", core.CatalogInput{Platform: "macos", Name: "a", ApprovedVersion: "1"}, "identifier", ""},
		{"no version", core.CatalogInput{Platform: "macos", Name: "a", Identifier: "b"}, "version", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, _, err := SanitizeCatalogInput(c.in)
			if c.wantErr != "" {
				if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil || out.Severity != c.severity || out.Name != strings.TrimSpace(c.in.Name) {
				t.Fatalf("out = %+v, err = %v", out, err)
			}
		})
	}
	out, _, err := SanitizeCatalogInput(core.CatalogInput{Platform: "macos", Name: long, Identifier: strings.Repeat("i", 200), ApprovedVersion: strings.Repeat("1", 90)})
	if err != nil || len(out.Name) != 120 || len(out.Identifier) != 180 || len(out.ApprovedVersion) != 80 {
		t.Fatalf("limits: %d %d %d %v", len(out.Name), len(out.Identifier), len(out.ApprovedVersion), err)
	}
}

func TestCatalogUpsertByIdentity(t *testing.T) {
	now := time.Date(2026, 11, 21, 18, 0, 0, 0, time.UTC)
	env := newEnv(t, now, nil, nil)
	ctx := context.Background()
	a, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "macos", Name: "Google Chrome", Identifier: "com.google.Chrome", ApprovedVersion: "128.0", Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.ID, "cat_") || a.Source != CatalogSourceAdministrator || a.Identity != "macos:com.google.chrome" || !a.CreatedAt.Equal(now) {
		t.Fatalf("entry = %+v", a)
	}
	env.clock.Advance(time.Hour)
	b, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "macos", Name: "Chrome", Identifier: "COM.GOOGLE.CHROME", ApprovedVersion: "129.0"})
	if err != nil {
		t.Fatal(err)
	}
	if b.ID != a.ID || b.ApprovedVersion != "129.0" || b.Severity != "medium" || !b.CreatedAt.Equal(now) || !b.UpdatedAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("upsert = %+v", b)
	}
	list, _ := env.svc.ListCatalog(ctx)
	if len(list) != 1 {
		t.Fatalf("catalog = %+v", list)
	}
	if _, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "linux"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("invalid err = %v", err)
	}
	if err := env.svc.DeleteCatalogEntry(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.DeleteCatalogEntry(ctx, a.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
	if got := strings.Join(env.audit.actions(), ","); got != "catalog.saved,catalog.saved,catalog.deleted" {
		t.Fatalf("audit = %s", got)
	}
}

// ---------------------------------------------------------------------------
// store.test.mjs "approved baselines create device patch posture and safe
// remediation drafts"

func TestApprovedBaselinesAndRemediationDrafts(t *testing.T) {
	now := time.Date(2026, 11, 21, 18, 0, 0, 0, time.UTC)
	devices := []core.FleetDevice{
		{ID: "dev-mac", DeviceID: "dev-mac", Hostname: "PATCH-MAC", Platform: "macos", AppsSource: core.SourceAgent,
			Apps: []core.SourceApp{{Name: "Chrome", BundleID: "com.google.Chrome", Version: "127.0"}, {Name: "Notes", BundleID: "com.apple.Notes", Version: "1"}}},
		{ID: "ext:sn:PC1", Hostname: "PC-1", Platform: "windows", AppsSource: core.SourceIntune,
			Apps: []core.SourceApp{{Name: "Zoom Workplace", Version: "6.2.0"}}},
	}
	env := newEnv(t, now, devices, nil)
	ctx := core.WithActor(context.Background(), core.UserActor("u1"))
	chrome, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "macos", Name: "Google Chrome", Identifier: "com.google.Chrome", ApprovedVersion: "128.0", Severity: "critical"})
	if err != nil {
		t.Fatal(err)
	}
	zoom, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "windows", Name: "Zoom Workplace", Identifier: "Zoom Workplace", ApprovedVersion: "6.2.0"})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := env.svc.DevicePatches(ctx, "dev-mac")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.Outdated != 1 || rep.Software[0].CatalogID != chrome.ID || len(rep.Remediations) != 0 {
		t.Fatalf("report = %+v", rep)
	}

	r, err := env.svc.CreateRemediation(ctx, core.CreateRemediationRequest{DeviceID: "dev-mac", CatalogID: chrome.ID})
	if err != nil {
		t.Fatal(err)
	}
	if r.Type != core.RemediationTypeInstallPkg || r.Status != core.RemediationStatusDraft || r.ExecutionMode != core.RemediationModeSimulation ||
		r.InstalledVersion != "127.0" || r.TargetVersion != "128.0" || r.SoftwareName != "Chrome" || r.CreatedBy != "user:u1" || !strings.HasPrefix(r.ID, "rem_") {
		t.Fatalf("remediation = %+v", r)
	}
	rep, _ = env.svc.DevicePatches(ctx, "dev-mac")
	if len(rep.Remediations) != 1 {
		t.Fatalf("remediations = %+v", rep.Remediations)
	}

	// Only outdated apps get a draft.
	cases := []struct {
		name string
		req  core.CreateRemediationRequest
		want error
	}{
		{"compliant", core.CreateRemediationRequest{DeviceID: "ext:sn:PC1", CatalogID: zoom.ID}, core.ErrInvalid},
		{"not installed", core.CreateRemediationRequest{DeviceID: "ext:sn:PC1", CatalogID: chrome.ID}, core.ErrInvalid},
		{"unknown device", core.CreateRemediationRequest{DeviceID: "nope", CatalogID: chrome.ID}, core.ErrNotFound},
		{"unknown catalog", core.CreateRemediationRequest{DeviceID: "dev-mac", CatalogID: "cat_nope"}, core.ErrNotFound},
		{"empty", core.CreateRemediationRequest{}, core.ErrInvalid},
	}
	for _, c := range cases {
		if _, err := env.svc.CreateRemediation(ctx, c.req); !errors.Is(err, c.want) {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
	all, _ := env.svc.ListRemediations(ctx, core.RemediationFilter{})
	if len(all) != 1 {
		t.Fatalf("remediations = %+v", all)
	}
	for _, rem := range all {
		if rem.ExecutionMode != core.RemediationModeSimulation {
			t.Fatalf("non-simulation remediation %+v", rem)
		}
	}
	if acts := env.audit.actions(); acts[len(acts)-1] != "remediation.drafted" {
		t.Fatalf("audit = %v", acts)
	}
}

func TestFindingsFilter(t *testing.T) {
	devices := []core.FleetDevice{
		{ID: "a", DeviceID: "ord-a", Hostname: "b-host", Platform: "macos", AppsSource: core.SourceAgent,
			Apps: []core.SourceApp{{Name: "Chrome", BundleID: "com.google.Chrome", Version: "1"}, {Name: "Other", Version: "1"}}},
		{ID: "b", Hostname: "a-host", Platform: "windows", AppsSource: core.SourceIntune,
			Apps: []core.SourceApp{{Name: "Zoom", Version: "1"}, {Name: "7-Zip", Version: "24"}}},
	}
	env := newEnv(t, time.Now(), devices, nil)
	ctx := context.Background()
	must(t, func() error {
		_, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "macos", Name: "Chrome", Identifier: "com.google.Chrome", ApprovedVersion: "2", Severity: "critical"})
		return err
	}())
	must(t, func() error {
		_, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "windows", Name: "Zoom", Identifier: "Zoom", ApprovedVersion: "2", Severity: "low"})
		return err
	}())
	must(t, func() error {
		_, err := env.svc.SaveCatalogEntry(ctx, core.CatalogInput{Platform: "windows", Name: "7-Zip", Identifier: "7-Zip", ApprovedVersion: "24"})
		return err
	}())
	cases := []struct {
		name string
		f    core.FindingFilter
		want []string // device/software
	}{
		{"default outdated, severity order", core.FindingFilter{}, []string{"a/Chrome", "b/Zoom"}},
		{"all", core.FindingFilter{Status: "all"}, []string{"a/Chrome", "b/7-Zip", "b/Zoom", "a/Other"}},
		{"compliant", core.FindingFilter{Status: "compliant"}, []string{"b/7-Zip"}},
		{"unmanaged", core.FindingFilter{Status: "unmanaged"}, []string{"a/Other"}},
		{"platform", core.FindingFilter{Platform: "windows"}, []string{"b/Zoom"}},
		{"severity", core.FindingFilter{Severity: "critical"}, []string{"a/Chrome"}},
		{"ordinode device id", core.FindingFilter{DeviceID: "ord-a", Status: "all"}, []string{"a/Chrome", "a/Other"}},
		{"page", core.FindingFilter{Status: "all", Page: core.Page{Limit: 1, Offset: 1}}, []string{"b/7-Zip"}},
		{"page past end", core.FindingFilter{Page: core.Page{Offset: 10}}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := env.svc.Findings(ctx, c.f)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, f := range got {
				names = append(names, f.DeviceID+"/"+f.SoftwareName)
			}
			if strings.Join(names, ",") != strings.Join(c.want, ",") {
				t.Fatalf("got %v, want %v", names, c.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// update-plans.test.mjs

var planNow = time.Date(2026, 11, 21, 18, 0, 0, 0, time.UTC)

func planDevice(id string, version *string, mod func(*core.FleetDevice)) core.FleetDevice {
	seen := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	d := core.FleetDevice{ID: id, Hostname: id, Platform: "windows", AppsSource: core.SourceIntune, LastCheckIn: &seen,
		User: core.SourceUser{Name: "user-" + id}}
	if version == nil {
		d.Apps = []core.SourceApp{{Name: "Notepad++", Version: "8.0"}}
	} else {
		d.Apps = []core.SourceApp{{Name: "Google Chrome", Version: *version}}
	}
	if mod != nil {
		mod(&d)
	}
	return d
}

func sp(s string) *string { return &s }

func chromePlan(t *testing.T, rings []core.PlanRing) core.UpdatePlan {
	t.Helper()
	p, err := SanitizeUpdatePlan(core.UpdatePlan{Name: "Chrome 143", App: `e/ Software f/ Name = "Google Chrome"`,
		TargetVersion: "143.0", Platform: "windows", Rings: rings})
	must(t, err)
	return p
}

func TestUpdatePlanFirstMatchingRing(t *testing.T) {
	withEngine(t, func(t *testing.T) {
		plan := chromePlan(t, []core.PlanRing{
			{Name: "Pilot", Devices: "e/ Device f/ Hostname starts_with pilot", Start: "2026-11-18", Deadline: "2026-11-20"},
			{Name: "Everyone", Start: "2026-11-21", Deadline: "2026-12-05"},
		})
		devices := []core.FleetDevice{
			planDevice("pilot-1", sp("143.0.7499.40"), nil), planDevice("pilot-2", sp("142.0.7444.10"), nil),
			planDevice("pc-1", sp("143.1.0"), nil), planDevice("pc-2", sp("141.0"), nil), planDevice("pc-3", nil, nil),
			planDevice("pc-4", sp("142.0"), func(d *core.FleetDevice) { d.AppsSource = ""; d.Apps = nil }),
			planDevice("mac-1", sp("130"), func(d *core.FleetDevice) { d.Platform = "macos" }),
		}
		res, err := EvaluateUpdatePlan(plan, devices, planNow, time.UTC)
		must(t, err)
		pilot, everyone := res.Rings[0], res.Rings[1]
		if pilot.Counts != (core.PlanCounts{Updated: 1, Pending: 1}) {
			t.Errorf("pilot counts = %+v", pilot.Counts)
		}
		if pilot.State != RingOverdue {
			t.Errorf("pilot state = %s, want overdue (past its deadline with devices left)", pilot.State)
		}
		if everyone.Counts != (core.PlanCounts{Updated: 1, Pending: 1, NoData: 1}) {
			t.Errorf("everyone counts = %+v (pc-3 has no Chrome; the Mac is outside the plan)", everyone.Counts)
		}
		if everyone.State != RingInProgress || everyone.DaysLeft == nil || *everyone.DaysLeft != 14 {
			t.Errorf("everyone state = %s days_left = %v", everyone.State, everyone.DaysLeft)
		}
		if res.Totals.PlanCounts != (core.PlanCounts{Updated: 2, Pending: 2, NoData: 1}) || res.Totals.Total != 4 || res.Totals.Pct == nil || *res.Totals.Pct != 50 {
			t.Errorf("totals = %+v pct=%v", res.Totals, res.Totals.Pct)
		}
		if res.State != PlanOverdue || res.CurrentRing != "Pilot" {
			t.Errorf("state = %s current = %s", res.State, res.CurrentRing)
		}
		var p2 *core.PlanMember
		for i := range pilot.Members {
			if pilot.Members[i].DeviceID == "pilot-2" {
				p2 = &pilot.Members[i]
			}
		}
		if p2 == nil || p2.Version != "142.0.7444.10" || p2.Status != MemberPending || p2.User != "user-pilot-2" || p2.LastSeen == nil {
			t.Errorf("pilot-2 = %+v", p2)
		}
		for _, m := range everyone.Members {
			if m.DeviceID == "pc-3" || m.DeviceID == "mac-1" {
				t.Errorf("%s must not be a member", m.DeviceID)
			}
			if m.DeviceID == "pc-4" && (m.Status != MemberNoData || m.Version != "") {
				t.Errorf("pc-4 = %+v", m)
			}
		}
	})
}

func TestUpdatePlanValidation(t *testing.T) {
	app := `e/ Software f/ Name = "x"`
	cases := []struct {
		name string
		in   core.UpdatePlan
		want string
	}{
		{"name", core.UpdatePlan{Name: "", App: app, TargetVersion: "1", Rings: []core.PlanRing{{}}}, "name"},
		{"which software", core.UpdatePlan{Name: "a", App: "e/ Software", TargetVersion: "1", Rings: []core.PlanRing{{}}}, "which software"},
		{"empty software", core.UpdatePlan{Name: "a", TargetVersion: "1", Rings: []core.PlanRing{{}}}, "which software"},
		{"version", core.UpdatePlan{Name: "a", App: app, TargetVersion: "latest", Rings: []core.PlanRing{{}}}, "version"},
		{"ring", core.UpdatePlan{Name: "a", App: app, TargetVersion: "1"}, "ring"},
		{"deadline", core.UpdatePlan{Name: "a", App: app, TargetVersion: "1", Rings: []core.PlanRing{{Name: "R", Start: "2026-12-01", Deadline: "2026-11-01"}}}, "before the start"},
		{"ring query", core.UpdatePlan{Name: "a", App: app, TargetVersion: "1", Rings: []core.PlanRing{{Name: "R", Devices: "e/ Device f/ Nope = 1"}}}, `Ring "R"`},
		{"unnamed ring query", core.UpdatePlan{Name: "a", App: app, TargetVersion: "1", Rings: []core.PlanRing{{Devices: "e/ Device f/ Nope = 1"}}}, `Ring "1"`},
		{"software query", core.UpdatePlan{Name: "a", App: "e/ Software f/ Nope = 1", TargetVersion: "1", Rings: []core.PlanRing{{}}}, "Software:"},
	}
	withEngine(t, func(t *testing.T) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				_, err := SanitizeUpdatePlan(c.in)
				testutil.SkipIfNotImplemented(t, err)
				if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("err = %v, want %q", err, c.want)
				}
			})
		}
	})
}

func TestSanitizeUpdatePlanDefaults(t *testing.T) {
	withEngine(t, func(t *testing.T) {
		rings := make([]core.PlanRing, 8)
		rings[1] = core.PlanRing{Name: "  Broad  ", Start: "tomorrow", Deadline: "2026-12-01"}
		p, err := SanitizeUpdatePlan(core.UpdatePlan{ID: "bogus", Name: strings.Repeat("p", 90), App: ` e/ Software f/ Name contains "Chrome" `,
			TargetVersion: "143", Platform: "linux", Status: "weird", Owner: "  ops ", Rings: rings})
		must(t, err)
		if len(p.Name) != 80 || p.Platform != "" || p.Status != core.PlanStatusActive || p.Owner != "ops" || len(p.Rings) != 6 {
			t.Fatalf("plan = %+v", p)
		}
		if !planIDRe.MatchString(p.ID) || len(p.ID) != len("plan_")+12 {
			t.Fatalf("id = %q", p.ID)
		}
		if p.Rings[0].Name != "Ring 1" || p.Rings[1].Name != "Broad" || p.Rings[1].Start != "" || p.Rings[1].Deadline != "2026-12-01" {
			t.Fatalf("rings = %+v", p.Rings)
		}
		p2, err := SanitizeUpdatePlan(core.UpdatePlan{ID: "plan_keepme", Name: "x", App: `e/ Software f/ Name = "x"`, TargetVersion: "1", Status: "paused", Rings: []core.PlanRing{{}}})
		must(t, err)
		if p2.ID != "plan_keepme" || p2.Status != core.PlanStatusPaused {
			t.Fatalf("plan = %+v", p2)
		}
	})
}

func TestRingAndPlanStates(t *testing.T) {
	engine = fakeEngine
	defer func() { engine = realEngine }()
	d := func(id, v string) core.FleetDevice { return planDevice(id, &v, nil) }
	cases := []struct {
		name      string
		status    string
		rings     []core.PlanRing
		devices   []core.FleetDevice
		ringState []string
		state     string
		current   string
	}{
		{"empty ring", "active", []core.PlanRing{{Name: "A"}}, nil, []string{RingEmpty}, PlanOnTrack, ""},
		{"done", "active", []core.PlanRing{{Name: "A", Deadline: "2026-11-01"}}, []core.FleetDevice{d("x", "143")}, []string{RingDone}, PlanComplete, ""},
		{"upcoming", "active", []core.PlanRing{{Name: "A", Start: "2026-11-25"}}, []core.FleetDevice{d("x", "1")}, []string{RingUpcoming}, PlanOnTrack, "A"},
		{"due today is not overdue", "active", []core.PlanRing{{Name: "A", Deadline: "2026-11-21"}}, []core.FleetDevice{d("x", "1")}, []string{RingInProgress}, PlanOnTrack, "A"},
		{"in progress beats upcoming", "active", []core.PlanRing{{Name: "Later", Devices: "e/ Device f/ Hostname = y", Start: "2026-12-01"}, {Name: "Now"}},
			[]core.FleetDevice{d("x", "1"), d("y", "1")}, []string{RingUpcoming, RingInProgress}, PlanOnTrack, "Now"},
		{"paused", "paused", []core.PlanRing{{Name: "A", Deadline: "2026-11-01"}}, []core.FleetDevice{d("x", "1")}, []string{RingOverdue}, core.PlanStatusPaused, "A"},
		{"draft", "draft", []core.PlanRing{{Name: "A"}}, nil, []string{RingEmpty}, core.PlanStatusDraft, ""},
		{"done status", "done", []core.PlanRing{{Name: "A"}}, []core.FleetDevice{d("x", "1")}, []string{RingInProgress}, core.PlanStatusDone, "A"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := SanitizeUpdatePlan(core.UpdatePlan{Name: "p", App: `e/ Software f/ Name = "Google Chrome"`, TargetVersion: "143", Status: c.status, Rings: c.rings})
			if err != nil {
				t.Fatal(err)
			}
			res, err := EvaluateUpdatePlan(p, c.devices, planNow, time.UTC)
			if err != nil {
				t.Fatal(err)
			}
			for i, want := range c.ringState {
				if res.Rings[i].State != want {
					t.Errorf("ring %d state = %s, want %s", i, res.Rings[i].State, want)
				}
			}
			if res.State != c.state || res.CurrentRing != c.current {
				t.Errorf("state = %s current = %q, want %s %q", res.State, res.CurrentRing, c.state, c.current)
			}
			if res.Rings[0].Total == 0 && res.Rings[0].Pct != nil {
				t.Errorf("pct of an empty ring = %v", *res.Rings[0].Pct)
			}
		})
	}
}

func TestDaysLeftAcrossDST(t *testing.T) {
	engine = fakeEngine
	defer func() { engine = realEngine }()
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	p, err := SanitizeUpdatePlan(core.UpdatePlan{Name: "p", App: `e/ Software f/ Name = "Google Chrome"`, TargetVersion: "143",
		Rings: []core.PlanRing{{Name: "A", Deadline: "2026-11-02"}}})
	if err != nil {
		t.Fatal(err)
	}
	v := "1"
	devices := []core.FleetDevice{planDevice("x", &v, nil)}
	cases := []struct {
		name string
		now  time.Time
		loc  *time.Location
		want int
	}{
		// DST ends in New York on 2026-11-01 at 02:00: Oct 31 -> Nov 2 is 49 hours but 2 days.
		{"over the DST change", time.Date(2026, 10, 31, 23, 30, 0, 0, ny), ny, 2},
		{"late evening local is still the local day", time.Date(2026, 11, 1, 23, 30, 0, 0, ny), ny, 1},
		{"same instant in UTC is the next day", time.Date(2026, 11, 1, 23, 30, 0, 0, ny), time.UTC, 0},
		{"past deadline", time.Date(2026, 11, 3, 0, 30, 0, 0, ny), ny, -1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := EvaluateUpdatePlan(p, devices, c.now, c.loc)
			if err != nil {
				t.Fatal(err)
			}
			if dl := res.Rings[0].DaysLeft; dl == nil || *dl != c.want {
				t.Fatalf("days_left = %v, want %d", dl, c.want)
			}
		})
	}
}

func TestUpdatePlansServiceHistoryAndDelete(t *testing.T) {
	withEngine(t, func(t *testing.T) {
		v := "142.0"
		devices := []core.FleetDevice{planDevice("pc-1", &v, nil), planDevice("pc-2", sp("999.1"), nil)}
		env := newEnv(t, planNow, devices, time.UTC)
		env.posture.snap.Apps = []core.AppSummary{{Name: "Google Chrome", Platform: "windows", Installs: 2, Behind: 1, TargetVersion: "999.1"}, {Name: "Zoom", Behind: 0}}
		ctx := context.Background()
		plan, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "Chrome", App: `e/ Software f/ Name contains "Chrome"`, TargetVersion: "999", Rings: []core.PlanRing{{Name: "Everyone"}}})
		must(t, err)
		if !strings.HasPrefix(plan.ID, "plan_") || !plan.CreatedAt.Equal(planNow) {
			t.Fatalf("plan = %+v", plan)
		}
		_, err = env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "chrome", App: `e/ Software f/ Name contains "Chrome"`, TargetVersion: "1", Rings: []core.PlanRing{{}}})
		if !errors.Is(err, core.ErrConflict) || !strings.Contains(err.Error(), "already exists") {
			t.Fatalf("duplicate name err = %v", err)
		}
		if _, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{ID: "plan_missing", Name: "x", App: `e/ Software f/ Name = "x"`, TargetVersion: "1", Rings: []core.PlanRing{{}}}); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("unknown id err = %v", err)
		}

		data, err := env.svc.UpdatePlans(ctx)
		must(t, err)
		if len(data.Plans) != 1 || len(data.Plans[0].History) != 1 || data.Plans[0].History[0] != (core.PlanHistoryPoint{Date: "2026-11-21", Updated: 1, Pending: 1}) {
			t.Fatalf("plans = %+v", data.Plans)
		}
		if data.Plans[0].Rings[0].Members != nil {
			t.Fatal("device lists only for the plan being opened")
		}
		if len(data.Suggestions) != 1 || data.Suggestions[0].Name != "Google Chrome" || data.Suggestions[0].Behind != 1 {
			t.Fatalf("suggestions = %+v", data.Suggestions)
		}
		puts := env.store.puts
		if _, err := env.svc.UpdatePlans(ctx); err != nil {
			t.Fatal(err)
		}
		if env.store.puts != puts {
			t.Fatal("unchanged point rewritten")
		}

		detail, err := env.svc.UpdatePlan(ctx, plan.ID, true)
		must(t, err)
		if len(detail.Rings[0].Members) != 2 || detail.Rings[0].Devices != "" {
			t.Fatalf("detail rings = %+v", detail.Rings)
		}

		// Next day, one more device updated: a second history point.
		env.clock.Advance(24 * time.Hour)
		env.posture.snap.Devices[0].Apps[0].Version = "999.0"
		data, _ = env.svc.UpdatePlans(ctx)
		h := data.Plans[0].History
		if len(h) != 2 || h[1] != (core.PlanHistoryPoint{Date: "2026-11-22", Updated: 2}) || data.Plans[0].State != PlanComplete {
			t.Fatalf("history = %+v state = %s", h, data.Plans[0].State)
		}

		// Editing keeps ID and CreatedAt.
		edited := *plan
		edited.TargetVersion = "1000"
		saved, err := env.svc.SaveUpdatePlan(ctx, edited)
		must(t, err)
		if saved.ID != plan.ID || !saved.CreatedAt.Equal(plan.CreatedAt) || saved.TargetVersion != "1000" {
			t.Fatalf("edited = %+v", saved)
		}

		prev, err := env.svc.PreviewUpdatePlan(ctx, core.UpdatePlan{Name: "Chrome", App: `e/ Software f/ Name contains "Chrome"`, TargetVersion: "1", Rings: []core.PlanRing{{}}})
		must(t, err)
		if prev.Totals.Updated != 2 || prev.Rings[0].Members != nil {
			t.Fatalf("preview = %+v", prev)
		}

		var buf bytes.Buffer
		must(t, env.svc.PlanMembersCSV(ctx, plan.ID, &buf))
		rows, err := csv.NewReader(&buf).ReadAll()
		if err != nil || len(rows) != 3 || strings.Join(rows[0], ",") != "device,user,ring,version,status,last_seen" || rows[1][2] != "Everyone" {
			t.Fatalf("csv = %v %v", rows, err)
		}

		must(t, env.svc.DeleteUpdatePlan(ctx, plan.ID))
		if pts, _ := env.store.ListMetricPoints(ctx, core.MetricSeriesPlanPrefix+plan.ID, ""); len(pts) != 0 {
			t.Fatalf("history kept after delete: %+v", pts)
		}
		data, _ = env.svc.UpdatePlans(ctx)
		if len(data.Plans) != 0 {
			t.Fatalf("plans after delete = %+v", data.Plans)
		}
		if err := env.svc.DeleteUpdatePlan(ctx, plan.ID); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("second delete = %v", err)
		}
		if got := strings.Join(env.audit.actions(), ","); got != "update_plan.saved,update_plan.saved,update_plan.deleted" {
			t.Fatalf("audit = %s", got)
		}
	})
}

func TestPlanHistoryKeeps120(t *testing.T) {
	engine = fakeEngine
	defer func() { engine = realEngine }()
	v := "1"
	env := newEnv(t, planNow, []core.FleetDevice{planDevice("pc", &v, nil)}, time.UTC)
	ctx := context.Background()
	plan, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "C", App: `e/ Software f/ Name = "Google Chrome"`, TargetVersion: "2", Rings: []core.PlanRing{{}}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 125; i++ {
		if _, err := env.svc.UpdatePlans(ctx); err != nil {
			t.Fatal(err)
		}
		env.clock.Advance(24 * time.Hour)
	}
	pts, _ := env.store.ListMetricPoints(ctx, core.MetricSeriesPlanPrefix+plan.ID, "")
	res, _ := env.svc.UpdatePlan(ctx, plan.ID, false)
	if len(pts) != 120 || len(res.History) != 120 {
		t.Fatalf("points = %d history = %d", len(pts), len(res.History))
	}
}

func TestPlanLimit(t *testing.T) {
	engine = fakeEngine
	defer func() { engine = realEngine }()
	env := newEnv(t, planNow, nil, time.UTC)
	ctx := context.Background()
	for i := 0; i < maxPlans; i++ {
		env.clock.Advance(time.Second)
		if _, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "p" + strings.Repeat("x", i), App: `e/ Software f/ Name = "a"`, TargetVersion: "1", Rings: []core.PlanRing{{}}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "one too many", App: `e/ Software f/ Name = "a"`, TargetVersion: "1", Rings: []core.PlanRing{{}}}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("51st plan err = %v", err)
	}
}

// ---------------------------------------------------------------------------
// Evidence

func TestNeutralizeCSVCell(t *testing.T) {
	cases := map[string]string{
		"=SUM(A1)": "'=SUM(A1)", "+1": "'+1", "-1": "'-1", "@cmd": "'@cmd", "\tx": "'\tx", "\rx": "'\rx",
		"": "", "plain": "plain", "1.0": "1.0", " =x": " =x",
	}
	for in, want := range cases {
		if got := NeutralizeCSVCell(in); got != want {
			t.Errorf("NeutralizeCSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPostureEvidence(t *testing.T) {
	seen := planNow.Add(-time.Hour)
	devices := []core.FleetDevice{
		{ID: "a", Hostname: "=cmd|' /C calc'!A0", Platform: "macos", RiskLevel: "high", LastCheckIn: &seen,
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {}, core.SourceMDM: {}},
			Issues:  []core.PostureIssue{{ID: "not_encrypted", Severity: "high", Title: "Disk not encrypted"}}},
		{ID: "b", Hostname: "ok", Platform: "windows", RiskLevel: "healthy"},
	}
	env := newEnv(t, planNow, devices, time.UTC)
	ctx := context.Background()
	rep, err := env.svc.Evidence(ctx, core.EvidenceRequest{Kind: "posture"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Kind != "posture" || rep.Organization != "Example Org" || len(rep.Rows) != 2 || rep.Summary["high"] != 1 || rep.Summary["healthy"] != 1 || rep.Summary["devices"] != 2 {
		t.Fatalf("report = %+v", rep)
	}
	if rep.Rows[0].Evidence != "sources: agent, mdm; high: Disk not encrypted" || rep.Rows[0].Status != "high" {
		t.Fatalf("row = %+v", rep.Rows[0])
	}
	var buf bytes.Buffer
	if err := env.svc.EvidenceCSV(ctx, core.EvidenceRequest{Kind: "posture"}, &buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("csv = %v %v", rows, err)
	}
	if rows[1][1] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("hostname cell not neutralised: %q", rows[1][1])
	}
	for _, req := range []core.EvidenceRequest{{Kind: "nope"}, {Kind: "update_plan"}} {
		if _, err := env.svc.Evidence(ctx, req); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: err = %v", req, err)
		}
	}
	if _, err := env.svc.Evidence(ctx, core.EvidenceRequest{Kind: "update_plan", PlanID: "plan_nope"}); !errors.Is(err, core.ErrNotFound) {
		t.Errorf("unknown plan err = %v", err)
	}
}

func TestUpdatePlanEvidence(t *testing.T) {
	withEngine(t, func(t *testing.T) {
		seen := planNow.Add(-time.Hour)
		devices := []core.FleetDevice{
			{ID: "dev-1", DeviceID: "dev-1", Hostname: "MAC-1", Platform: "macos", AppsSource: core.SourceAgent, LastCheckIn: &seen,
				Apps: []core.SourceApp{{Name: "Google Chrome", BundleID: "com.google.Chrome", Version: "143.0.1"}}},
			{ID: "ext:sn:X", Hostname: "-PC", Platform: "windows", AppsSource: core.SourceIntune,
				Apps: []core.SourceApp{{Name: "Google Chrome", Version: "141"}}},
		}
		env := newEnv(t, planNow.Add(-72*time.Hour), devices, time.UTC)
		ctx := context.Background()
		plan, err := env.svc.SaveUpdatePlan(ctx, core.UpdatePlan{Name: "Chrome", App: `e/ Software f/ Name = "Google Chrome"`, TargetVersion: "143",
			Rings: []core.PlanRing{{Name: "All"}}})
		must(t, err)
		env.clock.Set(planNow)
		app := func(v string) []core.InstalledApp {
			return []core.InstalledApp{{Name: "Google Chrome", Identifier: "com.google.Chrome", Version: v}}
		}
		env.store.snapshots["dev-1"] = []core.InventorySnapshot{
			{ID: "s0", DeviceID: "dev-1", Source: core.InventorySourceAgent, CollectedAt: planNow.Add(-100 * time.Hour), InstalledApps: app("140.0")}, // before the window
			{ID: "s1", DeviceID: "dev-1", Source: core.InventorySourceAgent, CollectedAt: planNow.Add(-48 * time.Hour), InstalledApps: app("142.0")},
			{ID: "s2", DeviceID: "dev-1", Source: core.CommandInstalledApplicationList, CollectedAt: planNow.Add(-47 * time.Hour), InstalledApps: app("120.0")}, // other source
			{ID: "s3", DeviceID: "dev-1", Source: core.InventorySourceAgent, CollectedAt: planNow.Add(-40 * time.Hour)},                                         // no apps
			{ID: "s4", DeviceID: "dev-1", Source: core.InventorySourceAgent, CollectedAt: planNow.Add(-1 * time.Hour), InstalledApps: app("143.0.1")},
		}
		env.store.actions = []core.NotificationAction{
			{ActionID: "a3", DeviceID: "dev-1", Action: "install_now", Mode: "simulation", ReceivedAt: planNow.Add(-2 * time.Hour)},
			{ActionID: "a2", DeviceID: "dev-1", Action: "defer", Mode: "simulation", ReceivedAt: planNow.Add(-30 * time.Hour)},
			{ActionID: "a1", DeviceID: "dev-1", Action: "dismiss", Mode: "simulation", ReceivedAt: planNow.Add(-200 * time.Hour)}, // before the window
		}
		delivered, acked := planNow.Add(-29*time.Hour), planNow.Add(-2*time.Hour)
		env.store.notifications = []core.AgentNotification{
			{ID: "n3", DeviceID: "dev-1", Status: "queued", CreatedAt: planNow.Add(-3 * time.Hour)},
			{ID: "n2", DeviceID: "dev-1", Status: "acknowledged", CreatedAt: planNow.Add(-30 * time.Hour), DeliveredAt: &delivered, AcknowledgedAt: &acked},
			{ID: "n1", DeviceID: "dev-1", Status: "delivered", CreatedAt: planNow.Add(-31 * time.Hour), DeliveredAt: &delivered},
			{ID: "n0", DeviceID: "dev-1", Status: "acknowledged", CreatedAt: planNow.Add(-200 * time.Hour), DeliveredAt: &delivered, AcknowledgedAt: &acked}, // before the window
			{ID: "nx", DeviceID: "other", Status: "queued", CreatedAt: planNow.Add(-3 * time.Hour)},                                                          // not a member
		}
		rep, err := env.svc.Evidence(ctx, core.EvidenceRequest{Kind: "update_plan", PlanID: plan.ID})
		must(t, err)
		if len(rep.Rows) != 2 || rep.Summary["updated"] != 1 || rep.Summary["pending"] != 1 || rep.Summary["devices"] != 2 {
			t.Fatalf("report = %+v", rep)
		}
		r := rep.Rows[0]
		if r.DeviceID != "dev-1" || r.Ring != "All" || r.BeforeVersion != "142.0" || r.AfterVersion != "143.0.1" || r.Status != MemberUpdated {
			t.Fatalf("row = %+v", r)
		}
		if !strings.Contains(r.Evidence, "notification actions (simulation): defer, install_now") || strings.Contains(r.Evidence, "dismiss") {
			t.Fatalf("evidence = %q", r.Evidence)
		}
		if !strings.Contains(r.Evidence, "notifications (simulation): 3 sent, 2 delivered, 1 acknowledged") {
			t.Fatalf("evidence = %q", r.Evidence)
		}
		if rep.Notifications["sent"] != 3 || rep.Notifications["delivered"] != 2 || rep.Notifications["acknowledged"] != 1 ||
			rep.Notifications["devices_acted"] != 1 || rep.Notifications["deferred"] != 1 || rep.Notifications["install_now"] != 1 {
			t.Fatalf("notifications = %+v", rep.Notifications)
		}
		if rep.Rows[1].BeforeVersion != "" || rep.Rows[1].AfterVersion != "141" || rep.Rows[1].Status != MemberPending {
			t.Fatalf("external row = %+v", rep.Rows[1])
		}
		var buf bytes.Buffer
		must(t, env.svc.EvidenceCSV(ctx, core.EvidenceRequest{Kind: "update_plan", PlanID: plan.ID}, &buf))
		rows, err := csv.NewReader(&buf).ReadAll()
		if err != nil || len(rows) != 3 || rows[2][1] != "'-PC" {
			t.Fatalf("csv = %v %v", rows, err)
		}
	})
}

func TestNewServiceRequiresDeps(t *testing.T) {
	if _, err := NewService(Config{}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	if _, err := NewService(Config{Store: newMemStore()}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestPlanValidation(t *testing.T) {
	_, err := SanitizeUpdatePlan(core.UpdatePlan{Name: ""})
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

// Review F2-3: calendar-invalid ring dates were accepted.
func TestSanitizeUpdatePlanRejectsInvalidDates(t *testing.T) {
	withEngine(t, func(t *testing.T) {
		for _, r := range []core.PlanRing{
			{Name: "R", Start: "2026-01-01", Deadline: "2026-02-31"},
			{Name: "R", Start: "2026-13-01"},
			{Name: "R", Deadline: "2026-00-10"},
		} {
			_, err := SanitizeUpdatePlan(core.UpdatePlan{Name: "x", App: `e/ App f/ Name = Chrome`, TargetVersion: "1", Rings: []core.PlanRing{r}})
			if !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), "not a valid date") {
				t.Errorf("%+v: err = %v", r, err)
			}
		}
		p, err := SanitizeUpdatePlan(core.UpdatePlan{Name: "x", App: `e/ App f/ Name = Chrome`, TargetVersion: "1",
			Rings: []core.PlanRing{{Name: "R", Start: "2028-02-29", Deadline: "2028-03-01"}}})
		if err != nil || p.Rings[0].Start != "2028-02-29" {
			t.Fatalf("leap day: %+v %v", p.Rings, err)
		}
	})
}

// Review F2-4: a ring whose start is in the future showed "done" when its
// devices were already up to date.
func TestFutureRingIsUpcomingEvenWhenUpdated(t *testing.T) {
	engine = fakeEngine
	defer func() { engine = realEngine }()
	v := "143"
	p, err := SanitizeUpdatePlan(core.UpdatePlan{Name: "p", App: `e/ Software f/ Name = "Google Chrome"`, TargetVersion: "143",
		Rings: []core.PlanRing{{Name: "A", Start: "2026-12-01"}}})
	if err != nil {
		t.Fatal(err)
	}
	res, err := EvaluateUpdatePlan(p, []core.FleetDevice{planDevice("x", &v, nil)}, planNow, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rings[0].State != RingUpcoming {
		t.Fatalf("state = %s, want upcoming", res.Rings[0].State)
	}
}

// A claim-joined agent (core.AgentJoinClaim) is listed in the evidence
// sources as unconfirmed, not as agent coverage (Echo review, #27).
func TestEvidenceSourceNamesUnconfirmedAgent(t *testing.T) {
	d := &core.FleetDevice{AgentJoin: core.AgentJoinClaim, Sources: map[core.SourceKind]core.SourcePresence{
		core.SourceJamf: {ID: "j1"}, core.SourceAgent: {ID: "a1", Unconfirmed: true}}}
	if got := sourceNames(d); got != "agent (unconfirmed), jamf" {
		t.Fatalf("claim: %q", got)
	}
	d.AgentJoin, d.Sources[core.SourceAgent] = core.AgentJoinTrusted, core.SourcePresence{ID: "a1"}
	if got := sourceNames(d); got != "agent, jamf" {
		t.Fatalf("trusted: %q", got)
	}
}
