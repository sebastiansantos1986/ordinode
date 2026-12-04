package compliance

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
)

type fakePosture struct {
	core.PostureService
	devices []core.FleetDevice
}

func (f fakePosture) Snapshot(context.Context, bool) (*core.PostureSnapshot, error) {
	return &core.PostureSnapshot{GeneratedAt: time.Unix(1764763200, 0), Devices: f.devices}, nil
}

func bp(b bool) *bool { return &b }

func TestBaselines(t *testing.T) {
	s, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	bs := s.Baselines()
	if len(bs) != 10 || bs[0].ID != "cis_lvl1" || bs[0].Title != "CIS Benchmark Level 1" {
		t.Fatalf("%+v", bs)
	}
	// Matches the published mSCP macOS 27 CIS Level 1 baseline (97 rules
	// with 1 supplemental).
	if bs[0].Rules["27"] != 96 || bs[0].Rules["26"] < 80 || bs[0].Rules["15"] < 80 {
		t.Fatalf("rule counts %+v", bs[0].Rules)
	}
}

func TestReport(t *testing.T) {
	failed := "os_gatekeeper_enable,system_settings_screensaver_timeout_enforce"
	devs := []core.FleetDevice{
		{ID: "a", Hostname: "mac-a", Platform: "macos", OS: core.SourceOS{Version: "26.2"}, ExtensionAttributes: []core.ExtensionAttribute{
			{Name: "Ordinode Compliance", Value: "ordinode-compliance v1 baseline=cis_lvl1 macos=26 checked_at=2026-12-03T10:00:00Z checked=80 failed=" + failed}}},
		{ID: "b", Hostname: "mac-b", Platform: "macos", OS: core.SourceOS{Version: "26.1"}, Encrypted: bp(false),
			Security: core.SourceSecurity{Gatekeeper: bp(true), SIP: bp(true)}},
		{ID: "c", Hostname: "mac-c", Platform: "macos", OS: core.SourceOS{Version: "15.7"}},
		{ID: "w", Platform: "windows", OS: core.SourceOS{Version: "10.0.26100.1"}},
	}
	s, _ := New(Config{Posture: fakePosture{devices: devs}})
	rep, err := s.Report(context.Background(), "cis_lvl1", "")
	if err != nil {
		t.Fatal(err)
	}
	if rep.MacOS != "26" || rep.Macs != 2 || rep.ScriptMacs != 1 || rep.MacsByVersion["15"] != 1 || rep.Profiles == 0 {
		t.Fatalf("report %+v", rep)
	}
	var gk, fv *core.ComplianceRule
	for i := range rep.Rules {
		switch rep.Rules[i].ID {
		case "os_gatekeeper_enable":
			gk = &rep.Rules[i]
		case "system_settings_filevault_enforce":
			fv = &rep.Rules[i]
		}
	}
	if gk == nil || gk.Fail != 1 || gk.Pass != 1 || gk.Enforcement != core.EnforceProfile || len(gk.CIS) == 0 {
		t.Fatalf("gatekeeper %+v", gk)
	}
	if fv == nil || fv.Fail != 1 || fv.Pass != 1 {
		// a: script (FileVault not in its failed list) -> pass; b: inventory -> fail
		t.Fatalf("filevault %+v", fv)
	}
	if rep.Devices[0].Hostname != "mac-b" || rep.Devices[0].Score == nil || rep.Devices[1].Source != "script" || rep.Devices[1].CheckedAt == nil {
		t.Fatalf("devices %+v", rep.Devices)
	}
	if rep.Score == nil || rep.RulesFailing < 2 {
		t.Fatalf("score %+v failing %d", rep.Score, rep.RulesFailing)
	}
	if _, err := s.Report(context.Background(), "nope", "26"); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("unknown baseline accepted")
	}
	if _, err := s.Report(context.Background(), "cis_lvl1", "12"); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("unsupported macOS accepted")
	}
}

func TestProfiles(t *testing.T) {
	s, _ := New(Config{Organization: "Acme"})
	data, name, err := s.Profiles("cis_lvl1", "26", nil)
	if err != nil || name != "ordinode-cis_lvl1-macos26-profiles.zip" {
		t.Fatal(err, name)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]map[string]any{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		if !strings.HasSuffix(f.Name, ".mobileconfig") {
			continue
		}
		var m map[string]any
		if err := plist.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		if m["PayloadType"] != "Configuration" || m["PayloadOrganization"] != "Acme" || len(m["PayloadContent"].([]any)) != 1 {
			t.Fatalf("%s: %+v", f.Name, m)
		}
		found[f.Name] = m["PayloadContent"].([]any)[0].(map[string]any)
	}
	if len(found) < 5 {
		t.Fatalf("only %d profiles", len(found))
	}
	sp := found["ordinode-cis_lvl1-macos26-com.apple.systempolicy.control.mobileconfig"]
	if sp == nil || sp["EnableAssessment"] != true {
		t.Fatalf("gatekeeper payload %+v", sp)
	}
	// ODV substitution keeps numbers numeric (CIS: 15-character passwords).
	if pw := found["ordinode-cis_lvl1-macos26-com.apple.mobiledevice.passwordpolicy.mobileconfig"]; pw != nil {
		if v, ok := pw["minLength"].(int64); !ok || v != 15 {
			t.Fatalf("minLength %#v", pw["minLength"])
		}
	}
	// Regenerating gives the same UUIDs (re-upload replaces).
	data2, _, _ := s.Profiles("cis_lvl1", "26", nil)
	z2, _ := zip.NewReader(bytes.NewReader(data2), int64(len(data2)))
	if len(z2.File) != len(zr.File) {
		t.Fatal("not deterministic")
	}
	// Selecting rules limits the profiles.
	one, _, err := s.Profiles("cis_lvl1", "26", []string{"os_gatekeeper_enable"})
	z3, _ := zip.NewReader(bytes.NewReader(one), int64(len(one)))
	if err != nil || len(z3.File) != 2 {
		t.Fatalf("selection: %v %d files", err, len(z3.File))
	}
}

func TestScript(t *testing.T) {
	s, _ := New(Config{})
	text, name, err := s.Script("cis_lvl1", "26", "check")
	if err != nil || name != "ordinode-compliance-cis_lvl1-macos26.sh" || !strings.Contains(text, "check os_gatekeeper_enable 'PASS'") ||
		!strings.Contains(text, "org.ordinode.compliance.plist") || strings.Contains(text, "$ODV") {
		t.Fatalf("%v %s\n%s", err, name, text[:min(800, len(text))])
	}
	ea, _, _ := s.Script("cis_lvl1", "26", "ea")
	if !strings.Contains(ea, "<result>ordinode-compliance v1 baseline=") {
		t.Fatal(ea)
	}
	if r := parseEA("ordinode-compliance v1 baseline=cis_lvl1 macos=26 checked_at=2026-12-03T10:00:00Z checked=80 failed=a,b"); r == nil || !r.failed["b"] || r.at == nil {
		t.Fatalf("%+v", r)
	}
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed; syntax not checked")
	}
	for _, sc := range []string{text, ea} {
		p := filepath.Join(t.TempDir(), "s.sh")
		os.WriteFile(p, []byte(sc), 0o600)
		if out, err := exec.Command(zsh, "-n", p).CombinedOutput(); err != nil {
			t.Fatalf("zsh -n: %v %s", err, out)
		}
	}
}

type fakeDeployer struct {
	calls  []string
	scoped map[string]string
	failEA bool
}

func (f *fakeDeployer) ComputerGroups(context.Context) ([]core.JamfGroup, error) {
	return []core.JamfGroup{{ID: "7", Name: "Test Macs", Smart: true}}, nil
}
func (f *fakeDeployer) UpsertScript(_ context.Context, name, contents, _ string) (string, bool, error) {
	f.calls = append(f.calls, "script")
	if !strings.Contains(contents, "check os_gatekeeper_enable") {
		return "", false, errors.New("bad script")
	}
	return "11", true, nil
}
func (f *fakeDeployer) UpsertExtensionAttribute(context.Context, string, string, string) (string, bool, error) {
	f.calls = append(f.calls, "ea")
	if f.failEA {
		return "", false, errors.New("Jamf refused")
	}
	return "12", false, nil
}
func (f *fakeDeployer) UpsertProfile(_ context.Context, name, _ string, data []byte, group string) (string, bool, error) {
	f.calls = append(f.calls, "profile")
	var m map[string]any
	if err := plist.Unmarshal(data, &m); err != nil {
		return "", false, err
	}
	f.scoped[name] = group
	return "20", true, nil
}
func (f *fakeDeployer) UpsertPolicy(_ context.Context, _, scriptID, group string) (string, bool, error) {
	f.calls = append(f.calls, "policy:"+scriptID+":"+group)
	return "30", true, nil
}
func (f *fakeDeployer) ConsoleURL() string { return "https://jamf.example" }

type recAudit struct{ events []core.AuditEvent }

func (a *recAudit) Record(_ context.Context, e core.AuditEvent) error {
	a.events = append(a.events, e)
	return nil
}
func (a *recAudit) List(context.Context, core.AuditFilter) ([]core.AuditEvent, error) {
	return nil, nil
}

func TestSetupJamf(t *testing.T) {
	ctx := context.Background()
	off, _ := New(Config{})
	if _, err := off.SetupJamf(ctx, core.ComplianceSetupRequest{}); !errors.Is(err, core.ErrNotImplemented) {
		t.Fatal("setup without a deployer must be off")
	}
	f := &fakeDeployer{scoped: map[string]string{}}
	au := &recAudit{}
	s, _ := New(Config{Deployer: f, Audit: au})
	if _, err := s.SetupJamf(ctx, core.ComplianceSetupRequest{Baseline: "cis_lvl1", MacOS: "26", Check: true}); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("the check needs a group")
	}
	res, err := s.SetupJamf(ctx, core.ComplianceSetupRequest{Baseline: "cis_lvl1", MacOS: "26", GroupID: "7", Check: true, Profiles: true})
	if err != nil || res.Failed != 0 {
		t.Fatal(err, res)
	}
	if f.calls[0] != "script" || f.calls[1] != "ea" || f.calls[2] != "policy:11:7" || len(res.Items) < 8 {
		t.Fatalf("calls %v", f.calls)
	}
	for name, g := range f.scoped {
		if g != "" {
			t.Fatalf("profile %q scoped to %q; profiles are unscoped unless asked", name, g)
		}
	}
	if res.Items[0].URL != "https://jamf.example/view/settings/computer-management/scripts/11" || res.Items[1].Action != "updated" {
		t.Fatalf("items %+v", res.Items[:2])
	}
	if len(au.events) != 1 || au.events[0].Action != "compliance.jamf_setup" {
		t.Fatalf("audit %+v", au.events)
	}
	// Scoped profiles for one rule; a failure is reported, the rest continues.
	f.calls, f.failEA = nil, true
	res, err = s.SetupJamf(ctx, core.ComplianceSetupRequest{Baseline: "cis_lvl1", MacOS: "26", GroupID: "7", Check: true, Profiles: true, ScopeProfiles: true, Rules: []string{"os_gatekeeper_enable"}})
	if err != nil || res.Failed != 1 || res.Items[1].Action != "failed" || res.Items[2].Kind != "policy" || res.Items[2].Action == "failed" {
		t.Fatalf("%v %+v", err, res)
	}
	if g := f.scoped["Ordinode · CIS Benchmark Level 1 · macOS 26 · com.apple.systempolicy.control"]; g != "7" {
		t.Fatalf("scoped %v", f.scoped)
	}
}

type fakeIntune struct {
	created  []string
	policies int
}

func (f *fakeIntune) BaselineTemplates(context.Context) ([]core.WindowsBaselineTemplate, error) {
	return []core.WindowsBaselineTemplate{{ID: "t_4", Name: "Security Baseline for Windows 10 and later", Version: "24H2", Settings: 310}}, nil
}
func (f *fakeIntune) BaselinePolicies(context.Context) ([]core.WindowsBaselinePolicy, error) {
	f.policies++
	return []core.WindowsBaselinePolicy{{ID: "p", Name: "Win", Status: &core.PolicyStatusCounts{Succeeded: 5, Error: 1}}}, nil
}
func (f *fakeIntune) PolicyDevices(context.Context, string) ([]core.PolicyDeviceState, error) {
	return []core.PolicyDeviceState{{DeviceName: "PC-1", Status: "Error"}}, nil
}
func (f *fakeIntune) CreateBaseline(_ context.Context, tid, name, _ string) (string, int, int, bool, error) {
	f.created = append(f.created, tid+"|"+name)
	return "new", 300, 10, true, nil
}

func TestWindowsBaselines(t *testing.T) {
	ctx := context.Background()
	f := &fakeIntune{}
	au := &recAudit{}
	devs := []core.FleetDevice{{ID: "w1", Platform: "windows"}, {ID: "w2", Platform: "windows"}, {ID: "m", Platform: "macos"}}
	ro, _ := New(Config{Intune: f, Posture: fakePosture{devices: devs}})
	rep, err := ro.Windows(ctx, false)
	if err != nil || rep.PCs != 2 || len(rep.Templates) != 1 || rep.Policies[0].Status.Error != 1 || rep.CanCreate {
		t.Fatalf("%v %+v", err, rep)
	}
	if _, err := ro.Windows(ctx, false); err != nil || f.policies != 1 {
		t.Fatal("second call within 10 minutes uses the cache")
	}
	if _, err := ro.Windows(ctx, true); err != nil || f.policies != 2 {
		t.Fatal("refresh bypasses the cache")
	}
	if _, err := ro.CreateWindowsBaseline(ctx, "t_4"); !errors.Is(err, core.ErrNotImplemented) {
		t.Fatal("creating needs MDM_INTUNE_WRITE")
	}
	rw, _ := New(Config{Intune: f, IntuneWrite: true, Audit: au})
	if _, err := rw.CreateWindowsBaseline(ctx, "nope"); !errors.Is(err, core.ErrInvalid) {
		t.Fatal("unknown template")
	}
	res, err := rw.CreateWindowsBaseline(ctx, "t_4")
	if err != nil || res.Name != "Ordinode · Security Baseline for Windows 10 and later 24H2" || res.Settings != 300 || res.Skipped != 10 || !strings.Contains(res.URL, "/new") {
		t.Fatalf("%v %+v", err, res)
	}
	if len(au.events) != 1 || au.events[0].Action != "compliance.windows_baseline_created" {
		t.Fatalf("audit %+v", au.events)
	}
	if _, err := (&Service{cfg: Config{}}).Windows(ctx, false); !errors.Is(err, core.ErrNotImplemented) {
		t.Fatal("no Intune")
	}
}
