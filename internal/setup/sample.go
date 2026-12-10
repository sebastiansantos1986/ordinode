package setup

import (
	"fmt"
	"strings"
	"time"
)

// TEMPORARY sample data. Nothing reads Jamf policies or Intune Win32 apps
// for Setup yet and no device runs a workflow, so the source library and
// the device progress list are fictional (Acme Corp), flagged sample.

// LibrarySource is one thing a step can install or run.
type LibrarySource struct {
	Kind      string `json:"kind"` // jamf_policy | intune_app | package | script | profile | ordinode | builtin
	Ref       string `json:"ref"`
	Name      string `json:"name"`
	Platform  string `json:"platform,omitempty"` // "" = both
	Signed    bool   `json:"signed"`
	Developer string `json:"developer,omitempty"`
	EstMin    int    `json:"est_min"`
	Note      string `json:"note,omitempty"`
}

// SampleSources is the fictional source library.
func SampleSources() []LibrarySource {
	return []LibrarySource{
		{Kind: "jamf_policy", Ref: "install-teams", Name: "Microsoft Teams", Platform: "macos", Signed: true, Developer: "Microsoft Corporation (UBF8T346G9)", EstMin: 2},
		{Kind: "jamf_policy", Ref: "install-m365", Name: "Outlook and OneDrive", Platform: "macos", Signed: true, Developer: "Microsoft Corporation (UBF8T346G9)", EstMin: 4},
		{Kind: "jamf_policy", Ref: "install-adobe-cc", Name: "Adobe Creative Cloud", Platform: "macos", Signed: true, Developer: "Adobe Inc. (JQ525L2MZD)", EstMin: 9},
		{Kind: "jamf_policy", Ref: "printers-f3", Name: "Printers for Floor 3", Platform: "macos", Signed: true, EstMin: 1},
		{Kind: "jamf_policy", Ref: "install-chrome", Name: "Google Chrome", Platform: "macos", Signed: true, Developer: "Google LLC (EQHXZ8M8AV)", EstMin: 2},
		{Kind: "jamf_policy", Ref: "install-slack", Name: "Slack", Platform: "macos", Signed: true, Developer: "Slack Technologies (BQR82RBBHL)", EstMin: 2},
		{Kind: "jamf_policy", Ref: "install-zoom", Name: "Zoom Workplace", Platform: "macos", Signed: true, Developer: "Zoom Video Communications (BJ4HAAB9B3)", EstMin: 2},
		{Kind: "jamf_policy", Ref: "install-figma", Name: "Figma", Platform: "macos", Signed: true, Developer: "Figma, Inc. (T8RA8NE3B7)", EstMin: 2},
		{Kind: "profile", Ref: "baseline-mac", Name: "Profile set: Baseline Mac", Platform: "macos", Signed: true, EstMin: 1},
		{Kind: "profile", Ref: "corp-wifi-vpn", Name: "Profile: Corp Wi-Fi + VPN", Platform: "macos", Signed: true, EstMin: 1},
		{Kind: "package", Ref: "CompanyPortal-5.2404.pkg", Name: "Company Portal 5.2404", Platform: "macos", Signed: true, Developer: "Microsoft Corporation (UBF8T346G9)", EstMin: 2},
		{Kind: "package", Ref: "AcmeVPN-5.2.pkg", Name: "Acme VPN 5.2", Platform: "macos", Signed: true, Developer: "Acme Corp (A1B2C3D4E5)", EstMin: 1},
		{Kind: "package", Ref: "LegacyPlotter.pkg", Name: "Legacy Plotter driver", Platform: "macos", Signed: false, EstMin: 1, Note: "Not signed"},
		{Kind: "script", Ref: "set-dock.sh", Name: "Set the Dock", Platform: "macos", Signed: true, Developer: "Acme Corp (A1B2C3D4E5)", EstMin: 1},
		{Kind: "script", Ref: "rename-mac.sh", Name: "Name the Mac after its serial", Platform: "macos", Signed: true, Developer: "Acme Corp (A1B2C3D4E5)", EstMin: 1},
		{Kind: "script", Ref: "cleanup.sh", Name: "Clean up old installers", Platform: "macos", Signed: false, EstMin: 1, Note: "Not signed"},

		{Kind: "intune_app", Ref: "m365-apps", Name: "Microsoft 365 Apps", Platform: "windows", Signed: true, Developer: "Microsoft Corporation", EstMin: 5},
		{Kind: "intune_app", Ref: "marketing-tools", Name: "Marketing tools (4 apps)", Platform: "windows", Signed: true, Developer: "Several publishers", EstMin: 8},
		{Kind: "intune_app", Ref: "teams", Name: "Microsoft Teams", Platform: "windows", Signed: true, Developer: "Microsoft Corporation", EstMin: 2},
		{Kind: "intune_app", Ref: "chrome-enterprise", Name: "Google Chrome Enterprise", Platform: "windows", Signed: true, Developer: "Google LLC", EstMin: 2},
		{Kind: "intune_app", Ref: "zoom", Name: "Zoom Workplace", Platform: "windows", Signed: true, Developer: "Zoom Video Communications", EstMin: 2},
		{Kind: "intune_app", Ref: "adobe-cc", Name: "Adobe Creative Cloud", Platform: "windows", Signed: true, Developer: "Adobe Inc.", EstMin: 9},
		{Kind: "profile", Ref: "baseline-windows", Name: "Intune: Baseline Windows", Platform: "windows", Signed: true, EstMin: 1},
		{Kind: "profile", Ref: "bitlocker", Name: "Intune: Disk encryption", Platform: "windows", Signed: true, EstMin: 2},
		{Kind: "profile", Ref: "vpn-certs", Name: "Intune: VPN profile", Platform: "windows", Signed: true, EstMin: 1},
		{Kind: "script", Ref: "Add-Printers.ps1", Name: "Add the Floor 3 printers", Platform: "windows", Signed: true, Developer: "Acme Corp code signing", EstMin: 1},
		{Kind: "script", Ref: "Set-Wallpaper.ps1", Name: "Set the wallpaper", Platform: "windows", Signed: false, EstMin: 1, Note: "Not signed"},
		{Kind: "package", Ref: "AcmeVPN-5.2.msi", Name: "Acme VPN 5.2", Platform: "windows", Signed: true, Developer: "Acme Corp code signing", EstMin: 1},
	}
}

func ip(n int) *int { return &n }

func step(id, typ, label, detail, kind, ref string, est int, timeout *int, conds ...Condition) Step {
	return Step{ID: id, Type: typ, Label: label, Detail: detail, Source: Source{Kind: kind, Ref: ref}, EstMin: est,
		TimeoutMin: timeout, ShowUser: true, Conditions: conds}
}

// SampleWorkflows are the workflows a new server starts with (the approved
// mockup's "Marketing · new hire" and three more for the list).
func SampleWorkflows(now time.Time) []*Workflow {
	now = now.UTC()
	t := func(h float64) time.Time {
		return now.Add(-time.Duration(h * float64(time.Hour))).Truncate(time.Minute)
	}
	silicon := Condition{Field: "chip", Op: "is", Value: "apple_silicon"}
	mkt := &Workflow{ID: "wf_marketing", Name: "Marketing · new hire", Status: "draft", Version: 7, NewEnrollmentOnly: true,
		Scope: []Condition{{Field: "department", Op: "is", Value: "Marketing"}},
		MacOS: &Plan{Scope: []Condition{{Field: "os_min", Op: "at_least", Value: "15.0"}},
			Essentials: []Step{
				step("s_m1", "app", "Security settings", "Profile set: Baseline Mac", "profile", "baseline-mac", 1, ip(10)),
				step("s_m2", "app", "Wi-Fi and VPN", "Profile: Corp Wi-Fi + VPN", "profile", "corp-wifi-vpn", 1, ip(10)),
				{ID: "s_m3", Type: "os_update", Label: "Update macOS (PUSH)", Detail: "Minimum 26.2 · restart once", Source: Source{Kind: "builtin", Ref: "push"}, EstMin: 6, TimeoutMin: ip(45), ShowUser: true, Params: map[string]string{"min_version": "26.2"}},
				step("s_m4", "app", "Microsoft Teams", "Jamf policy: install-teams", "jamf_policy", "install-teams", 2, ip(15)),
				step("s_m5", "app", "Outlook and OneDrive", "Jamf policy: install-m365", "jamf_policy", "install-m365", 4, ip(20)),
			},
			Background: []Step{
				step("s_m6", "app", "Adobe Creative Cloud", "Jamf policy: install-adobe-cc", "jamf_policy", "install-adobe-cc", 9, ip(40), silicon),
				step("s_m7", "app", "Printers for Floor 3", "Jamf policy: printers-f3", "jamf_policy", "printers-f3", 1, nil),
				{ID: "s_m8", Type: "security_check", Label: "Security check (Ordinode)", Detail: "Vulnerability scan after setup", Source: Source{Kind: "ordinode", Ref: "scan"}, EstMin: 1, TimeoutMin: ip(10)},
			}},
		Windows: &Plan{Scope: []Condition{{Field: "os_min", Op: "at_least", Value: "Windows 11 24H2"}},
			Essentials: []Step{
				step("s_w1", "app", "Security policies", "Intune: Baseline Windows", "profile", "baseline-windows", 1, ip(10)),
				step("s_w2", "app", "BitLocker encryption", "Intune: Disk encryption", "profile", "bitlocker", 2, ip(15)),
				{ID: "s_w3", Type: "os_update", Label: "Update Windows (PushWin)", Detail: "Latest 26H2 security update", Source: Source{Kind: "builtin", Ref: "pushwin"}, EstMin: 7, TimeoutMin: ip(60), ShowUser: true, Params: map[string]string{"min_version": "26H2"}},
				step("s_w4", "app", "Microsoft 365 Apps", "Intune Win32 app: M365", "intune_app", "m365-apps", 5, ip(30)),
				step("s_w5", "app", "VPN and certificates", "Intune: VPN profile", "profile", "vpn-certs", 1, ip(10)),
			},
			Background: []Step{
				step("s_w6", "app", "Marketing tools", "Intune Win32 apps · 4 items", "intune_app", "marketing-tools", 8, ip(40)),
				step("s_w7", "script", "Printers for Floor 3", "Script: Add-Printers.ps1 (signed)", "script", "Add-Printers.ps1", 1, ip(5)),
				{ID: "s_w8", Type: "security_check", Label: "Security check (Ordinode)", Detail: "Vulnerability scan after setup", Source: Source{Kind: "ordinode", Ref: "scan"}, EstMin: 1, TimeoutMin: ip(10)},
			}},
		CreatedAt: t(24 * 30), UpdatedAt: t(0.4), UpdatedBy: "user:maria.lopez", Sample: true}

	eng := &Workflow{ID: "wf_engineering", Name: "Engineering · MacBook Pro", Status: "live", Version: 12, NewEnrollmentOnly: true,
		Scope: []Condition{{Field: "department", Op: "is", Value: "Engineering"}},
		MacOS: &Plan{Scope: []Condition{silicon, {Field: "os_min", Op: "at_least", Value: "15.0"}},
			Essentials: []Step{
				step("s_e1", "app", "Security settings", "Profile set: Baseline Mac", "profile", "baseline-mac", 1, ip(10)),
				step("s_e2", "app", "Wi-Fi and VPN", "Profile: Corp Wi-Fi + VPN", "profile", "corp-wifi-vpn", 1, ip(10)),
				{ID: "s_e3", Type: "os_update", Label: "Update macOS (PUSH)", Detail: "Minimum 26.2", Source: Source{Kind: "builtin", Ref: "push"}, EstMin: 6, TimeoutMin: ip(45), ShowUser: true, Params: map[string]string{"min_version": "26.2"}},
				step("s_e4", "app", "Google Chrome", "Jamf policy: install-chrome", "jamf_policy", "install-chrome", 2, ip(15)),
				step("s_e5", "app", "Slack", "Jamf policy: install-slack", "jamf_policy", "install-slack", 2, ip(15)),
			},
			Background: []Step{
				step("s_e6", "script", "Set the Dock", "Script: set-dock.sh (signed)", "script", "set-dock.sh", 1, ip(5)),
				{ID: "s_e7", Type: "security_check", Label: "Security check (Ordinode)", Detail: "Vulnerability scan after setup", Source: Source{Kind: "ordinode", Ref: "scan"}, EstMin: 1, TimeoutMin: ip(10)},
			}},
		CreatedAt: t(24 * 90), UpdatedAt: t(26), UpdatedBy: "user:sam.okafor", Sample: true}
	eng.PublishedAt = &eng.UpdatedAt

	sales := &Workflow{ID: "wf_sales", Name: "Sales · Windows laptop", Status: "pilot", Version: 3,
		Scope: []Condition{{Field: "department", Op: "is", Value: "Sales"}, {Field: "model", Op: "is", Value: "Lenovo ThinkPad T14"}},
		Windows: &Plan{Scope: []Condition{{Field: "os_min", Op: "at_least", Value: "Windows 11 24H2"}},
			Essentials: []Step{
				step("s_s1", "app", "Security policies", "Intune: Baseline Windows", "profile", "baseline-windows", 1, ip(10)),
				step("s_s2", "app", "BitLocker encryption", "Intune: Disk encryption", "profile", "bitlocker", 2, ip(15)),
				step("s_s3", "app", "Microsoft 365 Apps", "Intune Win32 app: M365", "intune_app", "m365-apps", 5, ip(30)),
			},
			Background: []Step{
				step("s_s4", "app", "Zoom Workplace", "Intune Win32 app: Zoom", "intune_app", "zoom", 2, ip(15)),
				{ID: "s_s5", Type: "restart", Label: "Restart", Detail: "Once, at the end", Source: Source{Kind: "builtin", Ref: "restart"}, EstMin: 2, ShowUser: true},
			}},
		CreatedAt: t(24 * 12), UpdatedAt: t(52), UpdatedBy: "user:maria.lopez", Sample: true}
	sales.PublishedAt = &sales.UpdatedAt

	shared := &Workflow{ID: "wf_shared", Name: "Shared iMac · front desk", Status: "draft", Version: 1,
		Scope: []Condition{{Field: "group", Op: "is", Value: "Front desk"}},
		MacOS: &Plan{Essentials: []Step{
			step("s_f1", "app", "Security settings", "Profile set: Baseline Mac", "profile", "baseline-mac", 1, ip(10)),
			step("s_f2", "app", "Zoom Workplace", "Jamf policy: install-zoom", "jamf_policy", "install-zoom", 2, nil),
		}, Background: []Step{}},
		CreatedAt: t(5), UpdatedAt: t(4.5), UpdatedBy: "user:sam.okafor", Sample: true}
	return []*Workflow{mkt, eng, sales, shared}
}

// DeviceProgress is one new device going through Setup (sample).
type DeviceProgress struct {
	ID         string    `json:"id"`
	Device     string    `json:"device"`
	Serial     string    `json:"serial"`
	Model      string    `json:"model"`
	Platform   string    `json:"platform"`
	User       string    `json:"user"`
	WorkflowID string    `json:"workflow_id"`
	Workflow   string    `json:"workflow"`
	Version    int       `json:"version"`
	Step       int       `json:"step"`  // 1-based, the current step
	Steps      int       `json:"steps"` // Essentials + Background
	StepLabel  string    `json:"step_label"`
	Phase      string    `json:"phase"` // essentials | background | done
	ETAMin     int       `json:"eta_min"`
	Status     string    `json:"status"` // running | waiting_user | failed | done
	Failures   []string  `json:"failures"`
	StartedAt  time.Time `json:"started_at"`
	Sample     bool      `json:"sample"`
}

// SampleDevices builds the fictional progress list from the pilot and live
// workflows that exist (drafts run nowhere), so names and step counts match.
func SampleDevices(wfs []*Workflow, now time.Time) []DeviceProgress {
	now = now.UTC()
	type row struct {
		name, serial, model, user, status, fail string
		pos                                     float64 // 0..1 through the steps
		started                                 float64 // minutes ago
	}
	macs := []row{
		{"ACME-MB-0301", "C02FV3K1Q6L4", "MacBook Air (M3, 2024)", "lena.fischer@acme.example", "running", "", 0.5, 7},
		{"ACME-MB-0302", "C02FV3K2Q6L4", "MacBook Pro (M4, 2024)", "omar.haddad@acme.example", "running", "", 0.82, 21},
		{"ACME-MB-0303", "C02FV3K3Q6L4", "MacBook Air (M3, 2024)", "grace.park@acme.example", "failed", "%s: download failed 4 times (network)", 0.6, 34},
		{"ACME-MB-0304", "C02FV3K4Q6L4", "MacBook Pro (Intel, 2020)", "ivan.petrov@acme.example", "done", "", 1, 58},
		{"ACME-MB-0305", "C02FV3K5Q6L4", "MacBook Air (M2, 2023)", "zoe.turner@acme.example", "running", "", 0.12, 2},
		{"ACME-MB-0306", "C02FV3K6Q6L4", "MacBook Pro (M4, 2024)", "kai.tanaka@acme.example", "waiting_user", "", 0.38, 15},
	}
	pcs := []row{
		{"ACME-LT-0410", "PF4X2K10", "Lenovo ThinkPad T14", "leah.cohen@acme.example", "running", "", 0.3, 9},
		{"ACME-LT-0411", "PF4X2K11", "Lenovo ThinkPad T14", "lucas.silva@acme.example", "running", "", 0.7, 26},
		{"ACME-LT-0412", "PF4X2K12", "Dell Latitude 7450", "nora.lindqvist@acme.example", "failed", "%s: timed out after %d min", 0.4, 71},
		{"ACME-LT-0413", "PF4X2K13", "Lenovo ThinkPad T14", "ethan.moreau@acme.example", "done", "", 1, 44},
	}
	pick := func(platform string) []*Workflow {
		var out []*Workflow
		for _, w := range wfs {
			if w.Status == "draft" {
				continue
			}
			if (platform == "macos" && w.MacOS != nil) || (platform == "windows" && w.Windows != nil) {
				out = append(out, w)
			}
		}
		return out
	}
	var out []DeviceProgress
	for _, set := range []struct {
		platform string
		rows     []row
	}{{"macos", macs}, {"windows", pcs}} {
		ws := pick(set.platform)
		if len(ws) == 0 {
			continue
		}
		for i, r := range set.rows {
			w := ws[i%len(ws)]
			p := w.MacOS
			if set.platform == "windows" {
				p = w.Windows
			}
			steps := append(append([]Step{}, p.Essentials...), p.Background...)
			if len(steps) == 0 {
				continue
			}
			n := len(steps)
			cur := int(r.pos*float64(n)) + 1
			if cur > n {
				cur = n
			}
			eta := 0
			for _, s := range steps[cur-1:] {
				eta += s.EstMin
			}
			phase := "essentials"
			if cur > len(p.Essentials) {
				phase = "background"
			}
			d := DeviceProgress{ID: fmt.Sprintf("dev_%s", r.serial), Device: r.name, Serial: r.serial, Model: r.model, Platform: set.platform,
				User: r.user, WorkflowID: w.ID, Workflow: w.Name, Version: w.Version, Step: cur, Steps: n, StepLabel: steps[cur-1].Label,
				Phase: phase, ETAMin: eta, Status: r.status, Failures: []string{}, StartedAt: now.Add(-time.Duration(r.started * float64(time.Minute))).Truncate(time.Second), Sample: true}
			switch r.status {
			case "done":
				d.Step, d.ETAMin, d.Phase, d.StepLabel = n, 0, "done", "Finished"
			case "failed":
				cs := steps[cur-1]
				msg := fmt.Sprintf(r.fail, cs.Label)
				if strings.Contains(r.fail, "%d") {
					t := 15
					if cs.TimeoutMin != nil {
						t = *cs.TimeoutMin
					}
					msg = fmt.Sprintf(r.fail, cs.Label, t)
				}
				d.Failures = []string{msg}
			}
			out = append(out, d)
		}
	}
	return out
}
