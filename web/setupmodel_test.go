package web

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/setup"
)

// setupHarness runs body under node with M = window.OrdinodeSetupModel and
// INPUT = input; body prints JSON with console.log.
func setupHarness(t *testing.T, body string, input, out any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := fs.ReadFile(FS(), "setupmodel.js")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "setupmodel.js")
	if err := os.WriteFile(p, src, 0o600); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(input)
	script := "global.window = {};\nrequire(" + strconvQuote(p) + ");\n" +
		"var M = window.OrdinodeSetupModel;\n" +
		"var INPUT = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n" + body
	cmd := exec.Command(node, "-e", script)
	cmd.Stdin = bytes.NewReader(in)
	b, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("node: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("node: %v", err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("output %s: %v", b, err)
	}
}

// The console's secret detector and the server's agree.
func TestSetupSecretDetectorsAgree(t *testing.T) {
	vectors := []string{
		"Jamf policy: install-teams", "Minimum 26.2 · restart once", "Department = Marketing", "Script: Add-Printers.ps1 (signed)",
		"com.microsoft.teams2", "Intune Win32 apps · 4 items", "/Applications/Microsoft Teams.app", "C:\\Program Files\\Acme\\agent.exe",
		"password=Winter2026!", "LAPS_Password: hunter22", "msiexec /i x.msi --token abcd1234efgh", "AKIAIOSFODNN7EXAMPLE",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz12", "https://admin:s3cret@files.acme.example/pkg",
		"key 9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddcc", "-----BEGIN RSA PRIVATE KEY-----", "xoxb-1234567890-abcdefghij",
		"https://acme.blob.core.windows.net/pkg/x.pkg?sv=2024&sig=abcdefghijklmnopqrstuvwxyz0123", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc",
		"recovery_key = ABCD-EFGH-IJKL", "pin_code: 123456", "Printers for Floor 3",
	}
	var got []string
	setupHarness(t, `console.log(JSON.stringify(INPUT.map(function (s) { return M.looksSecret(s); })));`, vectors, &got)
	for i, v := range vectors {
		if want := setup.LooksSecret(v); got[i] != want {
			t.Errorf("%q: console %q, server %q", v, got[i], want)
		}
	}
	for _, v := range []string{"password=Winter2026!", "AKIAIOSFODNN7EXAMPLE"} {
		if setup.LooksSecret(v) == "" {
			t.Errorf("%q not detected", v)
		}
	}
}

type finding struct {
	Level, Code, Platform string
	StepID                string `json:"step_id"`
}

func findingKeys(fs []finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Level+" "+f.Code+" "+f.Platform+" "+f.StepID)
	}
	sort.Strings(out)
	return out
}

// The console's Checks list equals the server's (which blocks publishing)
// for the sample workflows, also after breaking a few things.
func TestSetupChecksAgree(t *testing.T) {
	wfs := setup.SampleWorkflows(time.Now())
	bad := wfs[0]
	bad.MacOS.Essentials[3].Source.Ref = "gone"                         // unknown source
	bad.MacOS.Background[1].Detail = "lpadmin -p x --password hunter22" // secret
	bad.Windows.Background[1].Source.Ref = "Set-Wallpaper.ps1"          // unsigned
	bad.Windows.Essentials = append(bad.Windows.Essentials[:1], setup.Step{ID: "r1", Type: "restart", Label: "Restart"}, bad.Windows.Essentials[1])
	bad.MacOS.Background = append(bad.MacOS.Background, setup.Step{ID: "c1", Type: "condition", Label: "Only when"})
	set := setup.DefaultSettings()
	in := map[string]any{"wfs": wfs, "sources": setup.SampleSources(), "settings": set}
	var got [][]finding
	setupHarness(t, `console.log(JSON.stringify(INPUT.wfs.map(function (w) { return M.checks(w, INPUT.sources, INPUT.settings); })));`, in, &got)
	for i, w := range wfs {
		var want []finding
		b, _ := json.Marshal(setup.Check(w, set))
		_ = json.Unmarshal(b, &want)
		g, wk := findingKeys(got[i]), findingKeys(want)
		if strings.Join(g, "\n") != strings.Join(wk, "\n") {
			t.Errorf("%s:\nconsole:\n  %s\nserver:\n  %s", w.Name, strings.Join(g, "\n  "), strings.Join(wk, "\n  "))
		}
	}
	codes := strings.Join(findingKeys(got[0]), " ")
	for _, c := range []string{"source_unknown", "secret", "unsigned", "restart_early", "condition_empty", "no_timeout"} {
		if !strings.Contains(codes, c) {
			t.Errorf("broken sample lacks %s: %s", c, codes)
		}
	}
}

// Editing in the console (add, move across lanes, duplicate, remove) and
// toBody give a body the server decodes strictly and accepts.
func TestSetupEditAndBody(t *testing.T) {
	wf := setup.SampleWorkflows(time.Now())[0]
	var out struct {
		Body       json.RawMessage
		Ess, Bg    []string
		Moved      string
		DryEss     int
		DryBg      int
		DryRows    int
		FirstStart int
	}
	setupHarness(t, `
var wf = INPUT;
wf.checks = [{level: 'ok'}]; // GET adds it; PUT must not send it
var st = M.newStep('package', 'macos', {kind: 'package', ref: 'AcmeVPN-5.2.pkg', name: 'Acme VPN 5.2', est_min: 1});
M.insert(wf, 'macos', 'essentials', 0, st);
var pos = M.move(wf, 'macos', 's_m5', 1);           // last of Essentials -> top of Background
M.moveTo(wf, 'macos', 's_m8', 'essentials', 1);
var c = M.duplicate(wf, 'macos', 's_m4');
M.remove(wf, 'macos', 's_m2');
M.move(wf, 'macos', st.id, -1);                        // already first: stays
var d = M.dryRun(wf, 'macos', {default_timeout_min: 15, default_retries: 3});
console.log(JSON.stringify({Body: M.toBody(wf), Ess: wf.macos.essentials.map(function (s) { return s.id === st.id ? 'new' : s.id === c.id ? 'copy' : s.id; }),
  Bg: wf.macos.background.map(function (s) { return s.id; }), Moved: M.movedText(M.find(wf, 'macos', 's_m5').step, pos, wf, 'macos'),
  DryEss: d.essentials, DryBg: d.background, DryRows: d.rows.length, FirstStart: d.rows[1].start}));
`, wf, &out)
	if strings.Join(out.Ess, ",") != "new,s_m8,s_m1,s_m3,s_m4,copy" {
		t.Errorf("essentials: %v", out.Ess)
	}
	if strings.Join(out.Bg, ",") != "s_m5,s_m6,s_m7" {
		t.Errorf("background: %v", out.Bg)
	}
	if out.Moved != "Moved Outlook and OneDrive to Background, position 1 of 3" {
		t.Errorf("moved text: %q", out.Moved)
	}
	if out.DryEss != 1+1+1+6+2+2 || out.DryBg != 4+9+1 || out.DryRows != 9 || out.FirstStart != 1 {
		t.Errorf("dry run: %+v", out)
	}
	dec := json.NewDecoder(bytes.NewReader(out.Body))
	dec.DisallowUnknownFields()
	var back setup.Workflow
	if err := dec.Decode(&back); err != nil {
		t.Fatalf("PUT body: %v\n%s", err, out.Body)
	}
	if err := setup.Validate(&back); err != nil {
		t.Fatalf("PUT body invalid: %v", err)
	}
	if back.Windows == nil || len(back.Windows.Essentials) != 5 || back.MacOS.Essentials[0].Source.Ref != "AcmeVPN-5.2.pkg" {
		t.Errorf("body lost data: %+v", back.MacOS.Essentials[0])
	}
}

// Ordinode Setup has no query language: conditions are chips.
func TestSetupNoQueryLanguage(t *testing.T) {
	for _, name := range []string{"setup.js", "setupmodel.js"} {
		b, _ := fs.ReadFile(FS(), name)
		for _, bad := range []string{"e/ ", "f/ ", "posture/query", "OrdinodeCriteria"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %q", name, bad)
			}
		}
	}
}
