package agents

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The Windows agent's app patching rules (windows/Test-PatchLogic.ps1;
// needs pwsh, skipped without it).
func TestWindowsPatchLogic(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	if testing.Short() {
		t.Skip("short mode")
	}
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", "windows/Test-PatchLogic.ps1").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Patch logic OK") {
		t.Fatalf("windows/Test-PatchLogic.ps1: %v\n%s", err, out)
	}
}

// agentHosts reads a download host allow-list from an agent script.
func agentHosts(t *testing.T, file string, re *regexp.Regexp) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	m := re.FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s: host list not found", file)
	}
	hosts := regexp.MustCompile(`[a-z0-9.-]+\.[a-z]+`).FindAllString(string(m[1]), -1)
	sort.Strings(hosts)
	return hosts
}

// Every host the agents may download from is allow-listed in the catalog,
// and every catalog download host of a platform is in that platform's agent
// list (download templates, plus the CDN hosts that discovery or redirects
// hand out, listed here).
func TestAgentDownloadHostsMatchCatalog(t *testing.T) {
	var cat struct {
		AllowedHosts []string `json:"allowed_hosts"`
		Apps         []struct {
			ID       string `json:"id"`
			Platform string `json:"platform"`
			Download struct {
				URL string `json:"url"`
			} `json:"download"`
		} `json:"apps"`
	}
	b, err := os.ReadFile("../internal/appcatalog/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cat); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, h := range cat.AllowedHosts {
		allowed[h] = true
	}
	lists := map[string][]string{
		"windows": agentHosts(t, "windows/OrdinodeAgent.ps1", regexp.MustCompile(`(?s)\$PatchAllowedHosts = @\((.*?)\)`)),
		"macos":   agentHosts(t, "macos/ordinode-agent.sh", regexp.MustCompile(`(?s)PATCH_ALLOWED_HOSTS=\((.*?)\)`)),
	}
	need := map[string][]string{
		// Hosts that discovery or redirects produce (not in a template).
		"windows": {"msedge.sf.dl.delivery.mp.microsoft.com", "vscode.download.prss.microsoft.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "cdn.zoom.us"},
		"macos":   {"msedge.sf.dl.delivery.mp.microsoft.com", "vscode.download.prss.microsoft.com", "downloads.slack-edge.com", "cdn.zoom.us"},
	}
	for _, a := range cat.Apps {
		if a.Download.URL == "" {
			continue
		}
		u, err := url.Parse(strings.NewReplacer("{version}", "1", "{version_nodots}", "1", "{major}", "1", "{major_minor}", "1").Replace(a.Download.URL))
		if err != nil {
			t.Fatal(err)
		}
		need[a.Platform] = append(need[a.Platform], u.Hostname())
	}
	for plat, hosts := range lists {
		in := map[string]bool{}
		for _, h := range hosts {
			in[h] = true
			if !allowed[h] {
				t.Errorf("%s agent allows %s, which the catalog does not", plat, h)
			}
		}
		for _, h := range need[plat] {
			if !in[h] {
				t.Errorf("%s agent cannot download from %s (catalog download host)", plat, h)
			}
		}
	}
}

// The macOS agent's app patching (macos/test-patch.sh; needs zsh).
func TestMacOSPatchLogic(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}
	if testing.Short() {
		t.Skip("short mode")
	}
	out, err := exec.Command(zsh, "--no-rcs", "macos/test-patch.sh").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "macOS patch logic OK") {
		t.Fatalf("macos/test-patch.sh: %v\n%s", err, out)
	}
}

// --- Built-in per-app rules (Shield) -----------------------------------------------------------------------------
//
// The agents do not take the installer, its arguments, the signer, the
// detection rules or the download URL shape from the server: each carries
// its own copy of the catalog's safety fields per app ID ($PatchRules in
// OrdinodeAgent.ps1, PATCH_RULES in ordinode-agent.sh) and refuses an app
// it does not know. A compromised server can then only pick a catalog app
// and a version newer than the installed one; it cannot make an agent run
// another signed file. These tests keep the copies equal to catalog.json.
// After a catalog change, run with ORDINODE_PRINT_RULES=1 to print the
// blocks to paste.

type catalogEntry struct {
	ID        string `json:"id"`
	Platform  string `json:"platform"`
	Detection struct {
		DisplayName string `json:"display_name"`
		Publisher   string `json:"publisher"`
		BundleID    string `json:"bundle_id"`
		AppPath     string `json:"app_path"`
	} `json:"detection"`
	Download struct {
		URLPattern    string   `json:"url_pattern"`
		Hosts         []string `json:"hosts"`
		RequireSHA256 bool     `json:"require_sha256"`
		MaxMB         int      `json:"max_mb"`
	} `json:"download"`
	Installer struct {
		Type          string   `json:"type"`
		Args          []string `json:"args"`
		MSIProperties []string `json:"msi_properties"`
		SuccessCodes  []int    `json:"success_codes"`
	} `json:"installer"`
	Signer struct {
		Subjects []string `json:"subjects"`
		TeamID   string   `json:"team_id"`
	} `json:"signer"`
	Arch      []string `json:"arch"`
	Processes []string `json:"processes"`
	Close     string   `json:"close"`
}

func catalogEntries(t *testing.T) []catalogEntry {
	t.Helper()
	b, err := os.ReadFile("../internal/appcatalog/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var cat struct {
		Apps []catalogEntry `json:"apps"`
	}
	if err := json.Unmarshal(b, &cat); err != nil {
		t.Fatal(err)
	}
	return cat.Apps
}

type winRule struct {
	Installer     string   `json:"installer"`
	Args          []string `json:"args"`
	MSIProperties []string `json:"msi_properties"`
	SuccessCodes  []int    `json:"success_codes"`
	Signers       []string `json:"signers"`
	DisplayName   string   `json:"display_name"`
	Publisher     string   `json:"publisher"`
	Arch          []string `json:"arch"`
	Processes     []string `json:"processes"`
	Close         string   `json:"close"`
	URL           string   `json:"url"`
	Hosts         []string `json:"hosts"`
	SHA256        bool     `json:"sha256"`
	MaxMB         int      `json:"max_mb"`
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func maxMB(n int) int {
	if n == 0 {
		return 1024
	}
	return n
}

func TestAgentPatchRulesMatchCatalog(t *testing.T) {
	entries := catalogEntries(t)
	wantWin := map[string]winRule{}
	wantMac := map[string]string{}
	var winText, macText []string
	for _, e := range entries {
		switch e.Platform {
		case "windows":
			r := winRule{Installer: e.Installer.Type, Args: nonNil(e.Installer.Args), MSIProperties: nonNil(e.Installer.MSIProperties),
				SuccessCodes: nonNil(e.Installer.SuccessCodes), Signers: nonNil(e.Signer.Subjects), DisplayName: e.Detection.DisplayName,
				Publisher: e.Detection.Publisher, Arch: nonNil(e.Arch), Processes: nonNil(e.Processes), Close: e.Close,
				URL: e.Download.URLPattern, Hosts: nonNil(e.Download.Hosts), SHA256: e.Download.RequireSHA256, MaxMB: maxMB(e.Download.MaxMB)}
			wantWin[e.ID] = r
			var buf strings.Builder
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(r)
			winText = append(winText, "  "+strconv.Quote(e.ID)+": "+strings.TrimSpace(buf.String()))
		case "macos":
			sha := "0"
			if e.Download.RequireSHA256 {
				sha = "1"
			}
			line := strings.Join([]string{e.ID, e.Installer.Type, e.Signer.TeamID, e.Detection.BundleID, e.Detection.AppPath,
				strings.Join(e.Processes, ","), e.Close, e.Download.URLPattern, strings.Join(e.Download.Hosts, " "), sha,
				strconv.Itoa(maxMB(e.Download.MaxMB))}, "|")
			for _, f := range []string{e.Detection.AppPath, e.Download.URLPattern} {
				if strings.ContainsAny(f, "|'") {
					t.Fatalf("%s: %q cannot go in PATCH_RULES (| or ')", e.ID, f)
				}
			}
			wantMac[e.ID] = line
			macText = append(macText, "  '"+line+"'")
		}
	}
	if os.Getenv("ORDINODE_PRINT_RULES") != "" {
		t.Logf("Windows ($PatchRulesJson):\n{\n%s\n}", strings.Join(winText, ",\n"))
		t.Logf("macOS (PATCH_RULES):\n%s", strings.Join(macText, "\n"))
	}

	// Windows: the JSON here-string.
	b, err := os.ReadFile("windows/OrdinodeAgent.ps1")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\$PatchRulesJson = @'\r?\n(.*?)\r?\n'@`).FindSubmatch(b)
	if m == nil {
		t.Fatal("OrdinodeAgent.ps1: $PatchRulesJson not found")
	}
	var gotWin map[string]winRule
	if err := json.Unmarshal(m[1], &gotWin); err != nil {
		t.Fatalf("$PatchRulesJson: %v", err)
	}
	for id, r := range gotWin {
		r.Args, r.MSIProperties, r.SuccessCodes, r.Signers = nonNil(r.Args), nonNil(r.MSIProperties), nonNil(r.SuccessCodes), nonNil(r.Signers)
		r.Arch, r.Processes, r.Hosts = nonNil(r.Arch), nonNil(r.Processes), nonNil(r.Hosts)
		gotWin[id] = r
	}
	if !reflect.DeepEqual(gotWin, wantWin) {
		t.Errorf("OrdinodeAgent.ps1 $PatchRulesJson differs from catalog.json; it should be:\n{\n%s\n}", strings.Join(winText, ",\n"))
	}

	// macOS: one quoted line per app in PATCH_RULES=( ... ).
	b, err = os.ReadFile("macos/ordinode-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	m = regexp.MustCompile(`(?s)\nPATCH_RULES=\(\n(.*?)\n\)`).FindSubmatch(b)
	if m == nil {
		t.Fatal("ordinode-agent.sh: PATCH_RULES not found")
	}
	gotMac := map[string]string{}
	for _, l := range strings.Split(string(m[1]), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if len(l) < 2 || l[0] != '\'' || l[len(l)-1] != '\'' {
			t.Fatalf("PATCH_RULES line %q is not single-quoted", l)
		}
		l = l[1 : len(l)-1]
		id, _, _ := strings.Cut(l, "|")
		gotMac[id] = l
	}
	if !reflect.DeepEqual(gotMac, wantMac) {
		t.Errorf("ordinode-agent.sh PATCH_RULES differs from catalog.json; it should be:\n%s", strings.Join(macText, "\n"))
	}
}
