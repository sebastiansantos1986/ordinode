package agents

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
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
