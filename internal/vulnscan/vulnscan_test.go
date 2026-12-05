package vulnscan

import (
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Inventory entries as the Ordinode Agent, Jamf and Intune report them
// (recorded from real inventories; publishers and keys as the Windows
// uninstall registry and macOS Info.plist give them).
var identifyCases = []struct {
	app     core.SourceApp
	product string
	version string
}{
	// macOS: bundle IDs.
	{core.SourceApp{Name: "Google Chrome", Version: "142.0.7444.135", BundleID: "com.google.Chrome"}, "chrome", "142.0.7444.135"},
	{core.SourceApp{Name: "Google Chrome Beta", Version: "143.0.7499.4", BundleID: "com.google.Chrome.beta"}, "", ""},
	{core.SourceApp{Name: "Google Chrome Beta", Version: "143.0.7499.4", Publisher: "Google LLC"}, "", ""},
	{core.SourceApp{Name: "Visual Studio Code - Insiders", Version: "1.96.0-insider", BundleID: "com.microsoft.VSCodeInsiders"}, "", ""},
	{core.SourceApp{Name: "Visual Studio Code - Insiders", Version: "1.96.0-insider", Publisher: "Microsoft Corporation"}, "", ""},
	{core.SourceApp{Name: "Node.js", Version: "23.0.0-rc.1", Publisher: "Node.js Foundation"}, "nodejs", "23.0.0-rc.1"},
	{core.SourceApp{Name: "zoom.us", Version: "6.6.6 (66925)", BundleID: "us.zoom.xos"}, "zoom", "6.6.6"},
	{core.SourceApp{Name: "Microsoft Teams", Version: "25290.205.4069", BundleID: "com.microsoft.teams2"}, "teams", "25290.205.4069"},
	{core.SourceApp{Name: "OneDrive", Version: "25.194.1005", BundleID: "com.microsoft.OneDrive"}, "onedrive", "25.194.1005"},
	{core.SourceApp{Name: "Webex", Version: "45.10.0.33234", BundleID: "Cisco-Systems.Spark"}, "webex", "45.10.0.33234"},
	{core.SourceApp{Name: "Cisco Secure Client", Version: "5.1.12.146", BundleID: "com.cisco.secureclient.gui"}, "secure-client", "5.1.12.146"},
	{core.SourceApp{Name: "Adobe Acrobat Reader", Version: "25.001.20844", BundleID: "com.adobe.Reader"}, "acrobat-reader", "25.001.20844"},
	{core.SourceApp{Name: "Microsoft Word", Version: "16.103", BundleID: "com.microsoft.Word"}, "office", "16.103"},
	{core.SourceApp{Name: "Slack.app", Version: "4.47.59"}, "slack", "4.47.59"},
	{core.SourceApp{Name: "Visual Studio Code", Version: "1.106.2", BundleID: "com.microsoft.VSCode"}, "vscode", "1.106.2"},
	{core.SourceApp{Name: "VLC", Version: "3.0.21", BundleID: "org.videolan.vlc"}, "vlc", "3.0.21"},
	// Windows: display name, publisher, uninstall key.
	{core.SourceApp{Name: "Google Chrome", Version: "142.0.7444.135", Publisher: "Google LLC", BundleID: "Google Chrome"}, "chrome", "142.0.7444.135"},
	{core.SourceApp{Name: "Microsoft Edge", Version: "142.0.3595.80", Publisher: "Microsoft Corporation", BundleID: "Microsoft Edge"}, "edge", "142.0.3595.80"},
	{core.SourceApp{Name: "Microsoft Edge WebView2 Runtime", Version: "142.0.3595.80", Publisher: "Microsoft Corporation", BundleID: "Microsoft EdgeWebView"}, "", ""},
	{core.SourceApp{Name: "Mozilla Firefox (x64 en-US)", Version: "145.0", Publisher: "Mozilla", BundleID: "Mozilla Firefox 145.0 (x64 en-US)"}, "firefox", "145.0"},
	{core.SourceApp{Name: "Mozilla Firefox ESR (x64 en-US)", Version: "140.4.0", Publisher: "Mozilla"}, "firefox-esr", "140.4.0"},
	{core.SourceApp{Name: "Zoom Workplace (64-bit)", Version: "6.6.6", Publisher: "Zoom Communications, Inc.", BundleID: "ZoomUMX"}, "zoom", "6.6.6"},
	{core.SourceApp{Name: "Zoom Outlook Plugin", Version: "6.1.5", Publisher: "Zoom Communications, Inc."}, "", ""},
	{core.SourceApp{Name: "Microsoft Teams", Version: "25290.205.4069", Publisher: "Microsoft Corporation"}, "teams", "25290.205.4069"},
	{core.SourceApp{Name: "Teams Machine-Wide Installer", Version: "1.5.0.30767", Publisher: "Microsoft Corporation"}, "", ""},
	{core.SourceApp{Name: "Microsoft OneDrive", Version: "25.194.1005.0001", Publisher: "Microsoft Corporation"}, "onedrive", "25.194.1005.0001"},
	{core.SourceApp{Name: "Cisco Secure Client - AnyConnect VPN", Version: "5.1.12.146", Publisher: "Cisco Systems, Inc."}, "secure-client", "5.1.12.146"},
	{core.SourceApp{Name: "Cisco AnyConnect Secure Mobility Client", Version: "4.10.08029", Publisher: "Cisco Systems, Inc."}, "secure-client", "4.10.08029"},
	{core.SourceApp{Name: "Webex", Version: "45.10.0.33234", Publisher: "Cisco Systems, Inc"}, "webex", "45.10.0.33234"},
	{core.SourceApp{Name: "Adobe Acrobat Reader (64-bit)", Version: "25.001.20844", Publisher: "Adobe"}, "acrobat-reader", "25.001.20844"},
	{core.SourceApp{Name: "Adobe Acrobat (64-bit)", Version: "25.001.20844", Publisher: "Adobe"}, "acrobat", "25.001.20844"},
	{core.SourceApp{Name: "7-Zip 25.01 (x64)", Version: "25.01", Publisher: "Igor Pavlov", BundleID: "7-Zip"}, "7zip", "25.01"},
	{core.SourceApp{Name: "7-Zip 24.09 (x64 edition)", Version: "24.09.00.0", Publisher: "Igor Pavlov", BundleID: "{23170F69-40C1-2702-2409-000001000000}"}, "7zip", "24.09.00.0"},
	{core.SourceApp{Name: "Notepad++ (64-bit x64)", Version: "8.8.7", Publisher: "Notepad++ Team", BundleID: "Notepad++"}, "notepadpp", "8.8.7"},
	{core.SourceApp{Name: "VLC media player", Version: "3.0.21", Publisher: "VideoLAN", BundleID: "VLC media player"}, "vlc", "3.0.21"},
	{core.SourceApp{Name: "Python 3.12.1 (64-bit)", Version: "3.12.1150.0", Publisher: "Python Software Foundation"}, "python", "3.12.1"},
	{core.SourceApp{Name: "Python 3.12.1 Core Interpreter (64-bit)", Version: "3.12.1150.0", Publisher: "Python Software Foundation"}, "python", "3.12.1"},
	{core.SourceApp{Name: "Python Launcher", Version: "3.12.1150.0", Publisher: "Python Software Foundation"}, "", ""},
	{core.SourceApp{Name: "Node.js", Version: "22.11.0", Publisher: "Node.js Foundation"}, "nodejs", "22.11.0"},
	{core.SourceApp{Name: "Java 8 Update 471 (64-bit)", Version: "8.0.4710.9", Publisher: "Oracle Corporation", BundleID: "{26A24AE4-039D-4CA4-87B4-2F64180471F0}"}, "java", "8u471"},
	{core.SourceApp{Name: "Java Auto Updater", Version: "2.8.471.9", Publisher: "Oracle Corporation"}, "", ""},
	{core.SourceApp{Name: "Microsoft 365 Apps for enterprise - en-us", Version: "16.0.19328.20190", Publisher: "Microsoft Corporation"}, "office", "16.0.19328.20190"},
	{core.SourceApp{Name: "Git", Version: "2.51.2", Publisher: "The Git Development Community", BundleID: "Git_is1"}, "git", "2.51.2"},
	// Same name, other vendor: not the product.
	{core.SourceApp{Name: "Git", Version: "1.0", Publisher: "Contoso Tools"}, "", ""},
	{core.SourceApp{Name: "Slack", Version: "1.0", Publisher: "Contoso Games"}, "", ""},
	{core.SourceApp{Name: "Docker", Version: "4.51.0", Publisher: "Docker Inc."}, "docker", "4.51.0"},
	{core.SourceApp{Name: "GitHub Desktop", Version: "3.5.3", Publisher: "GitHub, Inc."}, "", ""},
	{core.SourceApp{Name: "Microsoft Visual C++ 2015-2022 Redistributable (x64)", Version: "14.44.35211.0", Publisher: "Microsoft Corporation"}, "", ""},
	{core.SourceApp{Name: "", Version: "1.0"}, "", ""},
}

func TestIdentify(t *testing.T) {
	for _, c := range identifyCases {
		p, v := Identify(c.app)
		got := ""
		if p != nil {
			got = p.ID
		}
		if got != c.product || v != c.version {
			t.Errorf("%+v: got %q %q, want %q %q", c.app, got, v, c.product, c.version)
		}
	}
}

func TestProductTable(t *testing.T) {
	seen := map[string]bool{}
	lower := func(list []string) bool {
		for _, x := range list {
			if x != strings.ToLower(x) || strings.TrimSpace(x) != x || x == "" {
				return false
			}
		}
		return true
	}
	for _, p := range Products {
		if p.ID == "" || p.Name == "" || seen[p.ID] {
			t.Errorf("bad or duplicate product %+v", p)
		}
		seen[p.ID] = true
		if len(p.Names) == 0 || !lower(p.Names) || !lower(p.Exclude) || !lower(p.BundleIDs) || !lower(p.Keys) || !lower(p.Publishers) {
			t.Errorf("%s: names, bundle IDs, keys and publishers must be lower-case", p.ID)
		}
		if len(p.CPEs) == 0 && p.Note == "" {
			t.Errorf("%s: a product without CPEs needs a Note", p.ID)
		}
		for _, c := range p.CPEs {
			if strings.Count(strings.ReplaceAll(c, `\:`, ""), ":") != 1 {
				t.Errorf("%s: CPE %q is not vendor:product", p.ID, c)
			}
		}
		if ByID(p.ID) == nil {
			t.Errorf("ByID(%s)", p.ID)
		}
	}
	// The enterprise apps issue #13 names are all in the table.
	for _, id := range []string{"chrome", "edge", "firefox", "zoom", "slack", "teams", "acrobat-reader", "7zip", "notepadpp", "vlc",
		"java", "python", "nodejs", "office", "onedrive", "webex", "secure-client"} {
		if !seen[id] {
			t.Errorf("missing %s", id)
		}
	}
	if ByID("chrome").Key() != "google:chrome" || ByID("notepadpp").Key() != "notepad-plus-plus:notepad++" || ByID("java").Key() != "ordinode:java" {
		t.Error("Key")
	}
	if MatchName("Chrome") != nil || MatchName("Google Chrome").ID != "chrome" {
		t.Error("MatchName")
	}
}

func TestVersions(t *testing.T) {
	cmp := []struct {
		a, b string
		want int
	}{
		{"142.0.7444.59", "142.0.7444.162", -1},
		{"10.0.26100.7171", "10.0.26100.6899", 1},   // Windows 4-part
		{"16.0.19328.20190", "16.0.19231.20216", 1}, // Office build
		{"25.001.20844", "25.1.20844", 0},           // leading zeros
		{"26.1", "26.1.0", 0},
		{"v1.106.2", "1.106.2", 0},
		{"1.2.3+build.7", "1.2.3", 0}, // semver build metadata has no precedence
		{"1.2.0-rc.1", "1.2.0", -1},   // pre-release below the release
		{"1.2.0-beta", "1.2.0-rc.1", -1},
		{"2.0", "10.0", -1},
		{`8.6\-1`, "8.6-1", 0}, // NVD escaping
	}
	for _, c := range cmp {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
	for in, want := range map[string]string{"6.2.11 (45591)": "6.2.11", "v1.2": "1.2", "Version 4.10.08029": "4.10.08029", "beta": "",
		"1.2.0-rc.1": "1.2.0-rc.1", "1.2.0-RC1": "1.2.0-rc.1", "8.6b2": "8.6-b.2", "2.0.0-beta": "2.0.0-beta", "4.0 Preview 3": "4.0-preview.3",
		"1.96.0-insider": "1.96.0", "140.4.0esr": "140.4.0", "1.0 build 5": "1.0", "3.0.21 (Intel)": "3.0.21", "5.0.0a": "5.0.0-a", "25.001.20844": "25.001.20844"} {
		if got := CleanVersion(in); got != want {
			t.Errorf("CleanVersion(%q) = %q", in, got)
		}
	}
	// A release candidate is not fixed by the release (no false negative).
	for _, c := range []struct {
		v    string
		want bool
	}{{"1.2.0-rc.1", true}, {"1.2.0", false}, {"1.2.0-beta", true}, {"1.1.9", true}, {"1.2.1-rc.1", false}} {
		if got := (Range{EE: "1.2.0"}).Contains(CleanVersion(c.v)); got != c.want {
			t.Errorf("EE 1.2.0 contains %q: %v", c.v, got)
		}
	}
	if !(Range{EE: "8.6"}).Contains(CleanVersion("8.6b2")) {
		t.Error("8.6b2 is before 8.6")
	}
	r := Range{SI: "120", EE: "133.0.6943.53"}
	for v, want := range map[string]bool{"119.9": false, "120": true, "133.0.6943.52": true, "133.0.6943.53": false, "134": false, "": false} {
		if r.Contains(v) != want {
			t.Errorf("%q: %v", v, !want)
		}
	}
	if !(Range{EI: "6.1.5"}).Contains("6.1.5") || (Range{SE: "6.1"}).Contains("6.1") || !(Range{Exact: "8.6"}).Contains("8.6.0") {
		t.Error("inclusive/exclusive/exact bounds")
	}
	// Windows 4-part versions against NVD's 3-part bounds.
	if !(Range{EE: "5.1.2.42"}).Contains("5.1.0.136") || (Range{EE: "5.1.2"}).Contains("5.1.2.0") {
		t.Error("4-part versions")
	}
	if (Range{Platforms: []string{"macos"}}).AppliesTo("windows") || !(Range{}).AppliesTo("windows") {
		t.Error("platforms")
	}
}
