package appcatalog

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// The pin must follow catalog.json: a changed catalog without a changed
// pin fails here, so every catalog change is a deliberate, reviewed edit.
func TestEmbeddedPin(t *testing.T) {
	sum := sha256.Sum256(embedded)
	if got := hex.EncodeToString(sum[:]); got != EmbeddedSHA256 {
		t.Fatalf("catalog.json changed: set EmbeddedSHA256 = %q (after review)", got)
	}
}

func mustDefault(t *testing.T) *Catalog {
	t.Helper()
	c, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDefaultCatalog(t *testing.T) {
	c := mustDefault(t)
	if c.SHA256() != EmbeddedSHA256 {
		t.Fatalf("sha %s", c.SHA256())
	}
	families := map[string]bool{}
	for _, e := range c.Entries() {
		families[e.App] = true
		switch e.Platform {
		case PlatformWindows:
			if len(e.Signer.Subjects) == 0 {
				t.Errorf("%s: no signer", e.ID)
			}
		case PlatformMacOS:
			if e.Signer.TeamID == "" {
				t.Errorf("%s: no team id", e.ID)
			}
		}
	}
	if len(c.Apps) < 15 || len(families) < 10 {
		t.Fatalf("want >= 15 entries in >= 10 apps, got %d in %d", len(c.Apps), len(families))
	}
	if e, ok := c.Resolve("google-chrome", PlatformMacOS); !ok || e.ID != "google-chrome-mac" {
		t.Fatalf("resolve family: %v %v", e, ok)
	}
	if e, ok := c.Resolve("google-chrome-win", PlatformMacOS); !ok || e.ID != "google-chrome-mac" {
		t.Fatalf("resolve other platform's id: %v %v", e, ok)
	}
	if _, ok := c.Resolve("git", PlatformMacOS); ok {
		t.Fatal("git has no macOS entry")
	}
	if !c.Known("vscode") || !c.Known("vscode-mac") || c.Known("nope") {
		t.Fatal("Known")
	}
}

// mutate applies f to the decoded embedded catalog and reloads it.
func mutate(t *testing.T, f func(m map[string]any)) error {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(embedded, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Load(b)
	return err
}

func app(m map[string]any, id string) map[string]any {
	for _, a := range m["apps"].([]any) {
		if a.(map[string]any)["id"] == id {
			return a.(map[string]any)
		}
	}
	panic("no app " + id)
}

func sub(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

func TestLoadRejectsUnsafeCatalogs(t *testing.T) {
	cases := []struct {
		name string
		f    func(m map[string]any)
		want string
	}{
		{"http download", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url"] = "http://the.earth.li/~sgtatham/putty/{version}/w64/x.msi"
		}, "https"},
		{"host not allowed", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url"] = "https://evil.example.com/{version}.msi"
		}, "allowed_hosts"},
		{"discovery host not allowed", func(m map[string]any) {
			sub(app(m, "putty-win"), "discovery")["url"] = "https://evil.example.com/latest.html"
		}, "allowed_hosts"},
		{"port", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url"] = "https://the.earth.li:8443/{version}.msi"
		}, "no port"},
		{"unknown placeholder", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url"] = "https://the.earth.li/{arch}/{version}.msi"
		}, "placeholder"},
		{"shell metacharacter arg", func(m map[string]any) {
			sub(app(m, "git-win"), "installer")["args"] = []any{"/VERYSILENT", "&", "calc.exe"}
		}, "installer argument"},
		{"path in arg", func(m map[string]any) {
			sub(app(m, "git-win"), "installer")["args"] = []any{`/LOG=C:\x.txt`}
		}, "installer argument"},
		{"msi property injection", func(m map[string]any) {
			sub(app(m, "putty-win"), "installer")["msi_properties"] = []any{"TRANSFORMS=evil.mst;x"}
		}, "msi property"},
		{"unsigned windows", func(m map[string]any) { app(m, "putty-win")["signer"] = map[string]any{} }, "signer.subjects"},
		{"unsigned mac", func(m map[string]any) { app(m, "slack-mac")["signer"] = map[string]any{} }, "team_id"},
		{"bad team id", func(m map[string]any) { sub(app(m, "slack-mac"), "signer")["team_id"] = "abc" }, "team_id"},
		{"non-portable pattern", func(m map[string]any) {
			sub(app(m, "putty-win"), "detection")["display_name"] = `^PuTTY\d+`
		}, "portable"},
		{"app path outside Applications", func(m map[string]any) {
			sub(app(m, "slack-mac"), "detection")["app_path"] = "/tmp/Slack.app"
		}, "app_path"},
		{"duplicate id", func(m map[string]any) {
			m["apps"] = append(m["apps"].([]any), app(m, "putty-win"))
		}, "duplicate"},
		{"unknown field", func(m map[string]any) { app(m, "putty-win")["pre_install_script"] = "rm -rf /" }, "unknown field"},
		{"exe without silent args", func(m map[string]any) { sub(app(m, "git-win"), "installer")["args"] = []any{} }, "silent args"},
		{"mac installer on windows", func(m map[string]any) { sub(app(m, "putty-win"), "installer")["type"] = "pkg" }, "not a Windows installer"},
		{"two download urls", func(m map[string]any) {
			sub(app(m, "vscode-win"), "download")["url"] = "https://update.code.visualstudio.com/x.exe"
		}, "twice"},
		{"schema", func(m map[string]any) { m["schema"] = 2 }, "schema"},
		// Shield: every entry pins its download URLs and hosts.
		{"no url pattern", func(m map[string]any) { delete(sub(app(m, "putty-win"), "download"), "url_pattern") }, "url_pattern"},
		{"unanchored url pattern", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url_pattern"] = `https://the\.earth\.li/.*`
		}, "url_pattern"},
		{"non-portable url pattern", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url_pattern"] = `^https://the\.earth\.li/\d+\.msi$`
		}, "url_pattern"},
		{"url pattern host not allowed", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url_pattern"] = `^https://evil\.example\.com/x\.msi$`
		}, "allowed_hosts"},
		{"template outside the pattern", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["url_pattern"] = `^https://the\.earth\.li/~sgtatham/putty/latest\.msi$`
		}, "does not match url_pattern"},
		{"hosts do not start with the pattern host", func(m map[string]any) {
			sub(app(m, "putty-win"), "download")["hosts"] = []any{"dl.google.com"}
		}, "hosts must start"},
		{"github without hash", func(m map[string]any) { delete(sub(app(m, "git-win"), "download"), "require_sha256") }, "require_sha256"},
		{"github redirect host without hash", func(m map[string]any) {
			d := sub(app(m, "putty-win"), "download")
			d["hosts"] = []any{"the.earth.li", "objects.githubusercontent.com"}
		}, "require_sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mutate(t, tc.f)
			if err == nil || !errors.Is(err, core.ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want ErrInvalid containing %q", err, tc.want)
			}
		})
	}
}

func TestDownloadURLRejectsBadVersions(t *testing.T) {
	e, _ := mustDefault(t).Get("putty-win")
	for _, v := range []string{"", "../../evil", "0.82/../x", "0.82?x=1", "0.82 x", "v0.82"} {
		if _, err := e.DownloadURL(v); err == nil {
			t.Errorf("version %q accepted", v)
		}
	}
	got, err := e.DownloadURL("0.82")
	if err != nil || got != "https://the.earth.li/~sgtatham/putty/0.82/w64/putty-64bit-0.82-installer.msi" {
		t.Fatalf("%s %v", got, err)
	}
}

func TestMatch(t *testing.T) {
	c := mustDefault(t)
	cases := []struct {
		name, publisher, bundle, platform, want string
	}{
		{"Google Chrome", "Google LLC", "", "windows", "google-chrome-win"},
		{"Google Chrome", "", "", "windows", "google-chrome-win"},
		{"Google Chrome", "Totally Google", "", "windows", ""},
		{"Google Chrome Beta", "Google LLC", "", "windows", ""},
		{"Mozilla Firefox (x64 en-US)", "Mozilla", "", "windows", "mozilla-firefox-win"},
		{"Mozilla Firefox ESR (x64 en-US)", "Mozilla", "", "windows", "mozilla-firefox-esr-win"},
		{"Microsoft Visual Studio Code", "Microsoft Corporation", "", "Windows", "vscode-win"},
		{"Microsoft Visual Studio Code (User)", "Microsoft Corporation", "", "windows", ""},
		{"Zoom Workplace (64-bit)", "Zoom Video Communications, Inc.", "", "windows", "zoom-win"},
		{"Zoom(64bit)", "Zoom Video Communications, Inc.", "", "windows", "zoom-win"},
		{"Git", "The Git Development Community", "", "windows", "git-win"},
		{"PuTTY release 0.81 (64-bit)", "Simon Tatham", "", "windows", "putty-win"},
		{"Eclipse Temurin JDK with Hotspot 21.0.4+7 (x64)", "Eclipse Adoptium", "", "windows", "temurin-21-win"},
		{"Eclipse Temurin JDK with Hotspot 17.0.12+7 (x64)", "Eclipse Adoptium", "", "windows", ""},
		{"Google Chrome", "", "com.google.Chrome", "macos", "google-chrome-mac"},
		{"Google Chrome", "", "", "macOS", "google-chrome-mac"},
		{"Chrome Remote Desktop", "", "com.google.chromeremotedesktop", "macos", ""},
		{"zoom.us", "", "us.zoom.xos", "mac", "zoom-mac"},
		{"Slack", "", "com.tinyspeck.slackmacgap", "macos", "slack-mac"},
		{"Visual Studio Code", "", "com.microsoft.VSCode", "macos", "vscode-mac"},
		{"Google Chrome", "Google LLC", "", "linux", ""},
	}
	for _, tc := range cases {
		e := c.MatchApp(core.SourceApp{Name: tc.name, Publisher: tc.publisher, BundleID: tc.bundle}, tc.platform)
		got := ""
		if e != nil {
			got = e.ID
		}
		if got != tc.want {
			t.Errorf("MatchApp(%q, %q, %q, %q) = %q, want %q", tc.name, tc.publisher, tc.bundle, tc.platform, got, tc.want)
		}
	}
	if ok, id := c.Patchable("Google Chrome", "Google LLC", "windows"); !ok || id != "google-chrome-win" {
		t.Fatal("Patchable")
	}
	if e := Match("Mozilla Firefox (x64 en-US)", "Mozilla", "windows"); e == nil || e.ID != "mozilla-firefox-win" {
		t.Fatal("package-level Match")
	}
}

func TestLoadSigned(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, embedded))
	if _, err := LoadSigned(embedded, sig, []ed25519.PublicKey{other, pub}, "2026-01-01"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSigned(embedded, sig, []ed25519.PublicKey{other}, ""); err == nil {
		t.Fatal("untrusted key accepted")
	}
	tampered := append([]byte(nil), embedded...)
	tampered[len(tampered)-3] = ' '
	if _, err := LoadSigned(tampered, sig, []ed25519.PublicKey{pub}, ""); err == nil {
		t.Fatal("tampered catalog accepted")
	}
	if _, err := LoadSigned(embedded, sig, []ed25519.PublicKey{pub}, "2099-01-01"); err == nil {
		t.Fatal("rollback accepted")
	}
	if _, err := LoadSigned(embedded, "not base64!", []ed25519.PublicKey{pub}, ""); err == nil {
		t.Fatal("bad signature accepted")
	}
}
