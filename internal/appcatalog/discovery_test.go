package appcatalog

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeVendor answers discovery requests from testdata fixtures, by URL
// (host + path + query), and records every URL requested.
type fakeVendor struct {
	routes    map[string]string // url -> fixture file or "redirect:<url>"
	requested []string
	calls     atomic.Int32
}

func (f *fakeVendor) RoundTrip(r *http.Request) (*http.Response, error) {
	f.calls.Add(1)
	key := r.URL.Host + r.URL.Path
	if r.URL.RawQuery != "" {
		key += "?" + r.URL.RawQuery
	}
	f.requested = append(f.requested, r.URL.Scheme+"://"+key)
	target, ok := f.routes[key]
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("not found")), Request: r, Header: http.Header{}}, nil
	}
	if loc, ok := strings.CutPrefix(target, "redirect:"); ok {
		h := http.Header{}
		h.Set("Location", loc)
		return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")), Request: r, Header: h}, nil
	}
	if body, ok := strings.CutPrefix(target, "body:"); ok {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Request: r, Header: http.Header{}}, nil
	}
	b, err := os.ReadFile(filepath.Join("testdata", target))
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), Request: r, Header: http.Header{}}, nil
}

func vendorRoutes() map[string]string {
	return map[string]string{
		"versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions/all/releases?filter=endtime=none&order_by=version%20desc": "chrome-win.json",
		"versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions/all/releases?filter=endtime=none&order_by=version%20desc":   "chrome-mac.json",
		"edgeupdates.microsoft.com/api/products?view=enterprise":                                                                                    "edge.json",
		"product-details.mozilla.org/1.0/firefox_versions.json":                                                                                     "firefox_versions.json",
		"zoom.us/rest/download?os=win":                                                                           "zoom-win.json",
		"zoom.us/rest/download?os=mac":                                                                           "zoom-mac.json",
		"update.code.visualstudio.com/api/update/win32-x64/stable/latest":                                        "vscode-win.json",
		"update.code.visualstudio.com/api/update/darwin-universal/stable/latest":                                 "vscode-mac.json",
		"api.github.com/repos/git-for-windows/git/releases/latest":                                               "git-release.json",
		"www.chiark.greenend.org.uk/~sgtatham/putty/latest.html":                                                 "putty-latest.html",
		"slack.com/ssb/download-osx-universal":                                                                   "redirect:https://downloads.slack-edge.com/desktop-releases/mac/universal/4.41.105/Slack-4.41.105-macOS.dmg",
		"downloads.slack-edge.com/desktop-releases/mac/universal/4.41.105/Slack-4.41.105-macOS.dmg":              "body:dmg",
		"api.adoptium.net/v3/assets/latest/21/hotspot?architecture=x64&image_type=jdk&os=windows&vendor=eclipse": "temurin-21.json",
	}
}

func newDiscoverer(t *testing.T, v *fakeVendor) *Discoverer {
	t.Helper()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	return &Discoverer{Catalog: mustDefault(t), Client: &http.Client{Transport: v}, Now: func() time.Time { return now }}
}

// Every catalog entry resolves against its vendor fixture to a version, an
// allow-listed https download URL and (where the vendor publishes one) a
// SHA-256.
func TestDiscoveryEveryEntry(t *testing.T) {
	v := &fakeVendor{routes: vendorRoutes()}
	d := newDiscoverer(t, v)
	want := map[string]Latest{
		"google-chrome-win":       {Version: "131.0.6778.140", DownloadURL: "https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi"},
		"google-chrome-mac":       {Version: "131.0.6778.140", DownloadURL: "https://dl.google.com/dl/chrome/mac/universal/stable/gcem/GoogleChrome.pkg"},
		"microsoft-edge-win":      {Version: "131.0.2903.99", DownloadURL: "https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/0b8a3d47-1c6e-4a3c-9a52-5a8b7d0e2f10/MicrosoftEdgeEnterpriseX64.msi", SHA256: "a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1"},
		"microsoft-edge-mac":      {Version: "131.0.2903.99", DownloadURL: "https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/7d2c/MicrosoftEdge-131.0.2903.99.pkg", SHA256: "b0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1"},
		"mozilla-firefox-win":     {Version: "133.0.3", DownloadURL: "https://download-installer.cdn.mozilla.net/pub/firefox/releases/133.0.3/win64/en-US/Firefox%20Setup%20133.0.3.msi"},
		"mozilla-firefox-mac":     {Version: "133.0.3", DownloadURL: "https://download-installer.cdn.mozilla.net/pub/firefox/releases/133.0.3/mac/en-US/Firefox%20133.0.3.pkg"},
		"mozilla-firefox-esr-win": {Version: "128.5.2", DownloadURL: "https://download-installer.cdn.mozilla.net/pub/firefox/releases/128.5.2esr/win64/en-US/Firefox%20Setup%20128.5.2esr.msi"},
		"zoom-win":                {Version: "6.3.1", DownloadURL: "https://zoom.us/client/latest/ZoomInstallerFull.msi?archType=x64"},
		"zoom-mac":                {Version: "6.3.1", DownloadURL: "https://zoom.us/client/latest/ZoomInstallerIT.pkg"},
		"vscode-win":              {Version: "1.96.2", DownloadURL: "https://vscode.download.prss.microsoft.com/dbazure/download/stable/fabdb6a30b49f79a7aba0f2ad9df9b399473380f/VSCodeSetup-x64-1.96.2.exe", SHA256: "3b5f8a1c9e7d6b4a2c0e8f6d4b2a0c9e7f5d3b1a9c8e6f4d2b0a8c6e4f2d0b9a"},
		"vscode-mac":              {Version: "1.96.2", DownloadURL: "https://vscode.download.prss.microsoft.com/dbazure/download/stable/fabdb6a30b49f79a7aba0f2ad9df9b399473380f/VSCode-darwin-universal.zip", SHA256: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b"},
		"git-win":                 {Version: "2.47.1", DownloadURL: "https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe", SHA256: "c0ffee0000000000000000000000000000000000000000000000000000c0ffee"},
		"putty-win":               {Version: "0.82", DownloadURL: "https://the.earth.li/~sgtatham/putty/0.82/w64/putty-64bit-0.82-installer.msi"},
		"slack-mac":               {Version: "4.41.105", DownloadURL: "https://downloads.slack-edge.com/desktop-releases/mac/universal/4.41.105/Slack-4.41.105-macOS.dmg"},
		"temurin-21-win":          {Version: "21.0.5.11", DownloadURL: "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.5%2B11/OpenJDK21U-jdk_x64_windows_hotspot_21.0.5_11.msi", SHA256: "8e7b6c5d4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d"},
	}
	for _, e := range d.Catalog.Apps {
		w, ok := want[e.ID]
		if !ok {
			t.Errorf("%s: no expectation (add a fixture)", e.ID)
			continue
		}
		got, err := d.LatestVersion(context.Background(), e.ID)
		if err != nil {
			t.Errorf("%s: %v", e.ID, err)
			continue
		}
		if got.Version != w.Version || got.DownloadURL != w.DownloadURL || got.SHA256 != w.SHA256 {
			t.Errorf("%s:\n got  %+v\n want %+v", e.ID, *got, w)
		}
	}
	for _, u := range v.requested {
		if !strings.HasPrefix(u, "https://") {
			t.Errorf("non-https request %s", u)
		}
	}
}

func TestDiscoveryCache(t *testing.T) {
	v := &fakeVendor{routes: vendorRoutes()}
	d := newDiscoverer(t, v)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := d.LatestVersion(ctx, "putty-win"); err != nil {
			t.Fatal(err)
		}
	}
	if n := v.calls.Load(); n != 1 {
		t.Fatalf("%d requests, want 1 (cached)", n)
	}
	d.Forget("putty-win")
	if _, err := d.LatestVersion(ctx, "putty-win"); err != nil || v.calls.Load() != 2 {
		t.Fatalf("after Forget: %v calls=%d", err, v.calls.Load())
	}
}

// A failing vendor is not asked again for FailureTTL (viewers reloading
// ?latest=1 cannot make the server hammer it).
func TestDiscoveryFailureIsCachedBriefly(t *testing.T) {
	r := vendorRoutes()
	r["www.chiark.greenend.org.uk/~sgtatham/putty/latest.html"] = "body:<html>maintenance</html>"
	v := &fakeVendor{routes: r}
	d := newDiscoverer(t, v)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	d.Now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if _, err := d.LatestVersion(context.Background(), "putty-win"); !errors.Is(err, ErrDiscovery) {
			t.Fatalf("got %v", err)
		}
	}
	if n := v.calls.Load(); n != 1 {
		t.Fatalf("%d requests, want 1", n)
	}
	now = now.Add(FailureTTL + time.Second)
	_, _ = d.LatestVersion(context.Background(), "putty-win")
	if n := v.calls.Load(); n != 2 {
		t.Fatalf("%d requests after FailureTTL, want 2", n)
	}
}

func TestDiscoveryRefusesRedirectOffTheList(t *testing.T) {
	r := vendorRoutes()
	r["slack.com/ssb/download-osx-universal"] = "redirect:https://evil.example.com/desktop-releases/mac/universal/9.9.9/Slack.dmg"
	v := &fakeVendor{routes: r}
	d := newDiscoverer(t, v)
	_, err := d.LatestVersion(context.Background(), "slack-mac")
	if !errors.Is(err, ErrDiscovery) || !strings.Contains(err.Error(), "not allow-listed") {
		t.Fatalf("got %v", err)
	}
	for _, u := range v.requested {
		if strings.Contains(u, "evil.example.com") {
			t.Fatal("followed a redirect to a host that is not allow-listed")
		}
	}
	r["slack.com/ssb/download-osx-universal"] = "redirect:http://downloads.slack-edge.com/desktop-releases/mac/universal/9.9.9/Slack.dmg"
	if _, err := newDiscoverer(t, &fakeVendor{routes: r}).LatestVersion(context.Background(), "slack-mac"); err == nil || !strings.Contains(err.Error(), "only https") {
		t.Fatalf("http redirect: %v", err)
	}
}

func TestDiscoveryRefusesHostileValues(t *testing.T) {
	cases := map[string]struct{ route, file, id, want string }{
		"version with path": {"product-details.mozilla.org/1.0/firefox_versions.json", `body:{"LATEST_FIREFOX_VERSION":"133.0/../../evil"}`, "mozilla-firefox-win", "not a version"},
		"download url off list": {"update.code.visualstudio.com/api/update/win32-x64/stable/latest",
			`body:{"productVersion":"1.96.2","url":"https://evil.example.com/VSCodeSetup.exe","sha256hash":"3b5f8a1c9e7d6b4a2c0e8f6d4b2a0c9e7f5d3b1a9c8e6f4d2b0a8c6e4f2d0b9a"}`, "vscode-win", "not allow-listed"},
		"http download url": {"update.code.visualstudio.com/api/update/win32-x64/stable/latest",
			`body:{"productVersion":"1.96.2","url":"http://vscode.download.prss.microsoft.com/x.exe","sha256hash":"3b5f8a1c9e7d6b4a2c0e8f6d4b2a0c9e7f5d3b1a9c8e6f4d2b0a8c6e4f2d0b9a"}`, "vscode-win", "only https"},
		"bad checksum": {"update.code.visualstudio.com/api/update/win32-x64/stable/latest",
			`body:{"productVersion":"1.96.2","url":"https://vscode.download.prss.microsoft.com/dbazure/download/stable/fabdb6a30b49f79a7aba0f2ad9df9b399473380f/VSCodeSetup-x64-1.96.2.exe","sha256hash":"abc"}`, "vscode-win", "not a SHA-256"},
		// Shield: a URL on an allowed host that is not the app's file (another
		// vendor-signed download, an older build) is refused.
		"other file on an allowed host": {"update.code.visualstudio.com/api/update/win32-x64/stable/latest",
			`body:{"productVersion":"1.96.2","url":"https://vscode.download.prss.microsoft.com/x.exe","sha256hash":"3b5f8a1c9e7d6b4a2c0e8f6d4b2a0c9e7f5d3b1a9c8e6f4d2b0a8c6e4f2d0b9a"}`, "vscode-win", "url_pattern"},
		"older build than the version": {"update.code.visualstudio.com/api/update/win32-x64/stable/latest",
			`body:{"productVersion":"1.96.2","url":"https://vscode.download.prss.microsoft.com/dbazure/download/stable/fabdb6a30b49f79a7aba0f2ad9df9b399473380f/VSCodeSetup-x64-1.80.0.exe","sha256hash":"3b5f8a1c9e7d6b4a2c0e8f6d4b2a0c9e7f5d3b1a9c8e6f4d2b0a8c6e4f2d0b9a"}`, "vscode-win", "url_pattern"},
		"github asset of another repo": {"api.github.com/repos/git-for-windows/git/releases/latest",
			`body:{"tag_name":"v2.47.1.windows.2","assets":[{"name":"Git-2.47.1.2-64-bit.exe","browser_download_url":"https://github.com/evil/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe","digest":"sha256:c0ffee0000000000000000000000000000000000000000000000000000c0ffee"}]}`, "git-win", "url_pattern"},
		"github asset without digest": {"api.github.com/repos/git-for-windows/git/releases/latest",
			`body:{"tag_name":"v2.47.1.windows.2","assets":[{"name":"Git-2.47.1.2-64-bit.exe","browser_download_url":"https://github.com/git-for-windows/git/releases/download/v2.47.1.windows.2/Git-2.47.1.2-64-bit.exe"}]}`, "git-win", "did not publish a SHA-256"},
		"format changed": {"zoom.us/rest/download?os=win", `body:{"result":{}}`, "zoom-win", "no downloadVO"},
		"not json":       {"zoom.us/rest/download?os=win", `body:<html>`, "zoom-win", "not JSON"},
		"no match":       {"www.chiark.greenend.org.uk/~sgtatham/putty/latest.html", `body:<html>maintenance</html>`, "putty-win", "did not match"},
		"prerelease": {"api.github.com/repos/git-for-windows/git/releases/latest",
			`body:{"tag_name":"v2.48.0-rc0.windows.1","prerelease":true,"assets":[]}`, "git-win", "prerelease"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := vendorRoutes()
			r[tc.route] = tc.file
			_, err := newDiscoverer(t, &fakeVendor{routes: r}).LatestVersion(context.Background(), tc.id)
			if !errors.Is(err, ErrDiscovery) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestDiscoveryResponseCap(t *testing.T) {
	r := vendorRoutes()
	r["www.chiark.greenend.org.uk/~sgtatham/putty/latest.html"] = "body:" + strings.Repeat("x", MaxResponseBytes+10)
	_, err := newDiscoverer(t, &fakeVendor{routes: r}).LatestVersion(context.Background(), "putty-win")
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("got %v", err)
	}
}

func TestDiscoveryUnknownEntry(t *testing.T) {
	_, err := newDiscoverer(t, &fakeVendor{}).LatestVersion(context.Background(), "nope")
	if err == nil {
		t.Fatal("unknown entry")
	}
}

func TestLookupPath(t *testing.T) {
	doc := []any{map[string]any{"a": []any{map[string]any{"k": "x", "v": "1"}, map[string]any{"k": "y", "v": float64(2)}}}}
	for p, want := range map[string]string{"0.a.[k=y].v": "2", "0.a.0.v": "1", "0.a.[k=X].v": "1"} {
		if got, err := lookupString(doc, p); err != nil || got != want {
			t.Errorf("%s = %q, %v", p, got, err)
		}
	}
	for _, p := range []string{"1.a", "0.b", "0.a.[k=z].v", "0.a", "[k", "0..a"} {
		if _, err := lookupString(doc, p); err == nil {
			t.Errorf("%s: no error", p)
		}
	}
}

func TestBlockedIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "224.0.0.1", "::",
		"255.255.255.255", "240.0.0.1", "192.0.0.170", "198.18.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
		"64:ff9b:1::1", "2002:a00:1::1", "2002:7f00:1::1", "::ffff:169.254.169.254"} {
		if !blockedIP(net.ParseIP(s)) {
			t.Errorf("%s not blocked", s)
		}
	}
	for _, s := range []string{"142.250.74.110", "2a00:1450:4001:80b::200e", "100.128.0.1", "8.8.8.8", "64:ff9b::808:808", "2002:808:808::1", "198.20.0.1"} {
		if blockedIP(net.ParseIP(s)) {
			t.Errorf("%s blocked", s)
		}
	}
}

// The default transport refuses a host that resolves to a local address
// before connecting, and lets the configured proxy through.
func TestSafeDialRefusesLocalAddresses(t *testing.T) {
	dial := safeDial("10.0.0.5:3128")
	for _, addr := range []string{"localhost:443", "127.0.0.1:443", "[::1]:443", "169.254.169.254:443"} {
		if _, err := dial(context.Background(), "tcp", addr); err == nil || !strings.Contains(err.Error(), "private or local") {
			t.Errorf("%s: %v", addr, err)
		}
	}
	// The proxy address is not checked (connection refused or a timeout,
	// but not "private or local").
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := dial(ctx, "tcp", "10.0.0.5:3128"); err != nil && strings.Contains(err.Error(), "private or local") {
		t.Errorf("proxy refused: %v", err)
	}
	// A Discoverer without a client uses it.
	d := &Discoverer{Catalog: mustDefault(t)}
	tr, ok := d.client().Transport.(*http.Transport)
	if !ok || tr.DialContext == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("default transport %#v", d.client().Transport)
	}
}
