package vulnscan

import (
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Issue #15: inventory entries as the Windows agent (uninstall key in
// BundleID), the macOS agent and CrowdStrike Discover report them.
func TestIdentifyAccuracyCases(t *testing.T) {
	cases := []struct {
		app     core.SourceApp
		product string
		version string
	}{
		// Firefox ESR: new and old Windows names, macOS (same bundle ID as Firefox).
		{core.SourceApp{Name: "Mozilla Firefox ESR (x64 en-US)", Version: "140.5.0", Publisher: "Mozilla", BundleID: "Mozilla Firefox 140.5.0 ESR (x64 en-US)"}, "firefox-esr", "140.5.0"},
		{core.SourceApp{Name: "Mozilla Firefox 115.30.0 ESR (x64 en-US)", Version: "115.30.0", Publisher: "Mozilla"}, "firefox-esr", "115.30.0"},
		{core.SourceApp{Name: "Firefox", Version: "140.5.0", BundleID: "org.mozilla.firefox"}, "firefox-esr", "140.5.0"},
		{core.SourceApp{Name: "Firefox", Version: "140.4.0esr", BundleID: "org.mozilla.firefox"}, "firefox-esr", "140.4.0"},
		// Firefox releases stay Firefox (N.0, N.0.x; ESR x.0 is the release).
		{core.SourceApp{Name: "Firefox", Version: "145.0.1", BundleID: "org.mozilla.firefox"}, "firefox", "145.0.1"},
		{core.SourceApp{Name: "Mozilla Firefox (x64 en-US)", Version: "144.0", Publisher: "Mozilla"}, "firefox", "144.0"},
		// Chrome: helper / installer / testing entries are not Chrome.
		{core.SourceApp{Name: "Google Chrome", Version: "142.0.7444.176", Publisher: "Google LLC", BundleID: "Google Chrome"}, "chrome", "142.0.7444.176"},
		{core.SourceApp{Name: "Google Chrome", Version: "142.0.7444.176", BundleID: "com.google.Chrome"}, "chrome", "142.0.7444.176"},
		{core.SourceApp{Name: "Google Chrome Installer", Version: "120.0.6099.71", Publisher: "Google LLC"}, "", ""},
		{core.SourceApp{Name: "Google Chrome for Testing", Version: "131.0.6778.85", Publisher: "Google LLC"}, "", ""},
		// Zoom version formats.
		{core.SourceApp{Name: "Zoom Workplace (64-bit)", Version: "6.2.11 (52211)", Publisher: "Zoom Communications, Inc.", BundleID: "ZoomUMX"}, "zoom", "6.2.11"},
		{core.SourceApp{Name: "zoom.us", Version: "6.3.6 (56144)", BundleID: "us.zoom.xos"}, "zoom", "6.3.6"},
		// Acrobat / Reader naming.
		{core.SourceApp{Name: "Adobe Acrobat Reader DC MUI", Version: "25.001.20844", Publisher: "Adobe Systems Incorporated"}, "acrobat-reader", "25.001.20844"},
		{core.SourceApp{Name: "Adobe Acrobat Reader - English", Version: "25.001.20844", Publisher: "Adobe"}, "acrobat-reader", "25.001.20844"},
		{core.SourceApp{Name: "Adobe Acrobat (64-bit)", Version: "25.001.20844", Publisher: "Adobe"}, "acrobat", "25.001.20844"},
		{core.SourceApp{Name: "Adobe Acrobat Reader", Version: "25.001.20844", BundleID: "com.adobe.Reader"}, "acrobat-reader", "25.001.20844"},
		// Wireshark.
		{core.SourceApp{Name: "Wireshark 4.4.2 x64", Version: "4.4.2", Publisher: "The Wireshark developer community, https://www.wireshark.org"}, "wireshark", "4.4.2"},
	}
	for _, c := range cases {
		p, v := Identify(c.app)
		got := ""
		if p != nil {
			got = p.ID
		}
		if got != c.product || v != c.version {
			t.Errorf("%q %q: got %q %q, want %q %q", c.app.Name, c.app.Version, got, v, c.product, c.version)
		}
	}
}

func TestAdobeTrackAndRange(t *testing.T) {
	for v, want := range map[string]string{"25.001.20844": "continuous", "20.005.30793": "classic", "24.001.30264": "classic", "11.0.23": "", "25.1": ""} {
		if got := adobeTrack(v); got != want {
			t.Errorf("%s: %q", v, got)
		}
	}
	r := Range{EE: "25.001.20693", Ed: "continuous"}
	if r.InTrack("classic") || !r.InTrack("continuous") || !r.InTrack("") || !(Range{}).InTrack("classic") {
		t.Fatal("InTrack")
	}
	// Chrome 4-part versions compare numerically.
	if Compare("142.0.7444.176", "142.0.7444.59") <= 0 || Compare("142.0.7444.175", "142.0.7444.175") != 0 {
		t.Fatal("4-part compare")
	}
}

// Echo review: regular Firefox releases (N.0, N.0.x, with build suffixes)
// stay Firefox; ESR point releases (128.1.0) are ESR.
func TestFirefoxESREdgeCases(t *testing.T) {
	for v, want := range map[string]string{
		"140.0.1": "firefox", "128.0.3": "firefox", "145.0": "firefox", "145.0.2": "firefox", "99.1.0": "firefox",
		"128.1.0": "firefox-esr", "115.30.0": "firefox-esr", "140.5.0esr": "firefox-esr",
	} {
		p, _ := Identify(core.SourceApp{Name: "Firefox", Version: v, BundleID: "org.mozilla.firefox"})
		if p == nil || p.ID != want {
			t.Errorf("%s: %v, want %s", v, p, want)
		}
	}
	// Chrome exclusions are prefixes of the name, not substrings.
	for _, n := range []string{"Google Chrome", "Google Chrome (x64)"} {
		if p, _ := Identify(core.SourceApp{Name: n, Version: "142.0.7444.176", Publisher: "Google LLC"}); p == nil || p.ID != "chrome" {
			t.Errorf("%s: %v", n, p)
		}
	}
}
