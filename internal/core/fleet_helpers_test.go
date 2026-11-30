package core

import "testing"

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"142.0.7444.59", "142.0.7444.162", -1},
		{"26.1", "26.1.0", 0},
		{"2.0", "10.0", -1},
		{"10.0.26100.7171", "10.0.26100.7171", 0},
		{"1.2b3", "1.2a9", 1},
		{"", "0", 0},
		{"5.10", "5.9", 1},
		{"00123", "123", 0},
		{"99999999999999999999999", "1", 1},
		{"Version 3", "version 3", 0},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q,%q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestNormalizeSerial(t *testing.T) {
	for in, want := range map[string]string{
		"c02xg2jhjg5h":            "C02XG2JHJG5H",
		" PF-3A 9BZ1 ":            "PF3A9BZ1",
		"To Be Filled By O.E.M.":  "",
		"N/A":                     "",
		"0123456789":              "",
		"abc":                     "",
		"System Serial Number":    "",
		"Chassis Serial Number":   "",
		"VMware-56 4d 1a 2b 3c 4": "VMWARE564D1A2B3C4",
	} {
		if got := NormalizeSerial(in); got != want {
			t.Errorf("NormalizeSerial(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSoftwareIdentity(t *testing.T) {
	if got := SoftwareIdentity("macOS", "Google Chrome", "com.google.Chrome", ""); got != "macos:com.google.chrome" {
		t.Fatal(got)
	}
	if got := SoftwareIdentity("macos", "Zoom", "", ""); got != "macos:zoom" {
		t.Fatal(got)
	}
	if got := SoftwareIdentity("windows", "7-Zip", "x", "{23170F69-40C1}"); got != "windows:{23170f69-40c1}" {
		t.Fatal(got)
	}
	if got := SoftwareIdentity("windows", "7-Zip", "", ""); got != "windows:7-zip" {
		t.Fatal(got)
	}
}

func TestSeverityAndKB(t *testing.T) {
	if SeverityWeight(SeverityCritical) != 40 || SeverityWeight("info") != 0 || SeverityWeight(SeverityLow) != 3 {
		t.Fatal("weights")
	}
	if !ValidSeverity("high") || ValidSeverity("info") {
		t.Fatal("valid")
	}
	for in, want := range map[string]string{"kb5032190": "KB5032190", "5032190": "KB5032190", "KB12": "", "KB50x": "", "KB123456789": ""} {
		if got := NormalizeKB(in); got != want {
			t.Errorf("NormalizeKB(%q) = %q, want %q", in, got, want)
		}
	}
	if b, u := WindowsBuildParts("10.0.26100.7171"); b != 26100 || u != 7171 {
		t.Fatal(b, u)
	}
	if b, u := WindowsBuildParts("26.1"); b != 0 || u != 0 {
		t.Fatal(b, u)
	}
	if MacReleaseIndex(26) != 16 || MacReleaseIndex(15) != 15 || MacReleaseIndex(27) != 17 {
		t.Fatal("mac index")
	}
}

// Review F2-4: pre-release markers rank below the implicit release (as in
// semver), while vendor formats that use letters for other purposes keep
// their order.
func TestCompareVersionsPreRelease(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		// pre-releases
		{"1.0b1", "1.0", -1},
		{"143.0-beta", "143.0", -1},
		{"143.0-beta", "143.0.0", -1},
		{"2.0rc1", "2.0", -1},
		{"2.0-alpha", "2.0-beta", -1},
		{"2.0-beta", "2.0-rc1", -1},
		{"2.0rc2", "2.0rc10", -1},
		{"1.0b1", "1.0.1", -1},
		{"1.0.0-preview.3", "1.0.0", -1},
		{"1.0b2", "1.0b10", -1},
		{"1.0", "0.9", 1},
		// Chrome / Edge
		{"143.0.7499.40", "143.0.7499.109", -1},
		{"142.0.7444.175", "143.0.7499.4", -1},
		// Zoom
		{"6.2.11 (49890)", "6.2.11 (50001)", -1},
		{"6.6.0.12345", "6.6.0", 1},
		// macOS product versions and builds
		{"26.1", "15.7.2", 1},
		{"14.7.1", "14.7", 1},
		{"23A344", "23B74", -1},
		{"24A335", "23H222", 1},
		{"22G720", "22G91", 1},
		// Windows build numbers and KBs
		{"10.0.26100.7171", "10.0.26100.6899", 1},
		{"10.0.22631.4460", "10.0.26100.1", -1},
		{"KB5034441", "KB5034763", -1},
		{"KB5034441", "kb5034441", 0},
		// letters that are not pre-release markers keep the old order
		{"8u391", "8u401", -1},
		{"8u391", "8", 1},
		{"1.1.1w", "1.1.1", 1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%q,%q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}
