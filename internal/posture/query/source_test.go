package query

import (
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Vulnerability.Source after the Ordinode scanner (issue #13): new and
// pre-scanner queries (feeds used to be the sources) both match.
func TestVulnerabilitySourceQueries(t *testing.T) {
	devices := []core.FleetDevice{
		{ID: "mac-ordinode", Vulnerabilities: []core.Vulnerability{{CVE: "CVE-1", Source: "ordinode", Feed: "apple", Sources: []string{"ordinode"}}}},
		{ID: "win-both", Vulnerabilities: []core.Vulnerability{{CVE: "CVE-2", Source: "crowdstrike", Feed: "microsoft", Sources: []string{"crowdstrike", "ordinode"}}}},
		{ID: "cs-only", Vulnerabilities: []core.Vulnerability{{CVE: "CVE-3", Source: "crowdstrike", Sources: []string{"crowdstrike"}}}},
		{ID: "app", Vulnerabilities: []core.Vulnerability{{CVE: "CVE-4", Source: "ordinode", Feed: "nvd"}}}, // not merged: no Sources
		{ID: "none"},
	}
	cases := map[string]string{
		"Source = ordinode":                               "mac-ordinode win-both app",
		"Source = crowdstrike":                            "win-both cs-only",
		"Source = apple":                                  "mac-ordinode", // saved before the scanner
		"Source = microsoft":                              "win-both",
		"Source = nvd":                                    "app",
		"Source contains apple":                           "mac-ordinode",
		"Source in (apple, microsoft)":                    "mac-ordinode win-both",
		"Source != crowdstrike":                           "mac-ordinode app",
		"Source not_contains ordinode":                    "cs-only",
		"Source starts_with crowd":                        "win-both cs-only",
		"Source exists":                                   "mac-ordinode win-both cs-only app",
		"Feed = apple":                                    "mac-ordinode",
		"Source = ordinode f/ Feed = nvd":                 "app",
		"Source = CrowdStrike":                            "win-both cs-only", // case-insensitive, as before
		"Source contains_all (crowdstrike, ordinode)":     "win-both",         // found by both scanners
		"Source not_contains_all (crowdstrike, ordinode)": "mac-ordinode cs-only app",
	}
	for clause, want := range cases {
		q, err := Parse("e/ Device r/ ( e/ Vulnerability f/ " + clause + " )")
		if err != nil {
			t.Errorf("%s: %v", clause, err)
			continue
		}
		got := ""
		for _, i := range Run(q, devices, time.Now()) {
			if got != "" {
				got += " "
			}
			got += devices[i].ID
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", clause, got, want)
		}
	}
}
