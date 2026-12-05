package posture

import (
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestCompareScanners(t *testing.T) {
	cs, od := core.VulnSourceCrowdStrike, core.VulnSourceOrdinode
	v := func(cve string, sources []string, feed, app, product string) core.Vulnerability {
		return core.Vulnerability{CVE: cve, Sources: sources, Feed: feed, App: app, Product: product}
	}
	both := map[core.SourceKind]core.SourcePresence{core.SourceCrowdStrike: {}, core.SourceAgent: {}}
	devices := []core.FleetDevice{
		{ID: "a", Platform: "windows", OS: core.SourceOS{Version: "10.0.26100.7171"}, AppsSource: core.SourceAgent, Sources: both, Vulnerabilities: []core.Vulnerability{
			v("CVE-1", []string{cs, od}, "nvd", "Google Chrome", "Chrome 141"),          // both
			v("CVE-2", []string{od}, "nvd", "Google Chrome", "Google Chrome 141.0"),     // Ordinode only
			v("CVE-3", []string{cs}, "", "", "Chrome 141"),                              // CrowdStrike only, Chrome is scanned
			v("CVE-4", []string{cs}, "", "", "Contoso Widget 2.1"),                      // CrowdStrike only, not covered
			v("CVE-5", []string{cs, od}, "microsoft", "", "Windows 11 10.0.26100.7171"), // OS, both
			v("CVE-6", []string{cs}, "", "", "Java 8 Update 471"),                       // Java: identified, not scanned
		}},
		// No CrowdStrike sensor: not compared.
		{ID: "b", Platform: "macos", AppsSource: core.SourceAgent, Sources: map[core.SourceKind]core.SourcePresence{core.SourceAgent: {}},
			Vulnerabilities: []core.Vulnerability{v("CVE-7", []string{od}, "apple", "", "macOS 15.1")}},
		// CrowdStrike without an app inventory: not compared.
		{ID: "c", Platform: "macos", Sources: map[core.SourceKind]core.SourcePresence{core.SourceCrowdStrike: {}},
			Vulnerabilities: []core.Vulnerability{v("CVE-8", []string{cs}, "", "", "Chrome 141")}},
	}
	c := compareScanners(devices)
	if c == nil || c.Devices != 1 || c.Both != 2 || c.OrdinodeOnly != 1 || c.CrowdStrikeOnly != 1 || c.NotCovered != 2 {
		t.Fatalf("%+v", c)
	}
	if len(c.Products) != 2 || c.Products[0].Product != "Google Chrome" || c.Products[0].Both != 1 || c.Products[0].OrdinodeOnly != 1 || c.Products[0].CrowdStrikeOnly != 1 ||
		c.Products[1].Product != "Windows build 26100" {
		t.Fatalf("products %+v", c.Products)
	}
	if compareScanners(devices[1:2]) != nil {
		t.Fatal("no CrowdStrike data: no comparison")
	}
}
