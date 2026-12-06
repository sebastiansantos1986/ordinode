package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Descriptions as Google and Mozilla publish them (CVE List records).
const (
	descChrome        = "Type Confusion in V8 in Google Chrome prior to 131.0.6778.85 allowed a remote attacker to potentially exploit heap corruption via a crafted HTML page. (Chromium security severity: High)"
	descChromeWindows = "Incorrect handle provided in unspecified circumstances in Mojo in Google Chrome on Windows prior to 134.0.6998.177 allowed a remote attacker to perform a sandbox escape via a malicious file. (Chromium security severity: High)"
	descChromeAndroid = "Inappropriate implementation in Autofill in Google Chrome on Android prior to 131.0.6778.69 allowed a remote attacker to perform UI spoofing via a crafted HTML page. (Chromium security severity: Medium)"
	descFirefox2ESR   = "Certain WebGL operations on Apple silicon M series devices could have lead to an out-of-bounds write and memory corruption due to a flaw in Apple's GPU driver.  \n*This bug only affected the application on Apple M series hardware. Other platforms were unaffected.* This vulnerability affects Firefox < 133, Firefox ESR < 128.5, Firefox ESR < 115.18, Thunderbird < 133, Thunderbird < 128.5, and Thunderbird < 115.18."
	descFirefox1ESR   = "A double-free issue could have occurred in `sec_pkcs7_decoder_start_decrypt()` when handling an error path. Under specific conditions, the same symmetric key could have been freed twice, potentially leading to memory corruption. This vulnerability affects Firefox < 133, Thunderbird < 133, Firefox ESR < 128.7, and Thunderbird < 128.7."
	descFirefoxIOS    = "The URL bar could be spoofed. This vulnerability affects Firefox for iOS < 133."
	descThunderbird   = "A crafted message could crash the client. This vulnerability affects Thunderbird < 133 and Thunderbird < 128.5."
)

func TestDeriveRanges(t *testing.T) {
	for _, c := range []struct {
		name, desc string
		want       map[string][]vrange
	}{
		{"chrome", descChrome, map[string][]vrange{"chrome": {{EE: "131.0.6778.85"}}}},
		{"chrome on Windows", descChromeWindows, map[string][]vrange{"chrome": {{EE: "134.0.6998.177", Platforms: []string{"windows"}}}}},
		{"chrome on Android", descChromeAndroid, nil},
		{"two Chrome versions", "X in Google Chrome prior to 131.0.6778.85 and Y in Google Chrome prior to 130.0.6723.116 allowed ...", nil},
		{"firefox and two ESR lines", descFirefox2ESR, map[string][]vrange{"firefox": {{EE: "133"}},
			"firefox-esr": {{SI: "128", EE: "128.5"}, {SI: "115", EE: "115.18"}}}},
		{"firefox and one ESR line", descFirefox1ESR, map[string][]vrange{"firefox": {{EE: "133"}}, "firefox-esr": {{EE: "128.7"}}}},
		{"firefox for iOS", descFirefoxIOS, nil},
		{"thunderbird only", descThunderbird, nil},
		// Two-item lists use "and" without a comma (as descThunderbird).
		{"firefox and thunderbird", "A crash. This vulnerability affects Firefox < 137 and Thunderbird < 137.", map[string][]vrange{"firefox": {{EE: "137"}}}},
		{"ESR and firefox", "A crash. This vulnerability affects Firefox ESR < 128.5 and Firefox < 133.", map[string][]vrange{"firefox": {{EE: "133"}}, "firefox-esr": {{EE: "128.5"}}}},
		{"another vendor", "A flaw in Microsoft Edge (Chromium-based) prior to 131.0.2903.70 allows ...", nil},
		{"no fixed version", "Use after free in Google Chrome allowed a remote attacker ...", nil},
	} {
		if got := deriveRanges(c.desc); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	// Bounded: a huge description is read only so far.
	if got := deriveRanges(strings.Repeat("x", 10000) + descChrome); got != nil {
		t.Errorf("past maxDescRead: %+v", got)
	}
}

func recentVuln(id, published, status, desc string, configured bool) string {
	cfg := `[]`
	if configured {
		cfg = `[{"nodes":[{"operator":"OR","cpeMatch":[` + m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding", "131.0.6778.85") + `]}]}]`
	}
	d, _ := json.Marshal(desc)
	return fmt.Sprintf(`{"cve":{"id":%q,"published":%q,"vulnStatus":%q,"descriptions":[{"lang":"en","value":%s}],"metrics":{},"configurations":%s}}`,
		id, published, status, d, cfg)
}

func TestParseNVDRecentAndMerge(t *testing.T) {
	cutoff := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	body := nvdJSON(5, 0,
		recentVuln("CVE-2026-1001", "2026-11-20T10:00:00.000", "Awaiting Analysis", descChrome, false),
		recentVuln("CVE-2026-1002", "2026-11-21T10:00:00.000", "Received", descFirefox2ESR, false),
		recentVuln("CVE-2026-1003", "2026-11-22T10:00:00.000", "Analyzed", descChrome, true),
		recentVuln("CVE-2026-1004", "2026-11-22T10:00:00.000", "Rejected", descChrome, false),
		recentVuln("CVE-2026-1005", "2026-11-22T10:00:00.000", "Deferred", descThunderbird, false))
	_, derived, settled, err := parseNVDRecent(body, cutoff)
	if err != nil {
		t.Fatal(err)
	}
	c := derived["chrome"]["CVE-2026-1001"]
	if c == nil || c.Derived != derivedFromDescription || c.Severity != core.SeverityHigh || !reflect.DeepEqual(c.ByCPE["google:chrome"], []vrange{{EE: "131.0.6778.85"}}) {
		t.Fatalf("chrome %+v", c)
	}
	if derived["firefox"]["CVE-2026-1002"] == nil || len(derived["firefox-esr"]["CVE-2026-1002"].ByCPE["mozilla:firefox_esr"]) != 2 {
		t.Fatalf("firefox %+v", derived)
	}
	if derived["chrome"]["CVE-2026-1003"] != nil || derived["chrome"]["CVE-2026-1004"] != nil || !settled["CVE-2026-1003"] || !settled["CVE-2026-1004"] || len(derived) != 3 {
		t.Fatalf("analyzed / rejected: %v %v", derived, settled)
	}

	// Merge: NVD's own ranges win; a settled CVE's derived entry goes.
	real := &appCVE{ID: "CVE-2026-1001", ByCPE: map[string][]vrange{"google:chrome": {{EE: "131.0.6778.86"}}}}
	stale := &appCVE{ID: "CVE-2026-1003", Derived: derivedFromDescription, ByCPE: map[string][]vrange{"google:chrome": {{EE: "1"}}}}
	products := map[string]map[string]*appCVE{"chrome": {"CVE-2026-1001": real, "CVE-2026-1003": stale}}
	mergeDerived(products, derived, settled)
	if products["chrome"]["CVE-2026-1001"] != real || products["chrome"]["CVE-2026-1003"] != nil || products["firefox"]["CVE-2026-1002"] == nil {
		t.Fatalf("merge %+v", products)
	}
}

// The refresh runs the recent queries after the CPE queries; their CVEs
// match installed apps and the diagnostic says where the range came from.
func TestServiceDerivedFromDescription(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/epss" {
			w.Write(epssGz("CVE-2025-0001,0.5,0.99"))
			return
		}
		q := r.URL.Query()
		queries = append(queries, r.URL.RawQuery)
		switch {
		case q.Get("keywordSearch") == "Google Chrome" && q.Get("pubStartDate") != "" && q.Get("pubEndDate") != "":
			w.Write(nvdJSON(1, 0, recentVuln("CVE-2026-1001", "2026-11-20T10:00:00.000", "Awaiting Analysis", descChrome, false)))
		case q.Get("keywordSearch") == "Firefox":
			w.Write(nvdJSON(1, 0, recentVuln("CVE-2026-1002", "2026-11-21T10:00:00.000", "Received", descFirefox2ESR, false)))
		default:
			w.Write(nvdJSON(0, 0))
		}
	}))
	defer srv.Close()
	s := New(Config{Enabled: true, Store: &memStore{m: map[core.FeedKind]*core.FeedState{}}, URLs: URLs{NVD: srv.URL + "/nvd", EPSS: srv.URL + "/epss"},
		Clock: &clock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err := s.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if last := queries[len(queries)-1]; !strings.Contains(last, "keywordSearch=Firefox") || !strings.Contains(last, "pubStartDate=2026-08-06") {
		t.Fatalf("recent queries last, 119-day window: %s", last)
	}
	chrome := core.SourceApp{Name: "Google Chrome", Version: "131.0.6778.69"}
	if vs := s.AppVulnerabilities("windows", chrome); len(vs) != 1 || vs[0].CVE != "CVE-2026-1001" || vs[0].FixedIn != "131.0.6778.85" {
		t.Fatalf("chrome %+v", vs)
	}
	if vs := s.AppVulnerabilities("windows", core.SourceApp{Name: "Google Chrome", Version: "131.0.6778.85"}); len(vs) != 0 {
		t.Fatalf("fixed chrome %+v", vs)
	}
	if vs := s.AppVulnerabilities("macos", core.SourceApp{Name: "Mozilla Firefox ESR", Version: "128.4.0"}); len(vs) != 1 || vs[0].FixedIn != "128.5" {
		t.Fatalf("esr %+v", vs)
	}
	if vs := s.AppVulnerabilities("macos", core.SourceApp{Name: "Mozilla Firefox ESR", Version: "128.5.0"}); len(vs) != 0 {
		t.Fatalf("fixed esr %+v", vs)
	}
	_, _, ev := s.ExplainApp("windows", chrome, []string{"CVE-2026-1001"})
	if len(ev) != 1 || !ev[0].Matched || ev[0].Derived != "derived from description" || !strings.Contains(ev[0].Ranges[0], "(derived from description)") ||
		!strings.Contains(ev[0].Reason, "derived from description") {
		t.Fatalf("evidence %+v", ev)
	}
}
