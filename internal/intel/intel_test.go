package intel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

func TestMatchProduct(t *testing.T) {
	cases := map[string]string{
		"Google Chrome":                   "chrome",
		"Google Chrome.app":               "chrome",
		"Mozilla Firefox (x64 en-US)":     "firefox",
		"Firefox":                         "firefox",
		"Mozilla Firefox ESR (x64 en-US)": "firefox-esr",
		"zoom.us":                         "zoom",
		"Zoom Workplace (64-bit)":         "zoom",
		"Zoom Outlook Plugin":             "",
		"7-Zip 24.08 (x64)":               "7zip",
		"Notepad++ (64-bit x64)":          "notepadpp",
		"Git":                             "git",
		"GitHub Desktop":                  "",
		"Adobe Acrobat Reader (64-bit)":   "acrobat-reader",
		"Adobe Acrobat (64-bit)":          "acrobat",
		"Microsoft Edge WebView2 Runtime": "",
		"Microsoft Edge":                  "edge",
		"Slack":                           "slack",
		"Slackware tool":                  "",
	}
	for name, want := range cases {
		got := ""
		if p := vulnscan.MatchName(name); p != nil && len(p.CPEs) > 0 {
			got = p.ID
		}
		if got != want {
			t.Errorf("%q: got %q want %q", name, got, want)
		}
	}
	if v := vulnscan.CleanVersion("6.2.11 (45591)"); v != "6.2.11" {
		t.Errorf("cleanVersion %q", v)
	}
}

func nvdJSON(total, start int, vulns ...string) []byte {
	return []byte(fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":%d,"totalResults":%d,"vulnerabilities":[%s]}`, len(vulns), start, total, strings.Join(vulns, ",")))
}

func vuln(id, published, status string, score float64, matches ...string) string {
	return fmt.Sprintf(`{"cve":{"id":%q,"published":%q,"vulnStatus":%q,
"descriptions":[{"lang":"es","value":"x"},{"lang":"en","value":"Use after free in %s."}],
"metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":1.0,"baseSeverity":"LOW"}},{"type":"Primary","cvssData":{"baseScore":%v,"baseSeverity":"HIGH"}}]},
"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[%s]}]}]}}`, id, published, status, id, score, strings.Join(matches, ","))
}

func m(criteria string, kv ...string) string {
	b := map[string]any{"vulnerable": true, "criteria": criteria}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i]] = kv[i+1]
	}
	out, _ := json.Marshal(b)
	return string(out)
}

func TestParseNVD(t *testing.T) {
	cutoff := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	body := nvdJSON(4, 0,
		vuln("CVE-2025-0001", "2025-02-01T10:00:00.000", "Analyzed", 8.8,
			m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding", "133.0.6943.53"),
			m("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*")),
		vuln("CVE-2025-0002", "2025-03-01T10:00:00.000", "Rejected", 9.0, m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding", "1")),
		vuln("CVE-2019-0003", "2019-03-01T10:00:00.000", "Analyzed", 9.0, m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding", "80")),
		vuln("CVE-2025-0004", "2025-04-01T10:00:00.000", "Analyzed", 5.0, m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*")),
	)
	page, entries, dropped, err := parseNVD(body, "google:chrome", cutoff)
	if err != nil || page.TotalResults != 4 || len(entries) != 4 {
		t.Fatalf("%v %+v %d", err, page, len(entries))
	}
	e := entries["CVE-2025-0001"]
	if e == nil || e.Score != 8.8 || e.Severity != core.SeverityHigh || len(e.Ranges) != 1 || e.Ranges[0].EE != "133.0.6943.53" || e.Published != "2025-02-01" || !strings.HasPrefix(e.Desc, "Use after free") {
		t.Fatalf("entry %+v", e)
	}
	for _, id := range []string{"CVE-2025-0002", "CVE-2019-0003", "CVE-2025-0004"} {
		if entries[id] != nil {
			t.Errorf("%s should be dropped: %+v", id, entries[id])
		}
	}
	if !dropped["CVE-2025-0002"] || !dropped["CVE-2019-0003"] || dropped["CVE-2025-0004"] {
		t.Errorf("rejected and old CVEs are dropped for every CPE, a range-less one only has no data: %v", dropped)
	}
	// Escaped product names.
	_, entries, _, _ = parseNVD(nvdJSON(1, 0, vuln("CVE-2025-1000", "2025-01-01T00:00:00", "Analyzed", 7,
		m(`cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.6:*:*:*:*:*:*:*`))), `notepad-plus-plus:notepad\+\+`, cutoff)
	if e := entries["CVE-2025-1000"]; e == nil || e.Ranges[0].Exact != "8.6" {
		t.Fatalf("escaped cpe %+v", e)
	}
}

func TestRanges(t *testing.T) {
	r := vrange{SI: "120", EE: "133.0.6943.53"}
	for v, want := range map[string]bool{"119.9": false, "120": true, "133.0.6943.52": true, "133.0.6943.53": false, "134": false} {
		if r.Contains(v) != want {
			t.Errorf("%s: %v", v, !want)
		}
	}
	if !(vrange{EI: "6.1.5"}).Contains("6.1.5") || (vrange{SE: "6.1"}).Contains("6.1") {
		t.Error("inclusive/exclusive bounds")
	}
}

func epssGz(lines ...string) []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte("#model_version:v2025.03.14,score_date:2026-12-03T12:55:00Z\ncve,epss,percentile\n" + strings.Join(lines, "\n") + "\n"))
	w.Close()
	return b.Bytes()
}

func TestParseEPSS(t *testing.T) {
	m, date, err := parseEPSS(bytes.NewReader(epssGz("CVE-2025-0001,0.94,0.999", "CVE-2025-9999,0.0004,0.1")))
	if err != nil || date != "2026-12-03" || len(m) != 1 || m["CVE-2025-0001"].Score != 0.94 {
		t.Fatalf("%v %q %+v", err, date, m)
	}
	if _, _, err := parseEPSS(bytes.NewReader([]byte("nope"))); err == nil {
		t.Fatal("non-gzip accepted")
	}
}

type memStore struct {
	mu sync.Mutex
	m  map[core.FeedKind]*core.FeedState
}

func (s *memStore) GetFeedState(_ context.Context, k core.FeedKind) (*core.FeedState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.m[k]; ok {
		c := *st
		return &c, nil
	}
	return nil, core.ErrNotFound
}
func (s *memStore) PutFeedState(_ context.Context, st *core.FeedState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := *st
	s.m[st.Kind] = &c
	return nil
}

type clock struct{ t time.Time }

func (c *clock) Now() time.Time { return c.t }

func TestServiceRefresh(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/epss" {
			w.Write(epssGz("CVE-2025-0001,0.5,0.99"))
			return
		}
		q := r.URL.Query()
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		if q.Get("virtualMatchString") != "cpe:2.3:a:google:chrome" {
			w.Write(nvdJSON(0, 0))
			return
		}
		if q.Get("lastModStartDate") != "" {
			// Incremental: CVE-2025-0001 got rejected, a new one appears.
			w.Write(nvdJSON(2, 0,
				vuln("CVE-2025-0001", "2025-02-01T10:00:00", "Rejected", 8.8),
				vuln("CVE-2025-0005", "2025-06-01T10:00:00", "Analyzed", 9.8, m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndExcluding", "140.0"))))
			return
		}
		// Full load in two pages.
		if q.Get("startIndex") == "0" {
			w.Write(nvdJSON(2, 0, vuln("CVE-2025-0001", "2025-02-01T10:00:00", "Analyzed", 8.8,
				m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionStartIncluding", "130", "versionEndExcluding", "133.0.6943.53"))))
			return
		}
		w.Write(nvdJSON(2, 1, vuln("CVE-2025-0002", "2025-02-02T10:00:00", "Analyzed", 4.3,
			m("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "versionEndIncluding", "131.0.9999"))))
	}))
	defer srv.Close()
	clk := &clock{t: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)}
	store := &memStore{m: map[core.FeedKind]*core.FeedState{}}
	slept := 0
	cfg := Config{Enabled: true, Store: store, URLs: URLs{NVD: srv.URL + "/nvd", EPSS: srv.URL + "/epss"}, Clock: clk,
		Sleep: func(context.Context, time.Duration) error { slept++; return nil }}
	s := New(cfg)
	if !s.Due() {
		t.Fatal("a new service is due")
	}
	if err := s.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if slept == 0 {
		t.Error("NVD requests must be paced")
	}
	chrome := core.SourceApp{Name: "Google Chrome", Version: "131.0.6778.85"}
	vs := s.AppVulnerabilities("macos", chrome)
	if len(vs) != 2 || vs[0].CVE != "CVE-2025-0001" || vs[0].FixedIn != "133.0.6943.53" || vs[0].EPSS == nil || *vs[0].EPSS != 0.5 ||
		vs[0].Remediation[0] != "Update Google Chrome to 133.0.6943.53 or later" || vs[1].FixedIn != "" {
		t.Fatalf("vulns %+v", vs)
	}
	if got := s.AppVulnerabilities("macos", core.SourceApp{Name: "Google Chrome", Version: "133.0.6943.53"}); len(got) != 0 {
		t.Fatalf("patched version flagged: %+v", got)
	}
	if got := s.AppVulnerabilities("macos", core.SourceApp{Name: "Notes", Version: "1"}); got != nil {
		t.Fatal("unknown app")
	}
	st, _ := s.Statuses(context.Background())
	if st[0].State != core.SourceStateOK || st[0].Count != 2 || st[1].Count != 1 {
		t.Fatalf("status %+v", st)
	}
	if s.Due() {
		t.Fatal("not due right after a refresh")
	}

	// Restart from the store, then an incremental sync a day later.
	s2 := New(cfg)
	if err := s2.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s2.AppVulnerabilities("macos", chrome)) != 2 || s2.Due() {
		t.Fatal("restored state")
	}
	clk.t = clk.t.Add(25 * time.Hour)
	if !s2.Due() {
		t.Fatal("due after the interval")
	}
	if err := s2.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	vs = s2.AppVulnerabilities("macos", chrome)
	if len(vs) != 2 || vs[0].CVE != "CVE-2025-0002" || vs[1].CVE != "CVE-2025-0005" {
		t.Fatalf("after incremental %+v", vs)
	}
	mu.Lock()
	last := ""
	for _, q := range queries {
		if strings.Contains(q, "virtualMatchString=cpe%3A2.3%3Aa%3Agoogle%3Achrome") {
			last = q // the last Chrome CPE query (recent keyword queries follow)
		}
	}
	mu.Unlock()
	if !strings.Contains(last, "lastModStartDate") {
		t.Fatalf("second sync should be incremental: %s", last)
	}
}

func TestDisabled(t *testing.T) {
	s := New(Config{})
	if s.Due() || s.Refresh(context.Background(), true) != nil {
		t.Fatal("disabled service does nothing")
	}
	st, _ := s.Statuses(context.Background())
	if st[0].State != core.SourceStateDisabled {
		t.Fatal(st)
	}
}

// TestScannerFixture runs the NVD side of Ordinode's scanner on a
// recorded-shape NVD CVE API 2.0 page (testdata/nvd-secure-client.json):
// a Windows-only CVE ("running on" Windows), a CVE for two CPEs of one
// product, an iOS/Android-only CVE and a CVE without a version range.
func TestScannerFixture(t *testing.T) {
	body, err := os.ReadFile("testdata/nvd-secure-client.json")
	if err != nil {
		t.Fatal(err)
	}
	cutoff := time.Date(2023, 12, 1, 0, 0, 0, 0, time.UTC)
	_, entries, dropped, err := parseNVD(body, "cisco:secure_client", cutoff)
	if err != nil || len(entries) != 4 {
		t.Fatalf("%v %d", err, len(entries))
	}
	if e := entries["CVE-2025-20206"]; e == nil || len(e.Ranges) != 1 || strings.Join(e.Ranges[0].Platforms, ",") != "windows" || e.Score != 7.8 {
		t.Fatalf("windows-only CVE: %+v", e)
	}
	if e := entries["CVE-2024-20337"]; e == nil || len(e.Ranges) != 1 || e.Ranges[0].Platforms != nil || e.Ranges[0].EE != "5.1.2.42" {
		t.Fatalf("plain CVE (the AnyConnect CPE belongs to the other query): %+v", e)
	}
	if entries["CVE-2024-20391"] != nil || entries["CVE-2025-20999"] != nil || len(dropped) != 0 {
		t.Fatal("mobile-only and range-less CVEs have no data")
	}
	_, any, _, _ := parseNVD(body, "cisco:anyconnect_secure_mobility_client", cutoff)
	if e := any["CVE-2024-20337"]; e == nil || e.Ranges[0].EE != "4.10.08025" {
		t.Fatalf("anyconnect CPE: %+v", e)
	}

	// Serve it as the NVD API for both CPEs of the product and scan
	// inventory entries the way agents report them.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/epss" {
			w.Write(epssGz("CVE-2025-20206,0.0004,0.1", "CVE-2024-20337,0.012,0.8"))
			return
		}
		switch r.URL.Query().Get("virtualMatchString") {
		case "cpe:2.3:a:cisco:secure_client", "cpe:2.3:a:cisco:anyconnect_secure_mobility_client":
			w.Write(body)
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
	for _, p := range s.Products() {
		if p.ID == "secure-client" && p.CVEs != 2 {
			t.Fatalf("secure client CVEs: %+v (a second CPE must not erase the first one's)", p)
		}
	}
	ids := func(vs []core.Vulnerability) string {
		var out []string
		for _, v := range vs {
			out = append(out, v.CVE+"@"+v.FixedIn)
		}
		return strings.Join(out, " ")
	}
	win := core.SourceApp{Name: "Cisco Secure Client - AnyConnect VPN", Version: "5.1.0.136", Publisher: "Cisco Systems, Inc."}
	if got := ids(s.AppVulnerabilities("windows", win)); got != "CVE-2024-20337@5.1.2.42 CVE-2025-20206@5.1.8.105" {
		t.Fatalf("windows 5.1.0.136: %s", got)
	}
	mac := core.SourceApp{Name: "Cisco Secure Client", Version: "5.1.0.136", BundleID: "com.cisco.secureclient.gui"}
	if got := ids(s.AppVulnerabilities("macos", mac)); got != "CVE-2024-20337@5.1.2.42" {
		t.Fatalf("macOS gets no Windows-only CVE: %s", got)
	}
	if got := s.AppVulnerabilities("windows", core.SourceApp{Name: "Cisco Secure Client", Version: "5.1.12.146", Publisher: "Cisco Systems, Inc."}); len(got) != 0 {
		t.Fatalf("current version: %+v", got)
	}
	old := core.SourceApp{Name: "Cisco AnyConnect Secure Mobility Client", Version: "4.10.07061", Publisher: "Cisco Systems, Inc."}
	vs := s.AppVulnerabilities("windows", old)
	if ids(vs) != "CVE-2024-20337@4.10.08025" || vs[0].App != "Cisco Secure Client (AnyConnect)" || vs[0].EPSS == nil || vs[0].Severity != core.SeverityHigh {
		t.Fatalf("anyconnect 4.10: %+v", vs)
	}
	if got := s.AppVulnerabilities("windows", core.SourceApp{Name: "Cisco Secure Client", Version: "5.0.1", Publisher: "Contoso"}); got != nil {
		t.Fatal("another vendor's app")
	}
}
