package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// NOW matches PatchOps' tests.
var now = time.Date(2026, 11, 19, 18, 0, 0, 0, time.UTC)

func sofaFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/sofa-macos-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// cvrfFixture is the CVRF document of PatchOps' feed test.
const cvrfFixture = `{
 "ProductTree": {"FullProductName": [{"ProductID": "11", "Value": "Windows 11 Version 25H2 for x64-based Systems"}, {"ProductID": "99", "Value": "Windows Server 2025"}]},
 "Vulnerability": [
  {"CVE": "CVE-2026-50001", "Title": {"Value": "Windows Kernel Elevation of Privilege"},
   "Threats": [{"Type": 3, "ProductID": ["11"], "Description": {"Value": "Important"}}, {"Type": 1, "Description": {"Value": "Publicly Disclosed:No;Exploited:Yes;"}}],
   "CVSSScoreSets": [{"BaseScore": 7.8, "ProductID": ["11"]}],
   "Remediations": [{"Type": 2, "Description": {"Value": "5070001"}, "FixedBuild": "10.0.26200.9974", "ProductID": ["11"]}, {"Type": 2, "Description": {"Value": "5070009"}, "FixedBuild": "10.0.26100.9974", "ProductID": ["99"]}]},
  {"CVE": "CVE-2026-50002", "Title": {"Value": "Old fix"}, "Threats": [{"Type": 3, "ProductID": ["11"], "Description": {"Value": "Critical"}}],
   "Remediations": [{"Type": 2, "Description": {"Value": "5060001"}, "FixedBuild": "10.0.26200.9457", "ProductID": ["11"]}]}
 ]}`

func TestParseSOFAFixture(t *testing.T) {
	sofa, err := ParseSOFA(sofaFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if sofa[26].Latest != "26.7.3" || sofa[27].Latest != "27.2.1" || sofa[15].Name != "Sequoia 15" {
		t.Fatalf("latest = %+v", LatestMacByMajor(sofa))
	}
	r := sofa[26].Releases[0]
	if r.Version != "26.7.3" || r.Name != "macOS Tahoe 26.7.3" || !reflect.DeepEqual(r.Exploited, []string{"CVE-2026-111497"}) || r.CVEs[0] != "CVE-2026-111497" {
		t.Fatalf("release = %+v", r)
	}
	var found bool
	for _, c := range MacCVEsFor("26.7.1", sofa) {
		if c.CVE == "CVE-2026-111497" {
			found = c.Exploited && c.FixedIn == "26.7.3" && c.Fix == "Update to macOS Tahoe 26.7.3"
		}
	}
	if !found {
		t.Fatal("26.7.1 must be missing CVE-2026-111497 (fixed in 26.7.3)")
	}
	if got := MacCVEsFor("26.7.3", sofa); got == nil || len(got) != 0 {
		t.Fatalf("current Mac has %v", got)
	}
	if got := MacCVEsFor("12.7.6", sofa); got != nil {
		t.Fatal("unknown major must be nil")
	}
	if MacCVEsFor("", sofa) != nil {
		t.Fatal("empty version must be nil")
	}
	if !reflect.DeepEqual(LatestMacByMajor(sofa), map[int]string{15: "15.8.3", 26: "26.7.3", 27: "27.2.1"}) {
		t.Fatal(LatestMacByMajor(sofa))
	}
	if _, err := ParseSOFA([]byte("{")); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestParseSOFAEdgeCases(t *testing.T) {
	sofa, err := ParseSOFA([]byte(`{"OSVersions":[{"OSVersion":"No number"},{"OSVersion":"Tahoe 26","SecurityReleases":[
		{"ProductVersion":"26.2","CVEs":{"CVE-1":{"ActivelyExploited":true},"CVE-2":false,"CVE-3":true},"ActivelyExploitedCVEs":["CVE-9"]},
		{"CVEs":{"CVE-X":true}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(sofa) != 1 || len(sofa[26].Releases) != 1 || sofa[26].Latest != "" {
		t.Fatalf("%+v", sofa)
	}
	r := sofa[26].Releases[0]
	if r.Name != "macOS 26.2" || !reflect.DeepEqual(r.CVEs, []string{"CVE-1", "CVE-2", "CVE-3"}) || !reflect.DeepEqual(r.Exploited, []string{"CVE-9", "CVE-1", "CVE-3"}) {
		t.Fatalf("%+v", r)
	}
}

func TestParseCVRF(t *testing.T) {
	rows, err := ParseCVRF([]byte(cvrfFixture))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %+v (server products must be ignored)", rows)
	}
	r := rows[0]
	if r.Build != 26200 || r.CVE != "CVE-2026-50001" || r.UBR != 9974 || r.KB != "KB5070001" || r.Severity != "high" || !r.Exploited || r.Score == nil || *r.Score != 7.8 || r.Title != "Windows Kernel Elevation of Privilege" {
		t.Fatalf("row = %+v", r)
	}
	if rows[1].Severity != "critical" || rows[1].Exploited || rows[1].Score != nil {
		t.Fatalf("row = %+v", rows[1])
	}
	// Earliest UBR kept, within one document and across months; "KB" prefix normalised.
	later, _ := ParseCVRF([]byte(`{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11 Version 25H2 for x64-based Systems"}]},
		"Vulnerability":[{"CVE":"cve-2026-50001","Remediations":[
		{"Type":2,"Description":{"Value":"KB5080001"},"FixedBuild":"10.0.26200.10001","ProductID":["1"]},
		{"Type":2,"Description":{"Value":"KB5080000"},"FixedBuild":"10.0.26200.9000","ProductID":["1"]},
		{"Type":3,"FixedBuild":"10.0.26200.1","ProductID":["1"]},
		{"Type":2,"FixedBuild":"not a build","ProductID":["1"]}]},
		{"CVE":"ADV-1","Remediations":[{"Type":2,"FixedBuild":"10.0.26200.1","ProductID":["1"]}]}]}`))
	if len(later) != 1 || later[0].UBR != 9000 || later[0].KB != "KB5080000" || later[0].Severity != "medium" || later[0].CVE != "CVE-2026-50001" {
		t.Fatalf("later = %+v", later)
	}
	idx := IndexMSRC(rows, later)
	if idx[26200]["CVE-2026-50001"].UBR != 9000 {
		t.Fatal("index must keep the earliest UBR")
	}
	idx = IndexMSRC(rows)
	if !reflect.DeepEqual(LatestUBRByBuild(idx), map[int]int{26200: 9974}) {
		t.Fatal(LatestUBRByBuild(idx))
	}
	if _, err := ParseCVRF([]byte("[")); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestWindowsCVEsFor(t *testing.T) {
	rows, _ := ParseCVRF([]byte(cvrfFixture))
	idx := IndexMSRC(rows)
	got := WindowsCVEsFor("10.0.26200.9711", idx)
	if len(got) != 1 || got[0].CVE != "CVE-2026-50001" || got[0].FixedIn != "10.0.26200.9974" || got[0].Fix != "Install KB5070001 (build 26200.9974)" {
		t.Fatalf("got %+v", got)
	}
	if got := WindowsCVEsFor("10.0.26200.9400", idx); len(got) != 2 || got[0].CVE != "CVE-2026-50002" {
		t.Fatalf("older: %+v", got)
	}
	if got := WindowsCVEsFor("10.0.26200.9974", idx); got == nil || len(got) != 0 {
		t.Fatal("current build must be clean, not unknown")
	}
	for _, v := range []string{"10.0.26100.1", "10.0.26200", ""} {
		if WindowsCVEsFor(v, idx) != nil {
			t.Fatalf("%q must be unknown", v)
		}
	}
	noKB := IndexMSRC([]MSRCRow{{Build: 1, CVE: "CVE-1", UBR: 5, Severity: "low"}})
	if got := WindowsCVEsFor("10.0.1.1", noKB); got[0].Fix != "Update to build 1.5" {
		t.Fatal(got[0].Fix)
	}
}

func TestParseMSRCUpdates(t *testing.T) {
	data := []byte(`{"value":[
		{"ID":"2026-Oct","DocumentTitle":"October 2026 Security Updates","InitialReleaseDate":"2026-10-14T07:00:00Z","CurrentReleaseDate":"2026-10-20T07:00:00Z","CvrfUrl":"https://x/2026-Oct"},
		{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"https://x/2026-Nov"},
		{"ID":"2019-Jan","InitialReleaseDate":"2019-01-08T08:00:00Z","CvrfUrl":"https://x/old"},
		{"ID":"2026-Dec","InitialReleaseDate":"2026-12-09T08:00:00Z","CvrfUrl":"https://x/future"},
		{"ID":"2026-nov-2","InitialReleaseDate":"2026-11-11T08:00:00Z","CvrfUrl":"https://x/bad-id"},
		{"ID":"2026-Sep","InitialReleaseDate":"2026-09-09T08:00:00Z"},
		{"ID":"2026-Aug","InitialReleaseDate":"garbage","CvrfUrl":"https://x/a"}]}`)
	months, err := ParseMSRCUpdates(data, now, 12)
	if err != nil {
		t.Fatal(err)
	}
	if len(months) != 2 || months[0].ID != "2026-Nov" || months[1].ID != "2026-Oct" {
		t.Fatalf("months = %+v", months)
	}
	if months[0].Revision != "2026-11-10T08:00:00Z" || months[1].Revision != "2026-10-20T07:00:00Z" || months[1].Title != "October 2026 Security Updates" {
		t.Fatalf("months = %+v", months)
	}
	if m, _ := ParseMSRCUpdates(data, now, 1); len(m) != 1 {
		t.Fatalf("1 month window = %+v", m)
	}
}

func TestParseKEV(t *testing.T) {
	kev, err := ParseKEV([]byte(`{"vulnerabilities":[{"cveID":"cve-2026-111497","vendorProject":"Google","product":"Brotli","dateAdded":"2026-10-27","dueDate":"2026-11-17","knownRansomwareCampaignUse":"Known"},{"cveID":"CVE-2026-9"},{"cveID":""}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := core.KEVEntry{CVE: "CVE-2026-111497", Vendor: "Google", Product: "Brotli", DateAdded: "2026-10-27", DueDate: "2026-11-17", Ransomware: true}
	if len(kev) != 2 || kev["CVE-2026-111497"] != want {
		t.Fatalf("kev = %+v", kev)
	}
	if _, err := ParseKEV([]byte("nope")); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

// fakeFeeds is an httptest server serving every feed, with conditional GETs.
type fakeFeeds struct {
	mu       sync.Mutex
	srv      *httptest.Server
	requests []string // path + " " + If-None-Match
	sofa     []byte
	kev      []byte
	updates  string
	cvrf     map[string]string
	status   map[string]int // path -> forced status
	agents   []string
}

func newFakeFeeds(t *testing.T) *fakeFeeds {
	f := &fakeFeeds{status: map[string]int{}, cvrf: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.requests = append(f.requests, r.URL.Path+" "+r.Header.Get("If-None-Match"))
		f.agents = append(f.agents, r.Header.Get("User-Agent"))
		if st, ok := f.status[r.URL.Path]; ok {
			w.WriteHeader(st)
			_, _ = w.Write([]byte("nope"))
			return
		}
		switch {
		case r.URL.Path == "/sofa" || r.URL.Path == "/sofa-mirror":
			if r.Header.Get("If-None-Match") == `"sofa-1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"sofa-1"`)
			_, _ = w.Write(f.sofa)
		case r.URL.Path == "/kev":
			if r.Header.Get("If-None-Match") == `"kev-1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"kev-1"`)
			w.Header().Set("Last-Modified", "Tue, 17 Nov 2026 10:00:00 GMT")
			_, _ = w.Write(f.kev)
		case r.URL.Path == "/updates":
			_, _ = w.Write([]byte(strings.ReplaceAll(f.updates, "BASE", f.srv.URL)))
		case strings.HasPrefix(r.URL.Path, "/redirect/"):
			http.Redirect(w, r, strings.TrimPrefix(r.URL.Path, "/redirect/"), http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/cvrf/"):
			doc, ok := f.cvrf[strings.TrimPrefix(r.URL.Path, "/cvrf/")]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(doc))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeFeeds) urls() URLs {
	return URLs{SOFA: []string{f.srv.URL + "/sofa", f.srv.URL + "/sofa-mirror"}, MSRCUpdates: f.srv.URL + "/updates", KEV: f.srv.URL + "/kev"}
}

func (f *fakeFeeds) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.requests
	f.requests = nil
	return r
}

type memStore struct {
	mu     sync.Mutex
	states map[core.FeedKind][]byte
}

func (m *memStore) GetFeedState(_ context.Context, kind core.FeedKind) (*core.FeedState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.states[kind]
	if !ok {
		return nil, core.ErrNotFound
	}
	var s core.FeedState
	return &s, json.Unmarshal(b, &s)
}

func (m *memStore) PutFeedState(_ context.Context, s *core.FeedState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.states == nil {
		m.states = map[core.FeedKind][]byte{}
	}
	b, err := json.Marshal(s)
	m.states[s.Kind] = b
	return err
}

func statusByKind(t *testing.T, s *Service) map[core.FeedKind]core.FeedStatus {
	t.Helper()
	st, err := s.Statuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[core.FeedKind]core.FeedStatus{}
	for _, x := range st {
		out[x.Kind] = x
	}
	return out
}

// Port of fleet.test.mjs "Apple (SOFA), Microsoft (MSRC) and CISA KEV feeds
// produce OS CVEs and real baselines" (feed half; the posture half is in
// internal/posture).
func TestFeedsProduceOSCVEsAndBaselines(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = sofaFixture(t)
	f.updates = `{"value":[{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Nov"},{"ID":"2019-Jan","InitialReleaseDate":"2019-01-08T08:00:00Z","CvrfUrl":"BASE/cvrf/old"}]}`
	f.cvrf["2026-Nov"] = cvrfFixture
	f.kev = []byte(`{"vulnerabilities":[{"cveID":"CVE-2026-111497","vendorProject":"Google","product":"Brotli","dateAdded":"2026-10-27"}]}`)
	s, err := New(Config{Enabled: true, URLs: f.urls(), Clock: core.NewFixedClock(now), UserAgent: "test-agent"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Due() || s.Ready() {
		t.Fatal("fresh service must be due and not ready")
	}
	if err := s.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	for kind, st := range statusByKind(t, s) {
		if st.State != core.SourceStateOK {
			t.Fatalf("%s: %+v", kind, st.SourceCapability)
		}
	}
	for _, r := range f.take() {
		if strings.Contains(r, "/cvrf/old") {
			t.Fatal("months older than the window must not be downloaded")
		}
	}
	if f.agents[0] != "test-agent" {
		t.Fatal(f.agents)
	}
	b := s.Baselines()
	if !reflect.DeepEqual(b.WinLatestUBRByBuild, map[int]int{26200: 9974}) || b.MacLatestByMajor[26] != "26.7.3" {
		t.Fatalf("baselines = %+v (server products ignored)", b)
	}
	if !s.Ready() || s.Due() || s.Refreshing() || s.Progress() != "" {
		t.Fatal("state after refresh")
	}
	mac := s.OSVulnerabilities("macos", "macOS", "26.7.1")
	var macVuln *core.Vulnerability
	for i := range mac {
		if mac[i].CVE == "CVE-2026-111497" {
			macVuln = &mac[i]
		}
	}
	if macVuln == nil || !macVuln.KEV || macVuln.Severity != "critical" || macVuln.Exploit != "Actively used" || macVuln.Source != "ordinode" || macVuln.Feed != "apple" || macVuln.Product != "macOS 26.7.1" || macVuln.FixedIn != "26.7.3" {
		t.Fatalf("mac vuln = %+v", macVuln)
	}
	for _, v := range mac {
		if v.CVE != "CVE-2026-111497" && v.Severity != "medium" {
			t.Fatalf("non-exploited mac CVE severity = %+v", v)
		}
	}
	if got := s.OSVulnerabilities("macos", "macOS", "27.2.1"); got == nil || len(got) != 0 {
		t.Fatal("current Mac must have zero CVEs")
	}
	if s.OSVulnerabilities("macos", "macOS", "12.7.6") != nil {
		t.Fatal("unknown major must be nil")
	}
	win := s.OSVulnerabilities("windows", "Windows 11", "10.0.26200.9711")
	if len(win) != 1 || win[0].CVE != "CVE-2026-50001" || win[0].KBs[0] != "KB5070001" || win[0].Severity != "critical" || win[0].Product != "Windows 11 10.0.26200.9711" || win[0].Source != "ordinode" || win[0].Feed != "microsoft" {
		t.Fatalf("win = %+v", win)
	}
	if s.OSVulnerabilities("linux", "", "1") != nil {
		t.Fatal("linux")
	}
	if e, ok := s.KEV("cve-2026-111497"); !ok || e.Vendor != "Google" {
		t.Fatal("KEV lookup")
	}
	st := statusByKind(t, s)
	if st[core.FeedKEV].Count != 1 || st[core.FeedApple].Count != 3 || st[core.FeedMicrosoft].SyncMode != "1 of 1 months downloaded, others unchanged" {
		t.Fatalf("statuses = %+v", st)
	}
	if len(st[core.FeedApple].Samples) == 0 || len(st[core.FeedApple].Fields) == 0 {
		t.Fatal("capability samples / fields")
	}
}

// Port of fleet.test.mjs "public feeds: unchanged files are not downloaded
// again and Microsoft months are reused" (state through StateStore + Load).
func TestConditionalGETReuseAfterLoad(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = []byte(`{"OSVersions":[{"OSVersion":"Tahoe 26","Latest":{"ProductVersion":"26.7.3"},"SecurityReleases":[{"ProductVersion":"26.7.3","CVEs":{"CVE-2026-9":false},"ActivelyExploitedCVEs":[]}],` +
		`"SupportedModels":[{"Model":"MacBook Air","Identifiers":{"Mac14,2":"MacBook Air (M2, 2022)"}}]}]}`)
	f.kev = []byte(`{"vulnerabilities":[{"cveID":"CVE-2026-9"}]}`)
	f.updates = `{"value":[{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CurrentReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Nov"}]}`
	f.cvrf["2026-Nov"] = `{"ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows 11 Version 25H2 for x64-based Systems"}]},"Vulnerability":[{"CVE":"CVE-2026-50001","Remediations":[{"Type":2,"Description":{"Value":"5070001"},"FixedBuild":"10.0.26200.9974","ProductID":["1"]}]}]}`
	store := &memStore{}
	first, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: core.NewFixedClock(now)})
	if err := first.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if len(store.states) != 3 {
		t.Fatalf("persisted %d states", len(store.states))
	}
	f.take()

	clock := core.NewFixedClock(now.Add(2 * 24 * time.Hour))
	second, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: clock})
	if err := second.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !second.Ready() {
		t.Fatal("loaded state must be served at once")
	}
	if got := second.OSVulnerabilities("windows", "Windows 11", "10.0.26200.9711"); len(got) != 1 {
		t.Fatal("loaded MSRC data", got)
	}
	if st := statusByKind(t, second); st[core.FeedKEV].State != core.SourceStateOK || st[core.FeedKEV].Count != 1 {
		t.Fatalf("restored capability = %+v", st[core.FeedKEV])
	}
	if !second.Due() {
		t.Fatal("2 days later the feeds are due")
	}
	if err := second.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	reqs := f.take()
	for _, r := range reqs {
		if strings.HasPrefix(r, "/cvrf/") {
			t.Fatal("unchanged month downloaded again")
		}
	}
	if !contains(reqs, `/sofa "sofa-1"`) || !contains(reqs, `/kev "kev-1"`) {
		t.Fatalf("validators not sent: %v", reqs)
	}
	st := statusByKind(t, second)
	if st[core.FeedApple].SyncMode != "unchanged (not downloaded)" || st[core.FeedKEV].SyncMode != "unchanged (not downloaded)" {
		t.Fatalf("sync modes = %+v", st)
	}
	if st[core.FeedMicrosoft].SyncMode != "0 of 1 months downloaded, others unchanged" {
		t.Fatal(st[core.FeedMicrosoft].SyncMode)
	}
	if got := second.OSVulnerabilities("windows", "Windows 11", "10.0.26200.9711"); len(got) != 1 || got[0].CVE != "CVE-2026-50001" {
		t.Fatal(got)
	}
	if got := second.OSVulnerabilities("macos", "", "26.7.1"); len(got) != 1 || !got[0].KEV {
		t.Fatal(got)
	}
	// Due is false right after the refresh; Load of a fresh service also isn't due.
	third, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: clock})
	_ = third.Load(context.Background())
	if third.Due() {
		t.Fatal("just refreshed state must not be due")
	}
	if err := third.Refresh(context.Background(), false); err != nil || len(f.take()) != 0 {
		t.Fatal("not due: no requests")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestMSRCMonthRevisedAndFailedMonths(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = []byte(`{"OSVersions":[]}`)
	f.kev = []byte(`{"vulnerabilities":[]}`)
	f.updates = `{"value":[{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Nov"},{"ID":"2026-Oct","InitialReleaseDate":"2026-10-14T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Oct"}]}`
	f.cvrf["2026-Nov"] = cvrfFixture
	f.cvrf["2026-Oct"] = `{"Vulnerability":[]}`
	clock := core.NewFixedClock(now)
	s, _ := New(Config{Enabled: true, URLs: f.urls(), Clock: clock, MSRCMonths: 3})
	_ = s.Refresh(context.Background(), true)
	f.take()

	// November revised, October unavailable: November downloaded again, the
	// older October copy kept, error reported but state ok.
	f.updates = strings.Replace(f.updates, `"CvrfUrl":"BASE/cvrf/2026-Nov"`, `"CurrentReleaseDate":"2026-11-12T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Nov"`, 1)
	f.updates = strings.Replace(f.updates, `"CvrfUrl":"BASE/cvrf/2026-Oct"`, `"CurrentReleaseDate":"2026-10-20T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Oct"`, 1)
	f.status["/cvrf/2026-Oct"] = http.StatusBadGateway
	_ = s.Refresh(context.Background(), true)
	reqs := f.take()
	if !contains(reqs, "/cvrf/2026-Nov ") {
		t.Fatalf("revised month not downloaded: %v", reqs)
	}
	st := statusByKind(t, s)[core.FeedMicrosoft]
	if st.State != core.SourceStateOK || !strings.Contains(st.Error, "2026-Oct") || !strings.Contains(st.Error, "502") || st.SyncMode != "1 of 2 months downloaded, others unchanged" {
		t.Fatalf("status = %+v", st.SourceCapability)
	}
	if len(s.msrcMonths) != 2 {
		t.Fatal("older copy of the failed month must be kept")
	}
	// Every month failing with nothing indexed is an error.
	s2, _ := New(Config{Enabled: true, URLs: f.urls(), Clock: clock})
	f.status["/cvrf/2026-Nov"] = http.StatusInternalServerError
	_ = s2.Refresh(context.Background(), true)
	if st := statusByKind(t, s2)[core.FeedMicrosoft]; st.State != core.SourceStateError {
		t.Fatalf("status = %+v", st.SourceCapability)
	}
}

// Port of fleet.test.mjs "feed outages are reported per source and never
// break posture".
func TestFeedOutageReportedPerFeed(t *testing.T) {
	f := newFakeFeeds(t)
	for _, p := range []string{"/sofa", "/sofa-mirror", "/updates", "/kev"} {
		f.status[p] = http.StatusServiceUnavailable
	}
	clock := core.NewFixedClock(now)
	store := &memStore{}
	s, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: clock, MSRCMonths: 3})
	if err := s.Refresh(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	st := statusByKind(t, s)
	if st[core.FeedApple].State != core.SourceStateError || !strings.HasPrefix(st[core.FeedApple].Error, "Apple feed unavailable: ") {
		t.Fatalf("apple = %+v", st[core.FeedApple])
	}
	if !strings.Contains(st[core.FeedMicrosoft].Error, "503") || !strings.Contains(st[core.FeedKEV].Error, "CISA KEV unavailable") {
		t.Fatalf("statuses = %+v", st)
	}
	if s.Ready() || len(store.states) != 0 {
		t.Fatal("nothing ready, nothing persisted")
	}
	if s.OSVulnerabilities("macos", "", "26.1") != nil || s.Baselines().MacLatestByMajor == nil {
		t.Fatal("no data must mean nil CVEs and empty baselines")
	}
	if s.Due() {
		t.Fatal("failed feeds wait 30 minutes")
	}
	clock.Advance(31 * time.Minute)
	if !s.Due() {
		t.Fatal("failed feeds are retried after 30 minutes")
	}
	// One feed down: the others still work.
	delete(f.status, "/kev")
	f.kev = []byte(`{"vulnerabilities":[{"cveID":"CVE-1"}]}`)
	_ = s.Refresh(context.Background(), false)
	if st := statusByKind(t, s); st[core.FeedKEV].State != core.SourceStateOK || st[core.FeedApple].State != core.SourceStateError || !s.Ready() {
		t.Fatalf("statuses = %+v", st)
	}
	if len(store.states) != 1 {
		t.Fatalf("only the working feed is persisted, got %d", len(store.states))
	}
}

func TestSOFAFallbackMirrorAndSizeLimit(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = sofaFixture(t)
	f.status["/sofa"] = http.StatusInternalServerError
	f.status["/updates"] = http.StatusNotFound
	f.kev = []byte(`{"vulnerabilities":[]}`)
	s, _ := New(Config{Enabled: true, URLs: f.urls(), Clock: core.NewFixedClock(now)})
	_ = s.Refresh(context.Background(), true)
	if st := statusByKind(t, s)[core.FeedApple]; st.State != core.SourceStateOK || st.SyncMode != "downloaded" {
		t.Fatalf("mirror: %+v", st)
	}
	if s.sofaETag != "" {
		t.Fatal("validators are only kept for the primary URL")
	}
	res, err := s.get(context.Background(), f.srv.URL+"/sofa-mirror", time.Second, 100, "", "")
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("size limit: %v %v", res, err)
	}
}

func TestDisabledNeverRefreshes(t *testing.T) {
	f := newFakeFeeds(t)
	s, err := New(Config{Enabled: false, URLs: f.urls(), Store: &memStore{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if s.Ready() || s.Due() || len(f.take()) != 0 {
		t.Fatal("disabled feeds must be neither ready nor due, and never touch the network")
	}
	for _, st := range statusByKind(t, s) {
		if st.State != core.SourceStateDisabled {
			t.Fatal(st)
		}
	}
}

func TestNewValidates(t *testing.T) {
	for _, m := range []int{-1, 37} {
		if _, err := New(Config{MSRCMonths: m}); !errors.Is(err, core.ErrInvalid) {
			t.Fatal(m, err)
		}
	}
	s, _ := New(Config{RefreshInterval: time.Minute})
	if s.cfg.RefreshInterval != time.Hour || s.cfg.MSRCMonths != 12 || s.urls.KEV != DefaultURLs().KEV || s.http.Timeout != 180*time.Second {
		t.Fatalf("defaults = %+v", s.cfg)
	}
}

func TestConcurrentRefreshWaits(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = sofaFixture(t)
	f.updates = `{"value":[]}`
	f.kev = []byte(`{"vulnerabilities":[]}`)
	s, _ := New(Config{Enabled: true, URLs: f.urls(), Clock: core.NewFixedClock(now)})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = s.Refresh(context.Background(), false) }()
	}
	wg.Wait()
	if n := len(f.take()); n != 3 {
		t.Fatalf("requests = %d, want one refresh (3)", n)
	}
	if !s.Ready() {
		t.Fatal("an empty but successful MSRC list still counts as data")
	}
}

// Review F2-5: CvrfUrl values from the updates list were fetched wherever
// they pointed (any scheme, any host, following redirects).
func TestMSRCCvrfURLMustStayOnMSRC(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = w.Write([]byte(cvrfFixture))
	}))
	t.Cleanup(evil.Close)
	f := newFakeFeeds(t)
	f.sofa = []byte(`{"OSVersions":[]}`)
	f.kev = []byte(`{"vulnerabilities":[]}`)
	f.updates = `{"value":[
		{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"` + evil.URL + `/cvrf/2026-Nov"},
		{"ID":"2026-Oct","InitialReleaseDate":"2026-10-14T08:00:00Z","CvrfUrl":"BASE/redirect/` + url.PathEscape(evil.URL+"/cvrf/2026-Oct") + `"},
		{"ID":"2026-Sep","InitialReleaseDate":"2026-09-09T08:00:00Z","CvrfUrl":"http://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Sep"},
		{"ID":"2026-Aug","InitialReleaseDate":"2026-08-12T08:00:00Z","CvrfUrl":"file:///etc/passwd"},
		{"ID":"2026-Jul","InitialReleaseDate":"2026-07-08T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Jul"}]}`
	f.cvrf["2026-Jul"] = cvrfFixture
	s, _ := New(Config{Enabled: true, URLs: f.urls(), Clock: core.NewFixedClock(now), MSRCMonths: 6})
	_ = s.Refresh(context.Background(), true)
	if n := evilHits.Load(); n != 0 {
		t.Fatalf("foreign host fetched %d times", n)
	}
	st := statusByKind(t, s)[core.FeedMicrosoft]
	if st.State != core.SourceStateOK || len(s.msrcMonths) != 1 || !strings.Contains(st.Error, "not an MSRC URL") {
		t.Fatalf("status = %+v months=%d", st.SourceCapability, len(s.msrcMonths))
	}
	for _, c := range []struct {
		raw  string
		want bool
	}{
		{"https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Nov", true},
		{"https://msrc.microsoft.com/x", true},
		{"https://API.MSRC.microsoft.com:443/x", true},
		{"http://api.msrc.microsoft.com/x", false},
		{"https://api.msrc.microsoft.com.evil.com/x", false},
		{"https://evil.com/?https://api.msrc.microsoft.com", false},
		{"https://user@evil.com/x", false},
		{"https://api.msrc.microsoft.com:8443/x", false},
	} {
		s2, _ := New(Config{Enabled: true, Clock: core.NewFixedClock(now)})
		if got := s2.allowedCVRF(c.raw); got != c.want {
			t.Errorf("allowedCVRF(%q) = %v", c.raw, got)
		}
	}
}

func TestParseSOFASupportedModels(t *testing.T) {
	doc := `{"OSVersions":[
	 {"OSVersion":"Tahoe 26","Latest":{"ProductVersion":"26.2"},"SecurityReleases":[],
	  "SupportedModels":[{"Model":"MacBook Air","Identifiers":{"Mac14,2":"MacBook Air (M2, 2022)"}}]},
	 {"OSVersion":"Sequoia 15","Latest":{"ProductVersion":"15.7.3"},"SecurityReleases":[],
	  "SupportedModels":[{"Model":"MacBook Air","Identifiers":{"Mac14,2":"MacBook Air (M2, 2022)","MacBookAir9,1":"MacBook Air (Retina, 13-inch, 2020)"}}]},
	 {"OSVersion":"Monterey 12","Latest":{"ProductVersion":"12.7.6"},"SecurityReleases":[],
	  "SupportedModels":[{"Model":"MacBook Pro","Identifiers":{"MacBookPro11,4":"MacBook Pro (15-inch, Mid 2015)"}}]}]}`
	sofa, err := ParseSOFA([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	m := MacModelMajors(sofa)
	if !reflect.DeepEqual(m["mac14,2"], []int{26, 15}) || !reflect.DeepEqual(m["macbook air (m2, 2022)"], []int{26, 15}) ||
		!reflect.DeepEqual(m["macbookair9,1"], []int{15}) || !reflect.DeepEqual(m["macbookpro11,4"], []int{12}) {
		t.Fatalf("models = %v", m)
	}
	if got := MacModelMajors(SOFAData{26: {Latest: "26.2"}}); got != nil {
		t.Fatalf("no models = %v", got)
	}
}

// Live after the #27 deploy: the SOFA state saved by the previous version
// had no model lists and the feed answered "304 Not Modified", so the
// models were never parsed (model_data false). Saved state without models
// is downloaded again without validators.
func TestSOFAStateWithoutModelsIsDownloadedAgain(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = sofaModelsFixture(t)
	f.kev = []byte(`{"vulnerabilities":[]}`)
	f.updates = `{"value":[]}`
	old, _ := json.Marshal(SOFAData{26: {Name: "Tahoe 26", Latest: "26.7.3", Releases: []SOFARelease{}}})
	store := &memStore{}
	_ = store.PutFeedState(context.Background(), &core.FeedState{Kind: core.FeedApple, ETag: `"sofa-1"`, FetchedAt: &now, Data: old})
	_ = store.PutFeedState(context.Background(), &core.FeedState{Kind: core.FeedKEV, FetchedAt: &now, Data: json.RawMessage(`[]`)})
	_ = store.PutFeedState(context.Background(), &core.FeedState{Kind: core.FeedMicrosoft, FetchedAt: &now, Data: json.RawMessage(`{}`)})
	s, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: core.NewFixedClock(now.Add(time.Hour))})
	if err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.Baselines().MacModelMajors != nil || !s.Ready() || !s.Due() {
		t.Fatal("old state without models: served, and due at once")
	}
	if err := s.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if reqs := f.take(); !contains(reqs, "/sofa ") {
		t.Fatalf("SOFA must be fetched without validators: %v", reqs)
	}
	m := s.Baselines().MacModelMajors
	if !reflect.DeepEqual(m["macbookpro14,1"], []int{13, 12}) || !reflect.DeepEqual(m["mac17,3"], []int{27, 26}) ||
		!reflect.DeepEqual(m["macbook air (13-inch, m4, 2025)"], []int{27, 26, 15}) {
		t.Fatalf("models = %v %v %v", m["macbookpro14,1"], m["mac17,3"], m["macbook air (13-inch, m4, 2025)"])
	}
	// Saved again with models: not due right away, next refresh conditional.
	second, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: core.NewFixedClock(now.Add(time.Hour))})
	_ = second.Load(context.Background())
	if second.Baselines().MacModelMajors == nil || second.Due() {
		t.Fatal("models restored, not due")
	}
	_ = second.Refresh(context.Background(), true)
	if reqs := f.take(); !contains(reqs, `/sofa "sofa-1"`) {
		t.Fatalf("validators not sent: %v", reqs)
	}
}

// sofaModelsFixture: the live SOFA v1 feed's OSVersions (macOS 12 to 27)
// with their SupportedModels as published, security releases left out.
func sofaModelsFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/sofa-macos-models-sample.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
