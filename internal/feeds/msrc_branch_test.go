package feeds

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Issue #15: MSRC rows per product and servicing branch, with recorded-shape
// CVRF documents (testdata/msrc-cvrf-*.json: real CVRF 3.0 field layout,
// product names and remediation subtypes; numbers made up).

func readRows(t *testing.T, name string) []MSRCRow {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ParseCVRF(data)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func rowOf(rows []MSRCRow, build int, cve string) (MSRCRow, bool) {
	for _, r := range rows {
		if r.Build == build && r.CVE == cve {
			return r, true
		}
	}
	return MSRCRow{}, false
}

func cveSet(list []WindowsCVE) string {
	var ids []string
	for _, c := range list {
		ids = append(ids, c.CVE)
	}
	return strings.Join(ids, ",")
}

func TestParseCVRFProductRowsAndBranches(t *testing.T) {
	rows := readRows(t, "msrc-cvrf-2026-nov-sample.json")
	// Cumulative update wins over a hotpatch with a lower UBR; product kept.
	r, ok := rowOf(rows, 26100, "CVE-2026-60001")
	if !ok || r.UBR != 9711 || r.KB != "KB5072001" || r.Hotpatch || !strings.HasPrefix(r.Product, "Windows 11 Version 24H2") || !r.Exploited {
		t.Fatalf("24H2 row = %+v", r)
	}
	// 25H2 listed with the 24H2 build: counts for 26200 at the same UBR.
	if r, ok := rowOf(rows, 26200, "CVE-2026-60004"); !ok || r.UBR != 9711 || r.Product != "Windows 11 Version 25H2 for x64-based Systems" {
		t.Fatalf("25H2 sibling-build row = %+v %v", r, ok)
	}
	// A Windows 10 product never leaks into a Windows 11 build; a
	// multi-build FixedBuild picks the product's own build.
	if _, ok := rowOf(rows, 26100, "CVE-2026-60005"); ok {
		t.Fatal("Windows 10 row leaked into build 26100")
	}
	if r, ok := rowOf(rows, 19045, "CVE-2026-60005"); !ok || r.UBR != 7417 {
		t.Fatalf("multi-build FixedBuild = %+v %v", r, ok)
	}
	// Hotpatch-only CVE kept and marked; Server-only CVE dropped.
	if r, ok := rowOf(rows, 26100, "CVE-2026-60006"); !ok || !r.Hotpatch || r.UBR != 9650 {
		t.Fatalf("hotpatch-only row = %+v %v", r, ok)
	}
	if _, ok := rowOf(rows, 26100, "CVE-2026-60007"); ok {
		t.Fatal("Server-only CVE indexed for clients")
	}
	// A release the table does not know (26H2) is taken from FixedBuild.
	if _, ok := rowOf(rows, 26300, "CVE-2026-60001"); !ok {
		t.Fatal("26H2 row missing")
	}
	if b, ok := ProductBuild("Windows 10 for x64-based Systems"); !ok || b != 10240 {
		t.Fatal(b, ok)
	}
	if _, ok := ProductBuild("Windows 11 Version 26H2 for x64-based Systems"); ok {
		t.Fatal("26H2 must be unknown (taken from the data)")
	}
}

func TestIndexMSRCServicingBranch(t *testing.T) {
	idx := IndexMSRCMonths(map[string][]MSRCRow{
		"2026-Nov": readRows(t, "msrc-cvrf-2026-nov-sample.json"),
		"2026-Mar": readRows(t, "msrc-cvrf-2026-mar-revised-sample.json"),
	})
	// 26200 at 9500: the four November CVEs; CVE-2026-30002 (25H2 row
	// revised to 9711) is fixed since 8000 by the 24H2/25H2 update;
	// CVE-2026-30003 is not listed for 25H2 and is not added.
	got := WindowsCVEsFor("10.0.26200.9500", idx)
	if cveSet(got) != "CVE-2026-60001,CVE-2026-60002,CVE-2026-60003,CVE-2026-60004" {
		t.Fatalf("26200.9500: %s", cveSet(got))
	}
	r := idx[26200]["CVE-2026-30002"]
	if r.UBR != 8000 || r.ListedUBR != 9711 || r.Via != 26100 || r.ViaMonth != "2026-Mar" || r.KB != "KB5060001" {
		t.Fatalf("branch row = %+v", r)
	}
	if _, ok := idx[26200]["CVE-2026-30003"]; ok {
		t.Fatal("CVE added to a build MSRC does not list it for")
	}
	// 26300 (26H2) shares KB and UBR with 26200 on 3 CVEs: same branch,
	// so the revised CVE-2026-30001 row (listed 9711) is fixed since 8000.
	got = WindowsCVEsFor("10.0.26300.9500", idx)
	if cveSet(got) != "CVE-2026-60001,CVE-2026-60002,CVE-2026-60003" {
		t.Fatalf("26300.9500: %s", cveSet(got))
	}
	if r := idx[26300]["CVE-2026-30001"]; r.UBR != 8000 || r.ListedUBR != 9711 {
		t.Fatalf("26300 row = %+v", r)
	}
	if b := servicingBranches(idx)[26300]; len(b) != 2 || b[0] != 26100 || b[1] != 26200 {
		t.Fatalf("branch of 26300 = %v", b)
	}
	// Windows 10 is its own branch: a 26200 PC is never compared with a
	// 19045 fix (issue #15 display report), and vice versa.
	for _, c := range WindowsCVEsFor("10.0.26200.1", idx) {
		if !strings.HasPrefix(c.FixedIn, "10.0.26200.") {
			t.Fatalf("26200 matched against %s", c.FixedIn)
		}
	}
	if got := WindowsCVEsFor("10.0.19045.7400", idx); cveSet(got) != "CVE-2026-60001,CVE-2026-60002,CVE-2026-60003,CVE-2026-60005" || got[0].FixedIn != "10.0.19045.7417" {
		t.Fatalf("19045: %s", cveSet(got))
	}
	// Hotpatch: LCU UBR for cumulative-update PCs; hotpatch-only CVE by its own UBR.
	if got := WindowsCVEsFor("10.0.26100.9700", idx); cveSet(got) != "CVE-2026-60001,CVE-2026-60002,CVE-2026-60003,CVE-2026-60004" {
		t.Fatalf("26100.9700: %s", cveSet(got))
	}
	if l := LatestUBRByBuild(idx); l[26100] != 9711 || l[26200] != 9711 {
		t.Fatalf("latest = %v (hotpatch rows must not count)", l)
	}
}

func TestExplainOSWindows(t *testing.T) {
	idx := IndexMSRCMonths(map[string][]MSRCRow{
		"2026-Nov": readRows(t, "msrc-cvrf-2026-nov-sample.json"),
		"2026-Mar": readRows(t, "msrc-cvrf-2026-mar-revised-sample.json"),
	})
	s := &Service{msrc: idx, msrcMonths: map[string]msrcMonthState{"2026-Nov": {}, "2026-Mar": {}}}
	ev := s.ExplainOS("windows", "10.0.26200.9500", []string{"CVE-2026-60001", "cve-2026-30002", "CVE-2026-30003", "CVE-2026-60007"})
	if !ev[0].Matched || ev[0].KB != "KB5072001" || ev[0].Month != "2026-Nov" || ev[0].FixedIn != "10.0.26200.9711" || ev[0].Product == "" {
		t.Fatalf("open = %+v", ev[0])
	}
	if ev[1].Matched || ev[1].ViaBuild != 26100 || ev[1].ListedFixedIn != "10.0.26200.9711" || !strings.Contains(ev[1].Reason, "same servicing branch") {
		t.Fatalf("branch = %+v", ev[1])
	}
	if ev[2].Matched || len(ev[2].OtherBuilds) != 1 || ev[2].OtherBuilds[0] != "10.0.26100.8000" {
		t.Fatalf("other build = %+v", ev[2])
	}
	if ev[3].Matched || !strings.Contains(ev[3].Reason, "Server-only") {
		t.Fatalf("server = %+v", ev[3])
	}
	sum := s.OSFeedSummary("windows", "10.0.26200.9500")
	if !sum.Known || sum.Open != 4 || sum.Latest != "10.0.26200.9711" || sum.Months != 2 || len(sum.Fixes) != 1 || sum.Fixes[0].CVEs != 4 || sum.Fixes[0].Month != "2026-Nov" {
		t.Fatalf("summary = %+v", sum)
	}
	if unknown := s.OSFeedSummary("windows", "10.0.26500.1"); unknown.Known {
		t.Fatal("unknown build")
	}
	if ev := s.ExplainOS("windows", "10.0.26200", []string{"CVE-2026-60001"}); ev[0].Matched || !strings.Contains(ev[0].Reason, "no build and UBR") {
		t.Fatal(ev[0])
	}
}

func TestExplainOSMac(t *testing.T) {
	sofa, err := ParseSOFA(sofaFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{sofa: sofa}
	var cve, fixed string
	for _, line := range sofa {
		if len(line.Releases) > 1 && len(line.Releases[0].CVEs) > 0 {
			cve, fixed = line.Releases[0].CVEs[0], line.Releases[0].Version
			break
		}
	}
	if cve == "" {
		t.Skip("fixture has no release with CVEs")
	}
	older := fixed[:strings.LastIndex(fixed, ".")+1] + "0"
	ev := s.ExplainOS("macos", older, []string{cve})
	if !ev[0].Matched || ev[0].FixedIn == "" {
		t.Fatalf("%s on %s: %+v", cve, older, ev[0])
	}
	if sum := s.OSFeedSummary("macos", older); !sum.Known || sum.Open == 0 {
		t.Fatalf("summary %+v", sum)
	}
}

// A month parsed by an older parser is downloaded again even when MSRC did
// not revise it (rows gain product names and branch checks).
func TestMSRCMonthReparsedAfterParserChange(t *testing.T) {
	f := newFakeFeeds(t)
	f.sofa = sofaFixture(t)
	f.kev = []byte(`{"vulnerabilities":[]}`)
	f.updates = `{"value":[{"ID":"2026-Nov","InitialReleaseDate":"2026-11-10T08:00:00Z","CurrentReleaseDate":"2026-11-10T08:00:00Z","CvrfUrl":"BASE/cvrf/2026-Nov"}]}`
	data, _ := os.ReadFile("testdata/msrc-cvrf-2026-nov-sample.json")
	f.cvrf["2026-Nov"] = string(data)
	store := &memStore{}
	old := `{"2026-Nov":{"revision":"2026-11-10T08:00:00Z","rows":[{"b":26200,"c":"CVE-2026-60001","u":9711,"s":"high"}]}}`
	_ = store.PutFeedState(context.Background(), &core.FeedState{Kind: core.FeedMicrosoft, Data: []byte(old)})
	s, _ := New(Config{Enabled: true, Store: store, URLs: f.urls(), Clock: core.NewFixedClock(now)})
	if err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if !contains(f.take(), "/cvrf/2026-Nov ") {
		t.Fatal("month of the old parser not downloaded again")
	}
	ev := s.ExplainOS("windows", "10.0.26200.9500", []string{"CVE-2026-60001"})
	if ev[0].Product != "Windows 11 Version 25H2 for x64-based Systems" {
		t.Fatalf("re-parsed row = %+v", ev[0])
	}
}

// Echo review (false negatives): a sibling's fix only ever lowers a build's
// fixing UBR to an earlier fix of the same branch; two builds sharing KB
// and UBR on fewer than 3 CVEs are not one branch; a CVE fixed later on a
// sibling never makes an earlier-listed build look fixed sooner.
func TestIndexMSRCBranchNeverHidesOpenCVE(t *testing.T) {
	row := func(build int, cve string, ubr int, kb string) MSRCRow {
		return MSRCRow{Build: build, CVE: cve, UBR: ubr, KB: kb, Severity: "high"}
	}
	idx := IndexMSRCMonths(map[string][]MSRCRow{
		"2026-Oct": {row(26100, "CVE-A", 7000, "KB1"), row(28000, "CVE-B", 500, "KB9"), row(26200, "CVE-B", 500, "KB9")},
		"2026-Nov": {row(26200, "CVE-A", 7171, "KB2"), row(26100, "CVE-C", 7171, "KB2"), row(26200, "CVE-C", 7300, "KB3"),
			row(28000, "CVE-D", 600, "KB10"), row(26200, "CVE-D", 7171, "KB2"), row(26200, "CVE-E", 7171, "KB2"), row(28000, "CVE-E", 700, "KB11")},
	})
	open := func(version, cve string) bool {
		for _, c := range WindowsCVEsFor(version, idx) {
			if c.CVE == cve {
				return true
			}
		}
		return false
	}
	if open("10.0.26200.7100", "CVE-A") || !open("10.0.26200.6900", "CVE-A") {
		t.Error("CVE-A: 26200 fixed since the 24H2/25H2 update 7000, open before it")
	}
	if !open("10.0.26100.7100", "CVE-C") || open("10.0.26100.7171", "CVE-C") || open("10.0.26200.7200", "CVE-C") || !open("10.0.26200.7100", "CVE-C") {
		t.Error("CVE-C: the earlier sibling fix lowers 26200 to 7171; 26100 is never raised")
	}
	// 28000 shares KB and UBR with 26200 on one CVE only: not a branch.
	if !open("10.0.28000.550", "CVE-D") || !open("10.0.28000.650", "CVE-E") {
		t.Error("28000 must not borrow 26200's UBRs")
	}
	if open("10.0.19045.1", "CVE-A") {
		t.Error("a CVE is never added to a build MSRC does not list it for")
	}
}
