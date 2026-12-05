package web

import (
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// criteriaHarness loads criteria.js under node with a stub window.Ordinode
// and runs body (JavaScript using C = window.OrdinodeCriteria and INPUT,
// the parsed stdin JSON). It returns stdout.
func criteriaHarness(t *testing.T, body string, input any) []byte {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := fs.ReadFile(FS(), "criteria.js")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lib := filepath.Join(dir, "criteria.js")
	if err := os.WriteFile(lib, src, 0o600); err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(input)
	script := "global.window = { Ordinode: { h: function () {}, clear: function () {}, get: function () { return Promise.reject(new Error('offline')); } } };\n" +
		"require(" + strconvQuote(lib) + ");\n" +
		"var C = window.OrdinodeCriteria;\n" +
		"var INPUT = JSON.parse(require('fs').readFileSync(0, 'utf8'));\n" + body
	cmd := exec.Command(node, "-e", script)
	cmd.Stdin = strings.NewReader(string(in))
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("node: %v\n%s", err, ee.Stderr)
		}
		t.Fatalf("node: %v", err)
	}
	return out
}

func strconvQuote(s string) string { b, _ := json.Marshal(s); return string(b) }

type critSample struct {
	Rows  []map[string]string `json:"rows"`
	Match string              `json:"match"`
	Query string              `json:"query"`
}

// TestCriteriaQueriesParseAndRoundTrip writes every criterion and operator
// (with every listed value, and awkward text with quotes, commas and
// parentheses) as a query, checks the query engine parses it, and checks
// the parsed tree reads back into the same rows, alone and combined with
// "all" and "any".
func TestCriteriaQueriesParseAndRoundTrip(t *testing.T) {
	gen := `
var samples = [];
function vals(spec, opId) {
  switch (spec.kind) {
    case 'select': return spec.options.map(function (o) { return o[0]; });
    case 'rule': return ['CrowdStrike Falcon', 'Okta Verify'];
    case 'app': return ['Google Chrome', 'Ann "B" app (x), or y'];
    case 'version': return ['10.0.26100', '9.75'];
    case 'number': return ['0', '7'];
    case 'days': return ['14'];
    case 'list': return opId === 'in' || opId === 'not_in' ? ['7171, 7262', '9911'] : ['7171'];
    default: return ['LT-0', 'Ann O"Neil', "it's (a, b) or c", 'or'];
  }
}
C.criteria().forEach(function (c) {
  var group = [];
  c.ops.forEach(function (op) {
    var vs = op.none ? [''] : vals(c.value, op.id);
    vs.forEach(function (v) {
      var row = { crit: c.id, op: op.id, value: v, value2: c.value2 ? '1.2 beta' : '' };
      samples.push({ rows: [row], match: 'all', query: C.toQuery([row], 'all') });
      group.push(row);
    });
  });
  var two = [group[0], { crit: 'platform', op: 'is', value: 'macos', value2: '' }];
  samples.push({ rows: two, match: 'all', query: C.toQuery(two, 'all') });
  samples.push({ rows: two, match: 'any', query: C.toQuery(two, 'any') });
  if (group.length > 1) samples.push({ rows: group.slice(0, 4), match: 'any', query: C.toQuery(group.slice(0, 4), 'any') });
});
samples.push({ rows: [], match: 'all', query: C.toQuery([], 'all') });
process.stdout.write(JSON.stringify(samples));
`
	var samples []critSample
	if err := json.Unmarshal(criteriaHarness(t, gen, nil), &samples); err != nil {
		t.Fatal(err)
	}
	if len(samples) < 150 {
		t.Fatalf("only %d samples", len(samples))
	}
	type parsed struct {
		Clauses json.RawMessage     `json:"clauses"`
		Rows    []map[string]string `json:"rows"`
		Match   string              `json:"match"`
		Query   string              `json:"query"`
	}
	var back []parsed
	for _, s := range samples {
		q, err := query.Parse(s.Query)
		if err != nil {
			t.Errorf("%v: query %q does not parse: %v", s.Rows, s.Query, err)
			continue
		}
		b, _ := json.Marshal(q)
		back = append(back, parsed{Clauses: b, Rows: s.Rows, Match: s.Match, Query: s.Query})
	}
	check := `
var bad = [];
INPUT.forEach(function (p) {
  // The rows read back write the same query (two rows can mean the
  // same thing: "updates waiting: any" and "more than 0").
  var st = C.fromClauses(p.clauses);
  var got = st ? C.toQuery(st.rows, st.match) : 'null';
  if (got !== p.query) bad.push(p.query + '\n   reads back as ' + got + ' ' + JSON.stringify(st));
});
process.stdout.write(JSON.stringify(bad));
`
	var bad []string
	if err := json.Unmarshal(criteriaHarness(t, check, back), &bad); err != nil {
		t.Fatal(err)
	}
	for _, b := range bad {
		t.Errorf("round trip: %s", b)
	}
}

// Saved queries written before the builder (Ordinode search, the default
// dashboards, the console's links) open as rows; ones it cannot show do not.
func TestCriteriaReadsSavedQueries(t *testing.T) {
	cases := map[string]string{
		"os:macos encrypted:no":                 "Platform is macOS and Disk encrypted is No",
		"os:windows release:11 seen:<7d":        "Platform is Windows and OS release is “11” and Last check-in within the last 7 days",
		`app:"Google Chrome"`:                   "Application “Google Chrome” is installed (name contains)",
		"crowdstrike.seen:<1d intune.seen:>14d": "Last CrowdStrike report within the last 1 days and Last Intune sync more than 14 days ago",
		"user:sebastian":                        "User (name or email) contains “sebastian”",
		"risk:critical,high":                    "Risk level is Critical or high",
		"source:jamf":                           "Seen by includes Jamf",
		"os:windows release:11 seen:<7d intune.patch:!9911,9968,7711":                                                                   "Platform is Windows and OS release is “11” and Last check-in within the last 7 days and Windows patch level (Intune) is none of “9911, 9968, 7711”",
		"e/ Device f/ Platform = windows f/ OSRelease = 11 f/ LastSeenAt < 7d not r/ ( e/ MissingPatch )":                               "Platform is Windows and OS release is “11” and Last check-in within the last 7 days and Missing Windows update is missing no tracked update",
		"e/ Device f/ Platform = macos f/ LastSeenAt < 30d r/ ( e/ SoftwareRule f/ Name = \"CrowdStrike Falcon\" f/ Status = missing )": "Platform is macOS and Last check-in within the last 30 days and Required software (Device rules) “CrowdStrike Falcon” is missing",
		"e/ Device f/ Platform = windows f/ ExploitedCVEs = 0 f/ CriticalCVEs > 0":                                                      "Platform is Windows and Number of exploited vulnerabilities is “0” and Number of critical vulnerabilities is more than “0”",
		"e/ Device f/ OpenCVEs exists f/ CriticalCVEs = 0":                                                                              "Number of open vulnerabilities is known and Number of critical vulnerabilities is “0”",
		"e/ Device r/ ( e/ Vulnerability f/ Source contains_all (crowdstrike, ordinode) )":                                              "Vulnerabilities has a vulnerability found by both CrowdStrike and Ordinode",
		"e/ Device f/ LastSeenAt > 30d or e/ Device f/ Encrypted = false":                                                               "Last check-in more than 30 days ago or Disk encrypted is No",
		"e/ Device":                      "All computers",
		"e/ Device f/ Encrypted = false": "Disk encrypted is No",
		// Not representable: OR mixed with AND, fields the builder does not offer.
		"os:macos (encrypted:no OR firewall:no)": "",
		"e/ Device f/ HighestCVSS > 9":           "",
		"name:LT-* os:windows":                   "Computer name starts with “LT-” and Platform is Windows",
	}
	type in struct {
		Clauses json.RawMessage `json:"clauses"`
		Src     string          `json:"src"`
	}
	var input []in
	for src := range cases {
		q, err := query.Parse(src)
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		b, _ := json.Marshal(q)
		input = append(input, in{Clauses: b, Src: src})
	}
	out := criteriaHarness(t, `
var res = {};
INPUT.forEach(function (p) { var st = C.fromClauses(p.clauses); res[p.src] = st ? C.rowsText(st.rows, st.match) : ''; });
process.stdout.write(JSON.stringify(res));
`, input)
	var got map[string]string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for src, want := range cases {
		if got[src] != want {
			t.Errorf("%q:\n got  %q\n want %q", src, got[src], want)
		}
	}
}
