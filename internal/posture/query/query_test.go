package query

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// NOW matches PatchOps' tests (2026-11-19T18:00:00Z).
var now = time.Date(2026, 11, 19, 18, 0, 0, 0, time.UTC)

func daysAgo(d float64) *time.Time {
	t := now.Add(-time.Duration(d * float64(24*time.Hour)))
	return &t
}

func bp(b bool) *bool { return &b }

// fleetDevice is PatchOps' fleetDevice() fixture of the "Cyclops queries" tests.
func fleetDevice(name string, mod func(d *core.FleetDevice)) core.FleetDevice {
	d := core.FleetDevice{
		Hostname: name, Platform: "windows", OS: core.SourceOS{Version: "10.0.26100.7171"}, LastCheckIn: daysAgo(1), Ownership: "company",
		Sources: map[core.SourceKind]core.SourcePresence{
			core.SourceIntune: {LastCheckIn: daysAgo(1)}, core.SourceCrowdStrike: {LastCheckIn: daysAgo(1)},
		},
		CrowdStrike: &core.SensorInfo{ProductType: "Workstation"},
		Apps:        []core.SourceApp{}, User: core.SourceUser{Name: "A", Email: "a@x.com"}, UserGroups: []string{},
	}
	if mod != nil {
		mod(&d)
	}
	return d
}

func names(t *testing.T, src string, devices []core.FleetDevice) []string {
	t.Helper()
	q, err := Parse(src)
	if err != nil {
		t.Fatalf("Parse(%q): %v", src, err)
	}
	out := []string{}
	for _, i := range Run(q, devices, now) {
		out = append(out, devices[i].Hostname)
	}
	sort.Strings(out)
	return out
}

func TestErrorWrapsInvalid(t *testing.T) {
	err := error(&Error{Msg: "Expected an operator", Position: 4})
	if !errors.Is(err, core.ErrInvalid) || err.Error() != "Expected an operator (at character 5)" {
		t.Fatal(err)
	}
	if (&Error{Msg: "x", Position: -1}).Error() != "x" {
		t.Fatal("no position")
	}
}

func TestParseAndRun(t *testing.T) {
	q, err := Parse(`e/ Device f/ Platform = windows f/ LastSeenAt < 7d`)
	if err != nil {
		t.Fatal(err)
	}
	seen := now.Add(-48 * time.Hour)
	devices := []core.FleetDevice{
		{ID: "a", Platform: "windows", LastCheckIn: &seen},
		{ID: "b", Platform: "macos", LastCheckIn: &seen},
	}
	if got := Run(q, devices, now); len(got) != 1 || got[0] != 0 {
		t.Fatalf("Run = %v", got)
	}
}

// Port of fleet.test.mjs "Cyclops queries: nested relations, negation, OR
// groups and aliases".
func TestCyclopsNestedRelationsNegationOrGroupsAliases(t *testing.T) {
	forcepoint := `e/ Device f/ CrowdstrikeFalconHostType = Workstation f/ CrowdStrikeFalconLastSeenAt < 7d f/ OSType = windows r/ ( e/ Software f/ Name contains "Forcepoint Agent 30." ) !r/ ( e/ User r/ ( e/ Group f/ EntityName = "GRP-Intune-Users-France-Finland" ) )`
	fp := []core.SourceApp{{Name: "Forcepoint Agent 30.9.750"}}
	devices := []core.FleetDevice{
		fleetDevice("keep", func(d *core.FleetDevice) { d.Apps = fp }),
		fleetDevice("excluded-group", func(d *core.FleetDevice) {
			d.Apps = fp
			d.UserGroups = []string{"GRP-Intune-Users-France-Finland"}
		}),
		fleetDevice("old-agent", func(d *core.FleetDevice) { d.Apps = []core.SourceApp{{Name: "Forcepoint Agent 29.1"}} }),
		fleetDevice("server", func(d *core.FleetDevice) { d.Apps = fp; d.CrowdStrike = &core.SensorInfo{ProductType: "Server"} }),
	}
	if got := names(t, forcepoint, devices); !reflect.DeepEqual(got, []string{"keep"}) {
		t.Fatalf("forcepoint = %v", got)
	}

	orGroup := `e/ device f/ DiscoveredBy = Intune f/ IntuneManagedDeviceOwnerType = company f/ LastSeenAt < 7d f/ OSType = windows (f/ DiscoveredBy = "CrowdStrike Falcon" OR f/ CrowdstrikeFalconLastSeenAt > 7d)`
	noFalcon := fleetDevice("no-falcon", func(d *core.FleetDevice) {
		d.Sources = map[core.SourceKind]core.SourcePresence{core.SourceIntune: {LastCheckIn: daysAgo(1)}}
	})
	staleFalcon := fleetDevice("stale-falcon", func(d *core.FleetDevice) {
		d.Sources = map[core.SourceKind]core.SourcePresence{core.SourceIntune: {LastCheckIn: daysAgo(1)}, core.SourceCrowdStrike: {LastCheckIn: daysAgo(20)}}
	})
	if got := names(t, orGroup, []core.FleetDevice{fleetDevice("ok", nil), noFalcon, staleFalcon}); !reflect.DeepEqual(got, []string{"ok", "stale-falcon"}) {
		t.Fatalf("or group = %v", got)
	}

	epm := `e/ Device f/  CrowdstrikeFalconHostType = Workstation  f/ LastSeenAt  < 7d  f/ OSType = windows r/ ( e/ Software ( f/ EntityName contains "Privilege Management") OR (f/ EntityName contains "PrivilegeManagement"))`
	if got := names(t, epm, []core.FleetDevice{fleetDevice("a", func(d *core.FleetDevice) { d.Apps = []core.SourceApp{{Name: "PrivilegeManagement"}} }), fleetDevice("b", nil)}); len(got) != 1 {
		t.Fatalf("epm = %v", got)
	}

	q, _ := Parse(forcepoint)
	if d := Describe(q); !regexp.MustCompile(`^Windows workstations, .*Forcepoint Agent 30\..*excluding devices whose user is in group`).MatchString(d) {
		t.Fatalf("describe = %q", d)
	}
	if _, err := Parse("e/ Device ( f/ Platform = windows"); err == nil || !strings.Contains(err.Error(), ")") {
		t.Fatalf("unclosed group: %v", err)
	}
}

// Port of fleet.test.mjs "query errors point at the problem".
func TestQueryErrorsPointAtTheProblem(t *testing.T) {
	cases := []struct {
		src  string
		want string
		pos  int
	}{
		{"e/ Device f/ Nope = 1", `Unknown field "Nope".*character 14`, 13},
		{"e/ Laptop", `Unknown entity`, 0},
		{"e/ Device f/ Platform windows", `Expected an operator`, 22},
		{"e/ Device r/ ( e/ App f/ Name = x", `Expected "\)"`, 33},
		{"e/ App f/ Name = x", `must start with "e/ Device"`, 0},
		{"e/ Device r/ ( e/ Device )", `no related Device`, 25},
		{"e/ Device f/", `field name`, 12},
		{"e/ Device f/ Platform = 'windows", `Unclosed quote`, 24},
		{"e/ Device f/ Hostname in (a, b", `Unclosed value list`, 25},
		{"e/ Device f/ Platform =", `Missing value`, 23},
		{"e/ Device ( )", `Empty parentheses`, 10},
		{"e/ Device r/ ( e/ App ) or", `Expected a condition after "OR"`, 26},
		{"e/ Device f/ Encrypted = maybe", `is not true or false`, 25},
		{"e/ Device f/ Encrypted < true", `not supported for true/false`, 25},
		{"e/ Device f/ RiskScore > high", `is not a number`, 25},
		{"e/ Device f/ LastSeenAt < soon", `is not a date or duration`, 26},
		{"e/ Device f/ Platform = windows ) x", `Unexpected text "\) x"`, 32},
		{"", `Type a search`, 0}, // Ordinode search (simple.go) handles non-e/ text
	}
	for _, c := range cases {
		_, err := Parse(c.src)
		var qe *Error
		if !errors.As(err, &qe) {
			t.Fatalf("%q: want *Error, got %v", c.src, err)
		}
		if !regexp.MustCompile(c.want).MatchString(err.Error()) {
			t.Errorf("%q: error %q does not match %q", c.src, err, c.want)
		}
		if qe.Position != c.pos {
			t.Errorf("%q: position %d, want %d (%v)", c.src, qe.Position, c.pos, err)
		}
		if !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%q: not ErrInvalid", c.src)
		}
	}
}

func TestOperatorsPerType(t *testing.T) {
	enc := true
	score := 9.8
	d := fleetDevice("WIN-1", func(d *core.FleetDevice) {
		d.Encrypted = &enc
		d.RiskScore = 28
		d.Apps = []core.SourceApp{{Name: "Google Chrome", Version: "142.0.7444.59", Publisher: "Google LLC"}}
		d.Vulnerabilities = []core.Vulnerability{{CVE: "CVE-2026-1", Severity: "critical", Score: &score, KEV: true, Sources: []string{"crowdstrike", "microsoft"}, KBs: []string{"KB5070001"}}}
		d.VulnSummary = &core.VulnSummary{Total: 1, Critical: 1, Exploited: 1, MaxScore: &score}
		d.Sources[core.SourceAgent] = core.SourcePresence{}
	})
	empty := core.FleetDevice{Hostname: "EMPTY", Platform: "macos"}
	devices := []core.FleetDevice{d, empty}
	cases := []struct {
		q    string
		want []string
	}{
		// string
		{"e/ Device f/ Hostname = win-1", []string{"WIN-1"}},
		{"e/ Device f/ Hostname != win-1", []string{"EMPTY"}},
		{"e/ Device f/ Hostname contains IN-", []string{"WIN-1"}},
		{"e/ Device f/ Hostname ~ in-1", []string{"WIN-1"}},
		{"e/ Device f/ Hostname not_contains IN-", []string{"EMPTY"}},
		{"e/ Device f/ Hostname starts_with win", []string{"WIN-1"}},
		{"e/ Device f/ Hostname ends_with PTY", []string{"EMPTY"}},
		{"e/ Device f/ Hostname in (x, 'win-1')", []string{"WIN-1"}},
		{`e/ Device f/ Hostname not_in ("win-1")`, []string{"EMPTY"}},
		{"e/ Device f/ Hostname contains_any (zz, pty)", []string{"EMPTY"}},
		{"e/ Device f/ Hostname contains_all (w, 1)", []string{"WIN-1"}},
		{"e/ Device f/ Email exists", []string{"WIN-1"}},
		{"e/ Device f/ Email not_exists", []string{"EMPTY"}},
		{"e/ Device f/ Hostname > m", []string{"WIN-1"}},
		{"e/ Device f/ Platform = win", []string{"WIN-1"}},
		{"e/ Device f/ Platform = osx", []string{"EMPTY"}},
		{"e/ Device f/ Hostname = “WIN-1”", []string{"WIN-1"}},
		// number
		{"e/ Device f/ RiskScore = 28", []string{"WIN-1"}},
		{"e/ Device f/ RiskScore >= 28", []string{"WIN-1"}},
		{"e/ Device f/ RiskScore < 28", []string{"EMPTY"}},
		{"e/ Device f/ OSBuild > 26000", []string{"WIN-1"}},
		{"e/ Device f/ OSBuild != 1", []string{"EMPTY", "WIN-1"}},
		{"e/ Device f/ OSRelease = 11", []string{"WIN-1"}},
		{"e/ Device f/ OSRevision <= 7171", []string{"WIN-1"}},
		{"e/ Device f/ HighestCVSS >= 9", []string{"WIN-1"}},
		{"e/ Device f/ OpenCVEs exists", []string{"WIN-1"}},
		{"e/ Device f/ RiskScore in (1, 28)", []string{"WIN-1"}},
		// version
		{"e/ Device f/ OSVersion < 10.0.26100.8000", []string{"WIN-1"}},
		{"e/ Device f/ OSVersion = 10.0.26100.7171", []string{"WIN-1"}},
		{"e/ Device f/ OSVersion != 1", []string{"EMPTY", "WIN-1"}},
		{"e/ Device f/ OSVersion starts_with 10.0", []string{"WIN-1"}},
		{"e/ Device r/ ( e/ App f/ Version < 142.0.7444.162 )", []string{"WIN-1"}},
		{"e/ Device r/ ( e/ App f/ Version > 142 )", []string{"WIN-1"}},
		// date
		{"e/ Device f/ LastSeenAt < 2d", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt < 12h", []string{}},
		{"e/ Device f/ LastSeenAt > 30min", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt < 1w", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt < 1mo", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt < 1y", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt = 1d", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt = 3d", []string{}},
		{"e/ Device f/ LastSeenAt > 2026-11-01", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt = 2026-11-18", []string{"WIN-1"}},
		{"e/ Device f/ LastSeenAt != 2026-11-18", []string{}},
		{"e/ Device f/ LastSeenAt not_exists", []string{"EMPTY"}},
		// bool
		{"e/ Device f/ Encrypted = yes", []string{"WIN-1"}},
		{"e/ Device f/ Encrypted = off", []string{}},
		{"e/ Device f/ Encrypted != true", []string{"EMPTY"}},
		{"e/ Device f/ HasAgent = true", []string{"WIN-1"}},
		{"e/ Device f/ InMDM = false", []string{"EMPTY", "WIN-1"}},
		{"e/ Device f/ CrowdStrikeRFM = false", []string{"WIN-1"}},
		// list
		{"e/ Device f/ DiscoveredBy = intune", []string{"WIN-1"}},
		{`e/ Device f/ DiscoveredBy = "PatchOps Agent"`, []string{"WIN-1"}},
		{`e/ Device f/ DiscoveredBy = "Ordinode Agent"`, []string{"WIN-1"}},
		{"e/ Device f/ DiscoveredBy != Jamf", []string{"EMPTY", "WIN-1"}},
		{"e/ Device f/ DiscoveredBy contains crowd", []string{"WIN-1"}},
		{"e/ Device f/ DiscoveredBy in (Jamf, Intune)", []string{"WIN-1"}},
		{"e/ Device f/ DiscoveredBy not_exists", []string{"EMPTY"}},
		// relations
		{"e/ Device r/ ( e/ Vulnerability f/ KEV = true f/ Score >= 9 f/ Source contains microsoft f/ KB = KB5070001 )", []string{"WIN-1"}},
		{"e/ Device !r/ ( e/ Vulnerability )", []string{"EMPTY"}},
		{"e/ Device r/ ( e/ App f/ Publisher starts_with google )", []string{"WIN-1"}},
		{"e/ Device r/ ( e/ User f/ upn = a@x.com )", []string{"WIN-1"}},
		// top-level joins
		{"e/ Device f/ Platform = macos or e/ Device f/ RiskScore > 10", []string{"EMPTY", "WIN-1"}},
		{"e/ Device f/ Platform = macos and e/ Device f/ RiskScore > 10", []string{}},
		{"E/ DEVICE F/ PLATFORM = WINDOWS", []string{"WIN-1"}},
		{"e/ Device", []string{"EMPTY", "WIN-1"}},
	}
	for _, c := range cases {
		if got := names(t, c.q, devices); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.q, got, c.want)
		}
	}
}

func TestParseTreeJSON(t *testing.T) {
	q, err := Parse(`e/ Device f/ Platform = windows (f/ Hostname contains_any (a,b) OR not r/ ( e/ App ))`)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(q)
	want := `[{"clause":{"entity":"Device","expr":{"type":"and","items":[{"type":"filter","field":"Platform","op":"=","value":"windows"},{"type":"or","items":[{"type":"filter","field":"Hostname","op":"contains_any","values":["a","b"]},{"type":"relation","negate":true,"clause":{"entity":"App"}}]}]}}}]`
	if string(b) != want {
		t.Fatalf("json = %s", b)
	}
}

func TestParseEntityClause(t *testing.T) {
	c, err := ParseEntityClause(`e/ Software f/ Name contains "Forcepoint" f/ Version >= 30.9`, EntityApp)
	if err != nil {
		t.Fatal(err)
	}
	if c.Entity != EntityApp {
		t.Fatal(c.Entity)
	}
	if !MatchApp(c, core.SourceApp{Name: "Forcepoint Agent", Version: "30.9.750"}, now) || MatchApp(c, core.SourceApp{Name: "Forcepoint Agent", Version: "30.1.2"}, now) {
		t.Fatal("MatchApp")
	}
	if _, err := ParseEntityClause("e/ Software f/ Colour = red", EntityApp); err == nil || !strings.Contains(err.Error(), `Unknown field "Colour"`) {
		t.Fatal(err)
	}
	if _, err := ParseEntityClause("e/ Vulnerability f/ CVE = x", EntityApp); err == nil || !strings.Contains(err.Error(), "Expected a condition on App") {
		t.Fatal(err)
	}
	if c, err := ParseEntityClause("e/ Vulnerability f/ CVE = x", ""); err != nil || c.Entity != EntityVulnerability {
		t.Fatal(err)
	}
	if _, err := ParseEntityClause("e/ App ) or e/ Device f/ Platform = mac r/ ( e/ App", EntityApp); err == nil {
		t.Fatal("injection accepted")
	}
	// Device clauses (os rules) use Parse; App clause matching a device-entity clause is false.
	if MatchApp(&Clause{Entity: EntityDevice}, core.SourceApp{}, now) {
		t.Fatal("non-app clause")
	}
}

func TestDescribe(t *testing.T) {
	cases := map[string]string{
		"e/ Device f/ Platform = windows f/ LastSeenAt < 7d r/ ( e/ App f/ Name contains chrome )":                 "Windows devices, seen in the last 7 days, with software whose name contains “chrome”.",
		"e/ Device f/ Platform = macos not r/ ( e/ SoftwareRule f/ Name = \"Okta Verify\" f/ Status = installed )": "macOS devices, where Okta Verify is not installed.",
		"e/ Device f/ LastSeenAt > 30d or e/ Device f/ Encrypted = false":                                          "Devices, not seen for more than 30 days or devices, not disk encrypted.",
		"e/ Device f/ OSRelease = 11 and e/ Device f/ DiscoveredBy != Jamf":                                        "Devices, on release 11 and also devices, not seen by Jamf.",
		"e/ Device r/ ( e/ MissingPatch )":                                                                         "Devices, with a missing update.",
		"e/ Device !r/ ( e/ Vulnerability f/ KEV = true )":                                                         "Devices, without an open vulnerability whose KEV is “true”.",
		"e/ Device f/ Email exists f/ IntuneLastSeenAt > 2w":                                                       "Devices, whose user email is set, with last Intune sync more than 2 weeks ago.",
		"e/ Device ( f/ Hostname = a OR f/ Hostname in (b, c) )":                                                   "Devices, (whose name is “a” or whose name is one of “b”, “c”).",
		"e/ Device f/ CrowdStrikeHostType = Server":                                                                "Servers.",
		"e/ Device r/ ( e/ User r/ ( e/ Group f/ Name contains France ) )":                                         "Devices, whose user is in a group whose name contains “France”.",
	}
	for src, want := range cases {
		q, err := Parse(src)
		if err != nil {
			t.Fatal(err)
		}
		if got := Describe(q); got != want {
			t.Errorf("%s:\n got %q\nwant %q", src, got, want)
		}
	}
	c, _ := ParseEntityClause(`e/ App f/ Name = Zoom`, EntityApp)
	if got := DescribeClause(c); got != "Software, whose name is “Zoom”" {
		t.Fatal(got)
	}
}

// Port of fleet.test.mjs "group conditions fetch only the referenced Entra
// groups" (the query half).
func TestReferencedGroups(t *testing.T) {
	got := ReferencedGroups([]string{
		`e/ Device !r/ ( e/ User r/ ( e/ Group f/ EntityName = "GRP-A" ) )`,
		`e/ Device r/ ( e/ User r/ ( e/ Group f/ Name contains "France" ) )`,
		`e/ Device f/ Platform = windows`,
		`e/ Device r/ ( e/ User r/ ( e/ Group f/ Name = "grp-a" ) )`,
		`e/ Device r/ ( e/ User r/ ( e/ Group f/ Name not_contains "X" ) )`,
		`e/ Device r/ ( e/ User r/ ( e/ Group f/ Name in (G1, G2) f/ Name starts_with GRP- ) )`,
		`e/ Device f/ Nope = group`,
		``,
	})
	want := []core.GroupCondition{{Op: "=", Value: "G1"}, {Op: "=", Value: "G2"}, {Op: "=", Value: "grp-a"}, {Op: "contains", Value: "France"}, {Op: "starts_with", Value: "GRP-"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestGroupValue(t *testing.T) {
	d := fleetDevice("x", func(d *core.FleetDevice) { d.Encrypted = bp(false); d.RiskLevel = "high" })
	cases := map[string]string{"Encrypted": "No", "HasAgent": "No", "LastSeenAt": "≤ 1 day", "IntuneLastSeenAt": "≤ 1 day",
		"JamfLastSeenAt": "Never", "RiskLevel": "high", "OSRelease": "11", "Compliance": "Unknown", "CrowdStrikeRFM": "No",
		"DiscoveredBy": "Intune,CrowdStrike Falcon", "platform": "windows"}
	for f, want := range cases {
		got, err := GroupValue(&d, f, now)
		if err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", f, got, err, want)
		}
	}
	d.LastCheckIn = daysAgo(5)
	if g, _ := GroupValue(&d, "LastSeenAt", now); g != "≤ 7 days" {
		t.Fatal(g)
	}
	d.LastCheckIn = daysAgo(20)
	if g, _ := GroupValue(&d, "LastSeenAt", now); g != "≤ 30 days" {
		t.Fatal(g)
	}
	d.LastCheckIn = daysAgo(40)
	if g, _ := GroupValue(&d, "LastSeenAt", now); g != "> 30 days" {
		t.Fatal(g)
	}
	d.Encrypted = nil
	if g, _ := GroupValue(&d, "Encrypted", now); g != "Unknown" {
		t.Fatal(g)
	}
	if _, err := GroupValue(&d, "Nope", now); !errors.Is(err, core.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestReferenceAndNormalize(t *testing.T) {
	ref := Reference()
	dev, ok := ref[EntityDevice]
	if !ok || len(ref) != 10 {
		t.Fatalf("entities = %d", len(ref))
	}
	found := map[string]core.QueryField{}
	for _, f := range dev.Fields {
		found[f.Name] = f
	}
	if f := found["DiscoveredBy"]; f.Type != "list" || !reflect.DeepEqual(f.Suggestions, []string{"Ordinode MDM", "Ordinode Agent", "Intune", "Jamf", "CrowdStrike Falcon"}) {
		t.Fatalf("DiscoveredBy = %+v", f)
	}
	if f := found["LastSeenAt"]; !reflect.DeepEqual(f.Operators, []string{"<", ">"}) || len(f.Suggestions) != 5 {
		t.Fatalf("LastSeenAt = %+v", f)
	}
	for _, n := range []string{"InMDM", "MDMStatus", "HasAgent"} {
		if _, ok := found[n]; !ok {
			t.Fatalf("missing %s", n)
		}
	}
	if !reflect.DeepEqual(ref[EntityUser].Relations, []string{"Group"}) {
		t.Fatal(ref[EntityUser].Relations)
	}
	if Normalize("  e/  Device\n\tf/ Platform =  windows ") != "e/ Device f/ Platform = windows" {
		t.Fatal("normalize")
	}
}

// Every example of the package documentation parses and runs.
func TestDocExamples(t *testing.T) {
	for _, src := range []string{
		`e/ Device f/ Platform = windows f/ OSRelease = 11 f/ LastSeenAt < 7d`,
		`e/ Device f/ Platform = windows r/ ( e/ SecurityPatch f/ UniquePatchId contains_any (KB5032190,KB5033375) )`,
		`e/ Device f/ Platform = macos not r/ ( e/ SoftwareRule f/ Name = "Okta Verify" f/ Status = installed )`,
		`e/ Device r/ ( e/ App f/ Name contains chrome f/ Version < 142 )`,
		`e/ Device f/ LastSeenAt > 30d or e/ Device f/ Encrypted = false`,
		`e/ Device f/ Platform = macos f/ Architecture = x86_64 r/ ( e/ ExtensionAttribute f/ Name = "Java Versions" f/ Value contains_any (17., 21., 25., 27.) )`,
		`e/ Device r/ ( e/ Issue f/ Severity = critical )`,
	} {
		q, err := Parse(src)
		if err != nil {
			t.Fatalf("%s: %v", src, err)
		}
		Run(q, []core.FleetDevice{fleetDevice("x", nil)}, now)
		if Describe(q) == "" {
			t.Fatal("empty description")
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`e/ Device f/ Platform = windows f/ OSRelease = 11 f/ LastSeenAt < 7d`,
		`e/ Device r/ ( e/ App f/ Name contains "x" ) or e/ Device`,
		`e/ Device ( f/ A = 1 OR ( f/ B in (a,"b") ) ) !r/ ( e/ User r/ ( e/ Group f/ Name = “x” ) )`,
		`e/ Device f/ Hostname in (`, `e/`, `(`, `)`, `f/ =`, "e/ Device f/ Hostname = \u00e9\u00e8 or",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		q, err := Parse(src)
		if err != nil {
			var qe *Error
			if !errors.As(err, &qe) {
				t.Fatalf("non-query error %T", err)
			}
			if qe.Position > len([]rune(src)) {
				t.Fatalf("position %d beyond input", qe.Position)
			}
			return
		}
		d := fleetDevice("x", nil)
		MatchDevice(q, &d, now)
		_ = Describe(q)
		if _, err := json.Marshal(q); err != nil {
			t.Fatal(err)
		}
	})
}
