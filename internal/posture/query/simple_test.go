package query

import (
	"strings"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func simpleFleet(now time.Time) []core.FleetDevice {
	ago := func(d time.Duration) *time.Time { t := now.Add(-d); return &t }
	yes, no := true, false
	return []core.FleetDevice{
		{ID: "1", Hostname: "LT-001", SerialNumber: "SN1", Platform: "windows", OS: core.SourceOS{Name: "Windows 11 Enterprise", Version: "10.0.26100.7711"},
			User: core.SourceUser{Name: "Ana Diaz", Email: "ana@corp.com"}, UserGroups: []string{"Finance", "All staff"}, LastCheckIn: ago(time.Hour), Encrypted: &yes,
			Apps:    []core.SourceApp{{Name: "Okta Verify", Version: "9.70.1"}, {Name: "Forcepoint™ Endpoint", Version: "30.9.208"}},
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceIntune: {OSVersion: "10.0.26100.7711", LastCheckIn: ago(20 * 24 * time.Hour)}, core.SourceCrowdStrike: {OSVersion: "10.0.26100.7711", LastCheckIn: ago(time.Hour)}}},
		{ID: "2", Hostname: "LT-002", SerialNumber: "SN2", Platform: "windows", OS: core.SourceOS{Name: "Windows 11 Enterprise", Version: "10.0.26100.7000"},
			User: core.SourceUser{Name: "Bo Li", Email: "bo@corp.com"}, LastCheckIn: ago(2 * time.Hour), Encrypted: &no,
			Apps:    []core.SourceApp{{Name: "Okta Verify", Version: "9.80.0"}},
			Sources: map[core.SourceKind]core.SourcePresence{core.SourceIntune: {OSVersion: "10.0.26100.7000", LastCheckIn: ago(time.Hour)}}},
		{ID: "3", Hostname: "MAC-1", SerialNumber: "C02X", Platform: "macos", OS: core.SourceOS{Name: "macOS Tahoe", Version: "26.1"},
			User: core.SourceUser{Name: "Cy", Email: "cy@corp.com"}, LastCheckIn: ago(40 * 24 * time.Hour), AppsSource: core.SourceJamf,
			Apps: []core.SourceApp{{Name: "Forcepoint DLP Endpoint", Version: "30.9.208"}}},
	}
}

func TestOrdinodeSearch(t *testing.T) {
	now := time.Now()
	devs := simpleFleet(now)
	cases := map[string]string{
		"os:windows": "1,2",
		"os:windows release:11 seen:<7d patch:!9911,9968,7711": "2",
		"os:windows release:11 patch:9911,9968,7711":           "1",
		"intune.patch:7711":                     "1",
		`!app:"Forcepoint*Endpoint"`:            "2",
		`app:"Okta Verify" app.version:<9.75`:   "1",
		"intune.seen:>14d crowdstrike.seen:<1d": "1",
		"seen:>30d":                             "3",
		"ana":                                   "1",
		"user:bo":                               "2",
		"!ana os:windows":                       "2",
		"name:LT-001 OR name:MAC-1":             "1,3",
		"(os:macos OR patch:7000) seen:<7d":     "2",
		"encrypted:no os:windows":               "2",
		"name:=lt-002":                          "2",
		"name:LT*":                              "1,2",
		"NOT os:windows":                        "3",
		"e/ Device f/ Platform = macos":         "3",
		`group:"Finance"`:                       "1",
		`!group:finance os:windows`:             "2",
	}
	for q, want := range cases {
		pq, err := Parse(q)
		if err != nil {
			t.Errorf("%q: %v", q, err)
			continue
		}
		var got []string
		for i := range devs {
			if MatchDevice(pq, &devs[i], now) {
				got = append(got, devs[i].ID)
			}
		}
		if g := strings.Join(got, ","); g != want {
			tr, _ := Translate(q)
			t.Errorf("%q matched %q, want %q (as %s)", q, g, want, tr)
		}
	}
}

func TestOrdinodeSearchErrors(t *testing.T) {
	for q, want := range map[string]string{
		"seeen:<7d":       "Did you mean seen",
		"os:":             "needs a value",
		"name:<5":         "only works on numbers",
		"encrypted:maybe": "yes or no",
		"(os:windows":     "Missing )",
		`app:"okta`:       "closing quote",
		"os:windows OR":   "OR needs",
	} {
		_, err := Parse(q)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v, want %q", q, err, want)
		}
	}
}

func FuzzTranslate(f *testing.F) {
	for _, s := range []string{"os:windows", `!app:"a*b" OR (x y)`, "patch:!1,2", "a:b:c", "((("} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = Parse(s) })
}
