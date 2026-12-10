package demodata

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func gen(t *testing.T, seed uint64, day int) *Output {
	t.Helper()
	out, err := Generate(Options{Seed: seed, Start: start, Day: day})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Same (seed, start, day): byte-identical files; another seed or day:
// different files.
func TestDeterministic(t *testing.T) {
	for _, day := range []int{0, 1, 17} {
		a, b := gen(t, 42, day), gen(t, 42, day)
		if !bytes.Equal(a.Jamf, b.Jamf) || !bytes.Equal(a.Intune, b.Intune) || !bytes.Equal(a.CrowdStrike, b.CrowdStrike) || a.Meta != b.Meta {
			t.Fatalf("day %d: two runs differ", day)
		}
	}
	a, c := gen(t, 42, 0), gen(t, 43, 0)
	if bytes.Equal(a.Jamf, c.Jamf) || bytes.Equal(a.CrowdStrike, c.CrowdStrike) {
		t.Fatal("another seed gave the same fleet")
	}
	if d := gen(t, 42, 1); bytes.Equal(a.CrowdStrike, d.CrowdStrike) {
		t.Fatal("day 1 is the same as day 0")
	}
}

// Advancing one day at a time and generating day N directly agree.
func TestAdvanceMatchesDay(t *testing.T) {
	f := newFleet(9, start, 120)
	for i := 0; i < 12; i++ {
		f.advance()
	}
	g := build(9, start, 120, 12)
	a, _ := encode(f.crowdstrike())
	b, _ := encode(g.crowdstrike())
	if !bytes.Equal(a, b) {
		t.Fatal("advance x12 != build(12)")
	}
}

type jamfFile struct {
	TotalCount int `json:"totalCount"`
	Results    []struct {
		General struct {
			Name            string `json:"name"`
			LastContactTime string `json:"lastContactTime"`
		} `json:"general"`
		Hardware struct {
			SerialNumber string `json:"serialNumber"`
		} `json:"hardware"`
		UserAndLocation struct {
			Email    string `json:"email"`
			Realname string `json:"realname"`
		} `json:"userAndLocation"`
	} `json:"results"`
}

// Every identifying value is obviously synthetic: acme.example emails,
// ACME- hostnames, ACM serials, the demo CID; no timestamp in the future
// of the generated day.
func TestOnlySyntheticIdentifiers(t *testing.T) {
	out := gen(t, 5, 3)
	all := string(out.Jamf) + string(out.Intune) + string(out.CrowdStrike)
	for _, m := range regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+`).FindAllString(all, -1) {
		if !strings.HasSuffix(m, "@acme.example") {
			t.Fatalf("email %q outside acme.example", m)
		}
	}
	var j jamfFile
	if err := json.Unmarshal(out.Jamf, &j); err != nil {
		t.Fatal(err)
	}
	if j.TotalCount != len(j.Results) || j.TotalCount < 80 {
		t.Fatalf("jamf: %d computers", j.TotalCount)
	}
	limit := start.AddDate(0, 0, 3)
	for _, r := range j.Results {
		if !strings.HasPrefix(r.General.Name, "ACME-") || !strings.HasPrefix(r.Hardware.SerialNumber, "ACM") {
			t.Fatalf("jamf record %+v", r)
		}
		seen, err := time.Parse(time.RFC3339, r.General.LastContactTime)
		if err != nil || seen.After(limit) {
			t.Fatalf("last contact %q after %s", r.General.LastContactTime, limit)
		}
	}
	var cs struct {
		Hosts []struct {
			Hostname, SerialNumber, CID string
		} `json:"hosts"`
	}
	if err := json.Unmarshal(out.CrowdStrike, &cs); err != nil {
		t.Fatal(err)
	}
	for _, h := range cs.Hosts {
		host := h.Hostname
		if !strings.HasPrefix(host, "ACME-") && !strings.HasPrefix(host, "DESKTOP-") && !strings.HasSuffix(host, "s-MacBook-Pro") {
			t.Fatalf("host name %q", host)
		}
	}
	for _, id := range []string{"jamfcloud", "onmicrosoft"} {
		if strings.Contains(strings.ToLower(all), id) {
			t.Fatalf("output mentions %q", id)
		}
	}
}

// Every CVE the catalog references exists, has a well-formed ID, and only
// appears once its reveal day has come.
func TestCVECatalog(t *testing.T) {
	re := regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	for _, id := range sortedKeys(cves) {
		if !re.MatchString(id) || cves[id].id != id {
			t.Fatalf("bad CVE %q", id)
		}
	}
	used := map[string]bool{}
	for _, list := range [][]appDef{winApps, macApps} {
		for _, a := range list {
			if a.golden < 0 || a.golden >= len(a.versions) {
				t.Fatalf("%s: golden %d", a.key, a.golden)
			}
			for _, v := range a.versions {
				for _, id := range v.cves {
					if _, ok := cves[id]; !ok {
						t.Fatalf("%s %s: unknown %s", a.key, v.v, id)
					}
					used[id] = true
				}
			}
			if n := len(a.versions[len(a.versions)-1].cves); n > 0 {
				t.Fatalf("%s: the newest version must have no CVE", a.key)
			}
		}
	}
	if len(used) != len(cves) {
		t.Fatalf("unused CVEs: %d of %d used", len(used), len(cves))
	}
	if strings.Contains(string(gen(t, 1, 25).CrowdStrike), "CVE-2025-21587") {
		t.Fatal("CVE-2025-21587 before its reveal day")
	}
	if !strings.Contains(string(gen(t, 1, 26).CrowdStrike), "CVE-2025-21587") {
		t.Fatal("CVE-2025-21587 missing on its reveal day")
	}
}

// The fleet stays believable over a year: a mix of sources and platforms,
// some outdated apps and open findings every day.
func TestFleetShape(t *testing.T) {
	for _, day := range []int{0, 30, 365} {
		s := gen(t, 11, day).Meta.Stats
		if s.Devices < 250 || s.Devices > 400 || s.Macs < 70 || s.PCs < 100 {
			t.Fatalf("day %d: %+v", day, s)
		}
		if s.JamfComputers == 0 || s.IntuneDevices == 0 || s.CrowdStrikeHosts == 0 || s.AllThree == 0 || s.OnlyOne == 0 || s.CSQuirks == 0 {
			t.Fatalf("day %d sources: %+v", day, s)
		}
		if s.Outdated*100/s.Apps < 8 || s.Findings < 50 || s.DistinctCVEs < 8 {
			t.Fatalf("day %d apps: %+v", day, s)
		}
	}
}

func TestWriteDirAndMeta(t *testing.T) {
	dir := t.TempDir()
	if m, err := ReadMeta(dir); m != nil || err != nil {
		t.Fatal(m, err)
	}
	out := gen(t, 3, 2)
	if err := WriteDir(dir, out); err != nil {
		t.Fatal(err)
	}
	m, err := ReadMeta(dir)
	if err != nil || m.Seed != 3 || m.Day != 2 || m.Start != "2026-12-01" || m.Generator != GeneratorVersion {
		t.Fatalf("meta = %+v, %v", m, err)
	}
	for _, n := range []string{JamfFile, IntuneFile, CrowdStrikeFile} {
		st, err := os.Stat(filepath.Join(dir, n))
		if err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v %v", n, st, err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 4 {
		t.Fatalf("leftover temporary files: %v", entries)
	}
}

func TestGenerateValidates(t *testing.T) {
	for _, o := range []Options{{Start: start, Devices: 5}, {Start: start, Day: -1}, {}} {
		if _, err := Generate(o); err == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
}
