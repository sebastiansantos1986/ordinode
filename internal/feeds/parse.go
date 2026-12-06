package feeds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SOFARelease is one macOS security release.
type SOFARelease struct {
	Version   string   `json:"version"`
	Name      string   `json:"name"` // UpdateName, default "macOS <version>"
	Date      string   `json:"date,omitempty"`
	URL       string   `json:"url,omitempty"` // SecurityInfo
	CVEs      []string `json:"cves"`
	Exploited []string `json:"exploited,omitempty"` // ActivelyExploitedCVEs ∪ CVEs marked true / ActivelyExploited
}

// SOFAMajor is one macOS major release line.
type SOFAMajor struct {
	Name     string        `json:"name"`   // OSVersion, e.g. "Tahoe 26"
	Latest   string        `json:"latest"` // Latest.ProductVersion
	Releases []SOFARelease `json:"releases"`
	// Models: Mac model identifier -> marketing name of every Mac this
	// major supports (SupportedModels). Empty in feeds without the list.
	Models map[string]string `json:"models,omitempty"`
}

// SOFAData maps the macOS major (trailing number of OSVersion) to its line.
type SOFAData map[int]SOFAMajor

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{core.ErrInvalid}, a...)...)
}

var reTrailingNumber = regexp.MustCompile(`(\d+)\s*$`)

// orderedKeys returns the keys of a JSON object in document order with
// their raw values (SOFA lists CVEs as an object; its order is kept).
func orderedKeys(raw json.RawMessage) ([]string, []json.RawMessage, error) {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return nil, nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, nil, fmt.Errorf("expected an object")
	}
	var keys []string
	var vals []json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, err
		}
		key, _ := tok.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, nil, err
		}
		keys = append(keys, key)
		vals = append(vals, v)
	}
	return keys, vals, nil
}

// ParseSOFA parses the SOFA macos_data_feed.json document. Entries whose
// OSVersion has no trailing number are skipped. Malformed JSON -> ErrInvalid.
func ParseSOFA(data []byte) (SOFAData, error) {
	var feed struct {
		OSVersions []struct {
			OSVersion string `json:"OSVersion"`
			Latest    *struct {
				ProductVersion string `json:"ProductVersion"`
			} `json:"Latest"`
			SecurityReleases []struct {
				ProductVersion        string          `json:"ProductVersion"`
				UpdateName            string          `json:"UpdateName"`
				ReleaseDate           string          `json:"ReleaseDate"`
				SecurityInfo          string          `json:"SecurityInfo"`
				CVEs                  json.RawMessage `json:"CVEs"`
				ActivelyExploitedCVEs []string        `json:"ActivelyExploitedCVEs"`
			} `json:"SecurityReleases"`
			SupportedModels []struct {
				Identifiers map[string]string `json:"Identifiers"`
			} `json:"SupportedModels"`
		} `json:"OSVersions"`
	}
	if err := json.Unmarshal(data, &feed); err != nil {
		return nil, invalid("SOFA feed: %v", err)
	}
	out := SOFAData{}
	for _, entry := range feed.OSVersions {
		m := reTrailingNumber.FindStringSubmatch(entry.OSVersion)
		if m == nil {
			continue
		}
		major, err := strconv.Atoi(m[1])
		if err != nil || major == 0 {
			continue
		}
		line := SOFAMajor{Name: entry.OSVersion, Releases: []SOFARelease{}}
		if entry.Latest != nil {
			line.Latest = entry.Latest.ProductVersion
		}
		for _, m := range entry.SupportedModels {
			for id, name := range m.Identifiers {
				if id = strings.TrimSpace(id); id != "" && len(id) <= 64 && len(name) <= 200 {
					if line.Models == nil {
						line.Models = map[string]string{}
					}
					line.Models[id] = strings.TrimSpace(name)
				}
			}
		}
		for _, r := range entry.SecurityReleases {
			if r.ProductVersion == "" {
				continue
			}
			rel := SOFARelease{Version: r.ProductVersion, Name: r.UpdateName, Date: r.ReleaseDate, URL: r.SecurityInfo, CVEs: []string{}}
			if rel.Name == "" {
				rel.Name = "macOS " + r.ProductVersion
			}
			keys, vals, err := orderedKeys(r.CVEs)
			if err != nil {
				return nil, invalid("SOFA feed: CVEs of %s: %v", r.ProductVersion, err)
			}
			seen := map[string]bool{}
			addExploited := func(cve string) {
				if !seen[cve] {
					seen[cve] = true
					rel.Exploited = append(rel.Exploited, cve)
				}
			}
			for _, cve := range r.ActivelyExploitedCVEs {
				addExploited(cve)
			}
			for i, cve := range keys {
				rel.CVEs = append(rel.CVEs, cve)
				v := bytes.TrimSpace(vals[i])
				if string(v) == "true" {
					addExploited(cve)
					continue
				}
				var obj struct {
					ActivelyExploited bool `json:"ActivelyExploited"`
				}
				if len(v) > 0 && v[0] == '{' && json.Unmarshal(v, &obj) == nil && obj.ActivelyExploited {
					addExploited(cve)
				}
			}
			line.Releases = append(line.Releases, rel)
		}
		out[major] = line
	}
	return out, nil
}

// MacCVE is an OS CVE a Mac is missing.
type MacCVE struct {
	CVE       string
	FixedIn   string
	Fix       string // "Update to <release name>"
	URL       string
	Exploited bool
}

func majorOf(version string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(strings.Split(version, ".")[0]))
	return n
}

// MacCVEsFor returns the CVEs fixed in releases of version's major that are
// newer than version (first fixing release wins, release order of the
// feed). nil when the major is not in the feed or version is empty.
func MacCVEsFor(version string, sofa SOFAData) []MacCVE {
	line, ok := sofa[majorOf(version)]
	if !ok || version == "" {
		return nil
	}
	out := []MacCVE{}
	seen := map[string]bool{}
	for _, r := range line.Releases {
		if core.CompareVersions(r.Version, version) <= 0 {
			continue
		}
		exploited := map[string]bool{}
		for _, c := range r.Exploited {
			exploited[c] = true
		}
		for _, cve := range r.CVEs {
			if seen[cve] {
				continue
			}
			seen[cve] = true
			out = append(out, MacCVE{CVE: cve, FixedIn: r.Version, Fix: "Update to " + r.Name, URL: r.URL, Exploited: exploited[cve]})
		}
	}
	return out
}

// MSRCMonth is one entry of the MSRC updates list.
type MSRCMonth struct {
	ID       string // "2026-Nov"
	Title    string // DocumentTitle
	CvrfURL  string
	Released time.Time // InitialReleaseDate
	Revision string    // CurrentReleaseDate (or InitialReleaseDate)
}

var reMonthID = regexp.MustCompile(`^\d{4}-[A-Z][a-z]{2}$`)

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ParseMSRCUpdates parses the updates list and keeps the months with an ID
// like "2026-Nov", a CvrfUrl, released within months*31 days before now and
// not later than now + 24h, newest first.
func ParseMSRCUpdates(data []byte, now time.Time, months int) ([]MSRCMonth, error) {
	var list struct {
		Value []struct {
			ID                 string `json:"ID"`
			DocumentTitle      any    `json:"DocumentTitle"`
			InitialReleaseDate string `json:"InitialReleaseDate"`
			CurrentReleaseDate string `json:"CurrentReleaseDate"`
			CvrfURL            string `json:"CvrfUrl"`
		} `json:"value"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, invalid("MSRC updates: %v", err)
	}
	cutoff := now.Add(-time.Duration(months) * 31 * 24 * time.Hour)
	latest := now.Add(24 * time.Hour)
	out := []MSRCMonth{}
	for _, u := range list.Value {
		released, ok := parseTime(u.InitialReleaseDate)
		if !reMonthID.MatchString(u.ID) || !ok || released.Before(cutoff) || released.After(latest) || u.CvrfURL == "" {
			continue
		}
		rev := u.CurrentReleaseDate
		if rev == "" {
			rev = u.InitialReleaseDate
		}
		title := ""
		switch t := u.DocumentTitle.(type) {
		case string:
			title = t
		case map[string]any:
			title, _ = t["Value"].(string)
		}
		out = append(out, MSRCMonth{ID: u.ID, Title: title, CvrfURL: u.CvrfURL, Released: released, Revision: rev})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Released.After(out[j].Released) })
	return out, nil
}

// MSRCRow is one Windows client fix: on feature Build, CVE is fixed from UBR.
type MSRCRow struct {
	Build     int      `json:"b"`
	CVE       string   `json:"c"`
	UBR       int      `json:"u"`
	KB        string   `json:"k,omitempty"` // "KB5070001"
	Severity  string   `json:"s"`
	Score     *float64 `json:"x,omitempty"`
	Exploited bool     `json:"e,omitempty"`
	Title     string   `json:"t,omitempty"`
}

var (
	reWindowsClient = regexp.MustCompile(`(?i)^Windows 1[01]\b`)
	reServer        = regexp.MustCompile(`(?i)server`)
	reFixedBuild    = regexp.MustCompile(`10\.0\.(\d{5})\.(\d+)`)
	reExploitedYes  = regexp.MustCompile(`(?i)Exploited:\s*Yes`)
	reKBPrefix      = regexp.MustCompile(`(?i)^KB`)
)

var msrcSeverity = map[string]string{"critical": "critical", "important": "high", "moderate": "medium", "low": "low"}

type cvrfText struct {
	Value json.RawMessage `json:"Value"`
}

func (t *cvrfText) String() string {
	if t == nil || len(t.Value) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(t.Value, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(t.Value, &n) == nil {
		return n.String()
	}
	return ""
}

// ParseCVRF flattens one monthly CVRF document into rows (Windows 10/11
// client products only; earliest UBR per (build, CVE)).
func ParseCVRF(data []byte) ([]MSRCRow, error) {
	var doc struct {
		ProductTree struct {
			FullProductName []struct {
				ProductID string `json:"ProductID"`
				Value     string `json:"Value"`
			} `json:"FullProductName"`
		} `json:"ProductTree"`
		Vulnerability []struct {
			CVE     string    `json:"CVE"`
			Title   *cvrfText `json:"Title"`
			Threats []struct {
				Type        int       `json:"Type"`
				ProductID   []string  `json:"ProductID"`
				Description *cvrfText `json:"Description"`
			} `json:"Threats"`
			CVSSScoreSets []struct {
				BaseScore json.Number `json:"BaseScore"`
				ProductID []string    `json:"ProductID"`
			} `json:"CVSSScoreSets"`
			Remediations []struct {
				Type        int       `json:"Type"`
				Description *cvrfText `json:"Description"`
				FixedBuild  string    `json:"FixedBuild"`
				ProductID   []string  `json:"ProductID"`
			} `json:"Remediations"`
		} `json:"Vulnerability"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, invalid("MSRC CVRF: %v", err)
	}
	products := map[string]string{}
	for _, p := range doc.ProductTree.FullProductName {
		products[p.ProductID] = p.Value
	}
	isClient := func(id string) bool {
		name := products[id]
		return reWindowsClient.MatchString(name) && !reServer.MatchString(name)
	}
	contains := func(list []string, id string) bool {
		for _, x := range list {
			if x == id {
				return true
			}
		}
		return false
	}
	type key struct {
		build int
		cve   string
	}
	rows := map[key]MSRCRow{}
	for _, v := range doc.Vulnerability {
		cve := strings.ToUpper(v.CVE)
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		title := v.Title.String()
		var exploitText []string
		for _, t := range v.Threats {
			if t.Type == 1 {
				exploitText = append(exploitText, t.Description.String())
			}
		}
		exploited := reExploitedYes.MatchString(strings.Join(exploitText, ";"))
		for _, r := range v.Remediations {
			if r.Type != 2 {
				continue
			}
			m := reFixedBuild.FindStringSubmatch(r.FixedBuild)
			if m == nil {
				continue
			}
			build, _ := strconv.Atoi(m[1])
			ubr, err := strconv.Atoi(m[2])
			if err != nil {
				continue
			}
			for _, pid := range r.ProductID {
				if !isClient(pid) {
					continue
				}
				sevText := ""
				for _, t := range v.Threats {
					if t.Type == 3 && contains(t.ProductID, pid) {
						sevText = t.Description.String()
						break
					}
				}
				var score *float64
				for _, s := range v.CVSSScoreSets {
					if contains(s.ProductID, pid) {
						if f, err := s.BaseScore.Float64(); err == nil && f != 0 {
							score = &f
						}
						break
					}
				}
				k := key{build, cve}
				if existing, ok := rows[k]; ok && existing.UBR <= ubr {
					continue
				}
				kb := ""
				if d := r.Description.String(); d != "" {
					kb = "KB" + reKBPrefix.ReplaceAllString(d, "")
				}
				sev, ok := msrcSeverity[strings.ToLower(sevText)]
				if !ok {
					sev = "medium"
				}
				rows[k] = MSRCRow{Build: build, CVE: cve, UBR: ubr, KB: kb, Severity: sev, Score: score, Exploited: exploited, Title: title}
			}
		}
	}
	out := make([]MSRCRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Build != out[j].Build {
			return out[i].Build < out[j].Build
		}
		return out[i].CVE < out[j].CVE
	})
	return out, nil
}

// MSRCIndex is build -> CVE -> earliest fixing row.
type MSRCIndex map[int]map[string]MSRCRow

// IndexMSRC merges monthly rows keeping the earliest UBR per (build, CVE).
func IndexMSRC(months ...[]MSRCRow) MSRCIndex {
	idx := MSRCIndex{}
	for _, rows := range months {
		for _, r := range rows {
			byCVE := idx[r.Build]
			if byCVE == nil {
				byCVE = map[string]MSRCRow{}
				idx[r.Build] = byCVE
			}
			if existing, ok := byCVE[r.CVE]; !ok || r.UBR < existing.UBR {
				byCVE[r.CVE] = r
			}
		}
	}
	return idx
}

// WindowsCVE is an OS CVE a PC is missing.
type WindowsCVE struct {
	CVE       string
	FixedIn   string // "10.0.<build>.<ubr>"
	Fix       string // "Install KB5070001 (build 26200.9974)" or "Update to build 26200.9974"
	KB        string
	Severity  string
	Score     *float64
	Exploited bool
	Title     string
}

// WindowsCVEsFor returns the CVEs of version's feature build whose fixing
// UBR is greater than version's UBR; nil when the build is not indexed or
// version has no UBR. Ordered by fixing UBR, then CVE.
func WindowsCVEsFor(version string, idx MSRCIndex) []WindowsCVE {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) < 4 {
		return nil
	}
	build, err1 := strconv.Atoi(parts[2])
	ubr, err2 := strconv.Atoi(parts[3])
	byCVE, ok := idx[build]
	if err1 != nil || err2 != nil || !ok {
		return nil
	}
	out := []WindowsCVE{}
	for _, r := range byCVE {
		if r.UBR <= ubr {
			continue
		}
		at := fmt.Sprintf("%d.%d", build, r.UBR)
		fix := "Update to build " + at
		if r.KB != "" {
			fix = "Install " + r.KB + " (build " + at + ")"
		}
		out = append(out, WindowsCVE{CVE: r.CVE, FixedIn: "10.0." + at, Fix: fix, KB: r.KB, Severity: r.Severity, Score: r.Score, Exploited: r.Exploited, Title: r.Title})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FixedIn != out[j].FixedIn {
			return core.CompareVersions(out[i].FixedIn, out[j].FixedIn) < 0
		}
		return out[i].CVE < out[j].CVE
	})
	return out
}

// ParseKEV parses the CISA KEV catalog (keys upper-cased CVE IDs).
func ParseKEV(data []byte) (map[string]core.KEVEntry, error) {
	var catalog struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		return nil, invalid("CISA KEV: %v", err)
	}
	out := make(map[string]core.KEVEntry, len(catalog.Vulnerabilities))
	for _, v := range catalog.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVE))
		if id == "" {
			continue
		}
		out[id] = core.KEVEntry{CVE: id, Vendor: v.Vendor, Product: v.Product, DateAdded: v.DateAdded, DueDate: v.DueDate,
			Ransomware: strings.EqualFold(v.Ransomware, "Known")}
	}
	return out, nil
}

// LatestUBRByBuild returns, per feature build, the highest fixing UBR in idx.
func LatestUBRByBuild(idx MSRCIndex) map[int]int {
	out := map[int]int{}
	for build, byCVE := range idx {
		for _, r := range byCVE {
			if r.UBR > out[build] {
				out[build] = r.UBR
			}
		}
	}
	return out
}

// MacModelMajors maps each lower-cased model identifier and marketing name
// of the feed's SupportedModels to the majors that support it, newest
// first (core.OSBaselines.MacModelMajors). nil when the feed has no models.
func MacModelMajors(sofa SOFAData) map[string][]int {
	var out map[string][]int
	majors := make([]int, 0, len(sofa))
	for m := range sofa {
		majors = append(majors, m)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(majors)))
	for _, major := range majors {
		for id, name := range sofa[major].Models {
			for _, k := range []string{strings.ToLower(id), strings.ToLower(name)} {
				if k == "" {
					continue
				}
				if out == nil {
					out = map[string][]int{}
				}
				if l := out[k]; len(l) == 0 || l[len(l)-1] != major {
					out[k] = append(l, major)
				}
			}
		}
	}
	return out
}

// LatestMacByMajor returns, per major, SOFAMajor.Latest (non-empty only).
func LatestMacByMajor(sofa SOFAData) map[int]string {
	out := map[int]string{}
	for major, line := range sofa {
		if line.Latest != "" {
			out[major] = line.Latest
		}
	}
	return out
}
