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
	// Product is the MSRC product of the row ("Windows 11 Version 25H2
	// for x64-based Systems"); Hotpatch marks a hotpatch remediation
	// (SubType "Security Hotpatch Update" or a "Hotpatch" product).
	Product  string `json:"p,omitempty"`
	Hotpatch bool   `json:"h,omitempty"`
	// Set by IndexMSRC / IndexMSRCMonths (not stored).
	Month string `json:"-"` // month document of the row ("2026-Nov"; "" = unknown)
	// Via: the build of the same servicing branch whose earlier fix set
	// UBR (0 = the row's own fix); ListedUBR is then the UBR MSRC lists
	// for Build itself.
	Via       int    `json:"-"`
	ViaMonth  string `json:"-"`
	ListedUBR int    `json:"-"`
}

var (
	reWindowsClient = regexp.MustCompile(`(?i)^Windows 1[01]\b`)
	reServer        = regexp.MustCompile(`(?i)server`)
	reFixedBuild    = regexp.MustCompile(`10\.0\.(\d{5})\.(\d+)`)
	reExploitedYes  = regexp.MustCompile(`(?i)Exploited:\s*Yes`)
	reKBPrefix      = regexp.MustCompile(`(?i)^KB`)
	reHotpatch      = regexp.MustCompile(`(?i)hotpatch`)
	// reWindowsRelease reads the release of a client product name:
	// "Windows 11 Version 24H2 for x64-based Systems" -> 11, 24H2;
	// "Windows 10 for x64-based Systems" (1507) -> 10, "".
	reWindowsRelease = regexp.MustCompile(`(?i)^Windows (1[01])(?: Version (\w+))? for `)
)

// windowsReleaseBuilds maps "<10|11> <release>" of MSRC client product
// names to their feature build. Releases missing here (a newer one) are
// taken from the FixedBuild as MSRC writes it.
var windowsReleaseBuilds = map[string]int{
	"10 ": 10240, "10 1507": 10240, "10 1607": 14393, "10 1809": 17763, "10 21H2": 19044, "10 22H2": 19045,
	"11 ": 22000, "11 21H2": 22000, "11 22H2": 22621, "11 23H2": 22631, "11 24H2": 26100, "11 25H2": 26200, "11 26H1": 28000,
}

// staticServicing lists feature builds that are enablement packages of
// one servicing branch: the same cumulative update (KB) moves them to the
// same UBR, so a fix in 26100.N is in 26200.N. IndexMSRC adds pairs it
// sees sharing KB and UBR in the data (a newer release such as 26300).
var staticServicing = [][]int{{19044, 19045}, {22621, 22631}, {26100, 26200}}

// sameServicing reports whether two builds are in one static servicing
// branch.
func sameServicing(a, b int) bool {
	if a == b {
		return true
	}
	for _, fam := range staticServicing {
		ina, inb := false, false
		for _, x := range fam {
			ina = ina || x == a
			inb = inb || x == b
		}
		if ina && inb {
			return true
		}
	}
	return false
}

// ProductBuild returns the feature build of an MSRC Windows client product
// name ("Windows 11 Version 25H2 for x64-based Systems" -> 26200); ok is
// false when the release is not known.
func ProductBuild(name string) (build int, ok bool) {
	m := reWindowsRelease.FindStringSubmatch(strings.TrimSpace(name))
	if m == nil {
		return 0, false
	}
	b, ok := windowsReleaseBuilds[m[1]+" "+strings.ToUpper(m[2])]
	return b, ok
}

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

// betterRow reports whether r should replace old for the same build and
// CVE: a cumulative-update row wins over a hotpatch row (hotpatch builds
// are a separate numbering most PCs never run); otherwise the earliest
// fixing UBR wins.
func betterRow(r, old MSRCRow) bool {
	if r.Hotpatch != old.Hotpatch {
		return !r.Hotpatch
	}
	return r.UBR < old.UBR
}

// ParseCVRF flattens one monthly CVRF document into rows (Windows 10/11
// client products only; per (build, CVE) the cumulative update's earliest
// UBR, a hotpatch only when no cumulative update is listed).
//
// The build of a row is the product's own release ("Version 25H2" =
// 26200) when it is known: a FixedBuild of a sibling enablement build
// (25H2 listed as "10.0.26100.N") counts for the product's build with the
// same UBR, and a FixedBuild of another branch (a Windows 10 product with
// a Windows 11 build) is dropped instead of leaking into that branch.
// FixedBuild may list several builds ("10.0.26100.7171; 10.0.26200.7171").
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
				SubType     string    `json:"SubType"`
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
			builds := reFixedBuild.FindAllStringSubmatch(r.FixedBuild, -1)
			if builds == nil {
				continue
			}
			for _, pid := range r.ProductID {
				if !isClient(pid) {
					continue
				}
				build, ubr, ok := pickFixedBuild(products[pid], builds)
				if !ok {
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
				kb := ""
				if d := r.Description.String(); d != "" {
					kb = "KB" + reKBPrefix.ReplaceAllString(d, "")
				}
				sev, ok := msrcSeverity[strings.ToLower(sevText)]
				if !ok {
					sev = "medium"
				}
				row := MSRCRow{Build: build, CVE: cve, UBR: ubr, KB: kb, Severity: sev, Score: score, Exploited: exploited, Title: title,
					Product: products[pid], Hotpatch: reHotpatch.MatchString(r.SubType) || reHotpatch.MatchString(products[pid])}
				k := key{build, cve}
				if existing, ok := rows[k]; ok && !betterRow(row, existing) {
					continue
				}
				rows[k] = row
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

// pickFixedBuild chooses the build and UBR of a remediation for a product
// (see ParseCVRF); ok false drops the row.
func pickFixedBuild(product string, builds [][]string) (build, ubr int, ok bool) {
	want, known := ProductBuild(product)
	type cand struct{ build, ubr int }
	var cands []cand
	for _, m := range builds {
		b, err1 := strconv.Atoi(m[1])
		u, err2 := strconv.Atoi(m[2])
		if err1 == nil && err2 == nil {
			cands = append(cands, cand{b, u})
		}
	}
	if len(cands) == 0 {
		return 0, 0, false
	}
	if !known {
		return cands[0].build, cands[0].ubr, true
	}
	for _, c := range cands {
		if c.build == want {
			return c.build, c.ubr, true
		}
	}
	for _, c := range cands {
		if sameServicing(c.build, want) {
			return want, c.ubr, true
		}
	}
	return 0, 0, false
}

// MSRCIndex is build -> CVE -> fixing row (see IndexMSRCMonths).
type MSRCIndex map[int]map[string]MSRCRow

// IndexMSRC merges monthly rows (month unknown); see IndexMSRCMonths.
func IndexMSRC(months ...[]MSRCRow) MSRCIndex {
	m := make(map[string][]MSRCRow, len(months))
	for i, rows := range months {
		m[fmt.Sprintf("\x00%04d", i)] = rows
	}
	idx := IndexMSRCMonths(m)
	for _, byCVE := range idx {
		for cve, r := range byCVE {
			if strings.HasPrefix(r.Month, "\x00") || strings.HasPrefix(r.ViaMonth, "\x00") {
				if strings.HasPrefix(r.Month, "\x00") {
					r.Month = ""
				}
				if strings.HasPrefix(r.ViaMonth, "\x00") {
					r.ViaMonth = ""
				}
				byCVE[cve] = r
			}
		}
	}
	return idx
}

// IndexMSRCMonths merges the rows of each month document (month ID ->
// rows), keeping per (build, CVE) the cumulative update with the earliest
// UBR (a hotpatch row only when there is none), then applies servicing
// branches: builds that are enablement packages of one branch (static
// pairs, plus pairs that share KB and UBR on at least 3 CVEs in the data)
// get the earliest fix any of them lists for a CVE they are listed for.
// MSRC adds a newly released enablement build to older CVEs with the
// build current at that time; without this, a PC of that build that is a
// few updates behind would get every such older CVE as open although its
// branch fixed it months earlier. A CVE is never added to a build MSRC
// does not list it for.
func IndexMSRCMonths(months map[string][]MSRCRow) MSRCIndex {
	ids := make([]string, 0, len(months))
	for id := range months {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	idx := MSRCIndex{}
	for _, id := range ids {
		for _, r := range months[id] {
			r.Month, r.Via, r.ListedUBR = id, 0, 0
			byCVE := idx[r.Build]
			if byCVE == nil {
				byCVE = map[string]MSRCRow{}
				idx[r.Build] = byCVE
			}
			if existing, ok := byCVE[r.CVE]; !ok || betterRow(r, existing) {
				byCVE[r.CVE] = r
			}
		}
	}
	branch := servicingBranches(idx)
	type lower struct {
		build int
		cve   string
		from  MSRCRow
	}
	var changes []lower
	for build, byCVE := range idx {
		sibs := branch[build]
		if len(sibs) == 0 {
			continue
		}
		for cve, r := range byCVE {
			best, ok := MSRCRow{}, false
			for _, s := range sibs {
				o, has := idx[s][cve]
				if !has || o.Hotpatch || o.UBR >= r.UBR && !r.Hotpatch {
					continue
				}
				if !ok || o.UBR < best.UBR {
					best, ok = o, true
				}
			}
			if ok {
				changes = append(changes, lower{build, cve, best})
			}
		}
	}
	for _, c := range changes {
		r := idx[c.build][c.cve]
		r.ListedUBR, r.UBR, r.Via, r.ViaMonth, r.KB, r.Hotpatch = r.UBR, c.from.UBR, c.from.Build, c.from.Month, c.from.KB, false
		idx[c.build][c.cve] = r
	}
	return idx
}

// servicingBranches returns, per build, the other builds of its servicing
// branch (see IndexMSRCMonths).
func servicingBranches(idx MSRCIndex) map[int][]int {
	parent := map[int]int{}
	var find func(int) int
	find = func(x int) int {
		p, ok := parent[x]
		if !ok || p == x {
			return x
		}
		r := find(p)
		parent[x] = r
		return r
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[ra] = rb
		}
	}
	for _, fam := range staticServicing {
		for _, b := range fam[1:] {
			union(fam[0], b)
		}
	}
	// Pairs sharing KB and UBR in the data.
	type kbKey struct {
		cve, kb string
		ubr     int
	}
	groups := map[kbKey][]int{}
	for build, byCVE := range idx {
		for cve, r := range byCVE {
			if r.KB != "" && !r.Hotpatch {
				k := kbKey{cve, r.KB, r.UBR}
				groups[k] = append(groups[k], build)
			}
		}
	}
	pairs := map[[2]int]int{}
	for _, builds := range groups {
		sort.Ints(builds)
		for i := range builds {
			for j := i + 1; j < len(builds); j++ {
				pairs[[2]int{builds[i], builds[j]}]++
			}
		}
	}
	for p, n := range pairs {
		if n >= 3 {
			union(p[0], p[1])
		}
	}
	members := map[int][]int{}
	for build := range idx {
		members[find(build)] = append(members[find(build)], build)
	}
	out := map[int][]int{}
	for _, list := range members {
		sort.Ints(list)
		for _, b := range list {
			for _, o := range list {
				if o != b {
					out[b] = append(out[b], o)
				}
			}
		}
	}
	return out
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
	Row       MSRCRow // the matched feed row (diagnostics)
}

// parseWindowsVersion splits "10.0.<build>.<ubr>"; ok false without UBR.
func parseWindowsVersion(version string) (build, ubr int, ok bool) {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) < 4 {
		return 0, 0, false
	}
	build, err1 := strconv.Atoi(parts[2])
	ubr, err2 := strconv.Atoi(parts[3])
	return build, ubr, err1 == nil && err2 == nil
}

// WindowsCVEsFor returns the CVEs of version's feature build whose fixing
// UBR is greater than version's UBR; nil when the build is not indexed or
// version has no UBR. Ordered by fixing UBR, then CVE.
func WindowsCVEsFor(version string, idx MSRCIndex) []WindowsCVE {
	build, ubr, ok := parseWindowsVersion(version)
	byCVE, indexed := idx[build]
	if !ok || !indexed {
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
		out = append(out, WindowsCVE{CVE: r.CVE, FixedIn: "10.0." + at, Fix: fix, KB: r.KB, Severity: r.Severity, Score: r.Score, Exploited: r.Exploited, Title: r.Title, Row: r})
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

// LatestUBRByBuild returns, per feature build, the highest fixing UBR of
// a cumulative update in idx (hotpatch rows are a separate numbering).
func LatestUBRByBuild(idx MSRCIndex) map[int]int {
	out := map[int]int{}
	for build, byCVE := range idx {
		for _, r := range byCVE {
			if !r.Hotpatch && r.UBR > out[build] {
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
