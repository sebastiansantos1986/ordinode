package intel

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

// vrange is one vulnerable version range of a CVE for one product (the
// stored form is vulnscan.Range's JSON).
type vrange = vulnscan.Range

// appCVE is the compact stored form of one NVD CVE for one product.
type appCVE struct {
	ID        string  `json:"id"`
	Score     float64 `json:"s,omitempty"`
	Severity  string  `json:"v,omitempty"`
	Published string  `json:"p,omitempty"` // YYYY-MM-DD
	Desc      string  `json:"d,omitempty"`
	// Ranges: the ranges of state saved before ByCPE existed (one list
	// for every CPE of the product); nil once ByCPE is set.
	Ranges []vrange `json:"r"`
	// ByCPE: the ranges per product CPE. A product with several CPEs
	// (Zoom, Acrobat, Secure Client) is queried once per CPE, and a CVE
	// can list ranges for one CPE, the other or both: each query only
	// replaces its own CPE's ranges.
	ByCPE map[string][]vrange `json:"b,omitempty"`
	// Derived: "description" when the ranges were read from the CVE's
	// description because NVD has not analyzed it yet (derive.go).
	Derived string `json:"dd,omitempty"`
}

// ranges returns every range of the CVE for its product.
func (c *appCVE) ranges() []vrange {
	if c.ByCPE == nil {
		return c.Ranges
	}
	keys := make([]string, 0, len(c.ByCPE))
	for k := range c.ByCPE {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []vrange
	for _, k := range keys {
		out = append(out, c.ByCPE[k]...)
	}
	return out
}

// nvdPage is the subset of an NVD CVE API 2.0 response Ordinode reads.
type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdMetric struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // CVSS v2 keeps it here
	Type         string `json:"type"`         // "Primary" | "Secondary"
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdMetric `json:"cvssMetricV40"`
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Configurations []struct {
		Operator string    `json:"operator"` // "AND": the nodes must all apply
		Nodes    []nvdNode `json:"nodes"`
	} `json:"configurations"`
}

type nvdNode struct {
	Negate   bool       `json:"negate"`
	CPEMatch []nvdMatch `json:"cpeMatch"`
}

type nvdMatch struct {
	Vulnerable bool   `json:"vulnerable"`
	Criteria   string `json:"criteria"`
	SI         string `json:"versionStartIncluding"`
	SE         string `json:"versionStartExcluding"`
	EI         string `json:"versionEndIncluding"`
	EE         string `json:"versionEndExcluding"`
}

// splitCPE splits a CPE 2.3 formatted string on unescaped colons.
func splitCPE(s string) []string {
	var out []string
	var b strings.Builder
	esc := false
	for _, r := range s {
		switch {
		case esc:
			b.WriteRune('\\')
			b.WriteRune(r)
			esc = false
		case r == '\\':
			esc = true
		case r == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	return append(out, b.String())
}

const maxExactPerCVE = 60

// parseNVD reads one page. For each CVE it returns the compact entry for
// the given CPE ("vendor:product") with that CPE's ranges in Ranges, or
// nil when the CVE has no usable range for that CPE; dropped lists the
// CVEs that are rejected or older than cutoff (removed for every CPE).
func parseNVD(body []byte, cpe string, cutoff time.Time) (page nvdPage, entries map[string]*appCVE, dropped map[string]bool, err error) {
	if err = json.Unmarshal(body, &page); err != nil {
		return page, nil, nil, fmt.Errorf("NVD response: %w", err)
	}
	want := splitCPE(cpe)
	entries, dropped = map[string]*appCVE{}, map[string]bool{}
	for _, v := range page.Vulnerabilities {
		c := v.CVE
		id := strings.ToUpper(strings.TrimSpace(c.ID))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		entries[id] = nil
		if strings.EqualFold(c.VulnStatus, "Rejected") {
			dropped[id] = true
			continue
		}
		pub, _ := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(c.Published[:min(19, len(c.Published))], "Z"))
		if !pub.IsZero() && pub.Before(cutoff) {
			dropped[id] = true
			continue
		}
		e := &appCVE{ID: id}
		if !pub.IsZero() {
			e.Published = pub.Format("2006-01-02")
		}
		exact := 0
		for _, cfg := range c.Configurations {
			platforms, applies := configPlatforms(cfg.Operator, cfg.Nodes)
			if !applies {
				continue
			}
			for _, n := range cfg.Nodes {
				for _, m := range n.CPEMatch {
					if !m.Vulnerable {
						continue
					}
					f := splitCPE(m.Criteria)
					if len(f) < 6 || f[2] != "a" || f[3] != want[0] || f[4] != want[1] {
						continue
					}
					// target_sw: a build of the product for one OS
					// ("android", "iphone_os", "linux", "windows").
					rangePlatforms := platforms
					if len(f) > 10 {
						tp, ok := targetPlatform(f[10])
						if !ok {
							continue // Android, iOS, Linux, ... build
						}
						if tp != "" {
							if platforms != nil && !containsString(platforms, tp) {
								continue
							}
							rangePlatforms = []string{tp}
						}
					}
					r := vrange{SI: m.SI, SE: m.SE, EI: m.EI, EE: m.EE}
					switch ver := f[5]; ver {
					case "*":
						if r.SI == "" && r.SE == "" && r.EI == "" && r.EE == "" {
							continue // "every version": too vague to act on
						}
					case "-", "":
						continue
					default:
						if exact >= maxExactPerCVE {
							continue
						}
						exact++
						r = vrange{Exact: strings.ReplaceAll(ver, `\`, "")}
					}
					r.Platforms = rangePlatforms
					if len(f) > 9 {
						switch ed := strings.ToLower(f[9]); ed {
						case "classic", "continuous":
							r.Ed = ed // Adobe Acrobat / Reader track
						}
					}
					e.Ranges = append(e.Ranges, r)
				}
			}
		}
		if len(e.Ranges) == 0 {
			continue
		}
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				e.Desc = clip(d.Value, 240)
				break
			}
		}
		e.Score, e.Severity = cvss(c)
		entries[id] = e
	}
	return page, entries, dropped, nil
}

// configPlatforms reads the "running on" part of an NVD configuration:
// an AND of the product node and a node of non-vulnerable OS CPEs (the
// product is vulnerable only on those OSes). It returns the device
// platforms ("macos", "windows") the configuration applies to, nil for
// any, and applies false when it names only other OSes (iOS, Android,
// Linux), where Ordinode's devices are never affected.
func configPlatforms(operator string, nodes []nvdNode) (platforms []string, applies bool) {
	if !strings.EqualFold(operator, "AND") {
		return nil, true
	}
	osSeen := false
	set := map[string]bool{}
	for _, n := range nodes {
		if n.Negate {
			continue
		}
		for _, m := range n.CPEMatch {
			f := splitCPE(m.Criteria)
			if m.Vulnerable || len(f) < 5 || f[2] != "o" {
				continue
			}
			osSeen = true
			if p := osPlatform(f[3], f[4]); p != "" {
				set[p] = true
			}
		}
	}
	if !osSeen {
		return nil, true
	}
	for _, p := range []string{"macos", "windows"} {
		if set[p] {
			platforms = append(platforms, p)
		}
	}
	return platforms, len(platforms) > 0
}

// targetPlatform maps a CPE target_sw to a device platform: "" with ok
// for any ("*", "-", empty, or a value not known here), "macos" /
// "windows", or ok false for a build of the product for an OS Ordinode
// never scans (android, iphone_os, ipados, linux, chrome_os, ...).
// Unknown values count as any platform: a missed CVE is worse than an
// extra one (Echo review, issue #15).
func targetPlatform(tsw string) (platform string, ok bool) {
	t := strings.ToLower(strings.TrimSpace(tsw))
	switch t {
	case "windows", "microsoft_windows", "windows_10", "windows_11":
		return "windows", true
	case "macos", "mac_os_x", "mac_os", "macos_x", "mac", "os_x", "osx", "apple_macos":
		return "macos", true
	}
	if nonScannedTargetSW[t] {
		return "", false
	}
	return "", true
}

// nonScannedTargetSW: CPE target_sw values of OSes Ordinode never scans
// apps on.
var nonScannedTargetSW = map[string]bool{
	"android": true, "iphone_os": true, "ios": true, "ipados": true, "ipad_os": true, "linux": true, "linux_kernel": true,
	"chrome_os": true, "chromeos": true, "android_tv": true, "tvos": true, "watchos": true, "visionos": true,
	"fire_os": true, "harmonyos": true, "freebsd": true, "ubuntu": true, "debian": true,
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// osPlatform maps an NVD OS CPE vendor/product to a device platform ("" =
// not macOS or Windows).
func osPlatform(vendor, product string) string {
	switch {
	case vendor == "apple" && (product == "macos" || product == "mac_os_x" || product == "mac_os"):
		return "macos"
	case vendor == "microsoft" && strings.HasPrefix(product, "windows"):
		return "windows"
	}
	return ""
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	cut := strings.LastIndex(s[:n], " ")
	if cut < n/2 {
		cut = n
	}
	return s[:cut] + "…"
}

// cvss picks the NVD (Primary) score: v3.1, v3.0, v4.0, then v2.
func cvss(c nvdCVE) (float64, string) {
	for _, list := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V30, c.Metrics.V40, c.Metrics.V2} {
		if len(list) == 0 {
			continue
		}
		m := list[0]
		for _, x := range list {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		sev := m.CVSSData.BaseSeverity
		if sev == "" {
			sev = m.BaseSeverity
		}
		return m.CVSSData.BaseScore, normSeverity(sev, m.CVSSData.BaseScore)
	}
	return 0, core.SeverityMedium
}

func normSeverity(s string, score float64) string {
	switch strings.ToLower(s) {
	case "critical":
		return core.SeverityCritical
	case "high":
		return core.SeverityHigh
	case "medium", "moderate":
		return core.SeverityMedium
	case "low":
		return core.SeverityLow
	}
	switch {
	case score >= 9:
		return core.SeverityCritical
	case score >= 7:
		return core.SeverityHigh
	case score >= 4:
		return core.SeverityMedium
	case score > 0:
		return core.SeverityLow
	}
	return core.SeverityMedium
}

// epssFloor: scores below it are not kept (treated as "low").
const epssFloor = 0.001

// parseEPSS reads the gzipped daily CSV ("#model_version..." comment line,
// then "cve,epss,percentile"). It returns the scores >= epssFloor and the
// score date from the comment ("" if absent).
func parseEPSS(r io.Reader) (map[string]core.EPSSScore, string, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, "", fmt.Errorf("EPSS file is not gzip: %w", err)
	}
	defer gz.Close()
	out := map[string]core.EPSSScore{}
	date := ""
	sc := bufio.NewScanner(gz)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	rows := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			for _, kv := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				if k, v, ok := strings.Cut(kv, ":"); ok && strings.TrimSpace(k) == "score_date" {
					date = strings.TrimSpace(v)[:min(10, len(strings.TrimSpace(v)))]
				}
			}
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || !strings.HasPrefix(strings.ToUpper(f[0]), "CVE-") {
			continue
		}
		rows++
		s, err1 := strconv.ParseFloat(f[1], 64)
		p, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || s < epssFloor {
			continue
		}
		out[strings.ToUpper(f[0])] = core.EPSSScore{Score: s, Percentile: p}
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("EPSS file: %w", err)
	}
	if rows == 0 {
		return nil, "", fmt.Errorf("EPSS file has no scores")
	}
	return out, date, nil
}
