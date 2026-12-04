package intel

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// vrange is one vulnerable version range of a CVE for one product. Empty
// bounds are open; Exact matches one version.
type vrange struct {
	Exact string `json:"x,omitempty"`
	SI    string `json:"si,omitempty"` // versionStartIncluding
	SE    string `json:"se,omitempty"` // versionStartExcluding
	EI    string `json:"ei,omitempty"` // versionEndIncluding
	EE    string `json:"ee,omitempty"` // versionEndExcluding (= first fixed version)
}

func (r vrange) contains(v string) bool {
	if r.Exact != "" {
		return core.CompareVersions(v, r.Exact) == 0
	}
	if r.SI != "" && core.CompareVersions(v, r.SI) < 0 {
		return false
	}
	if r.SE != "" && core.CompareVersions(v, r.SE) <= 0 {
		return false
	}
	if r.EI != "" && core.CompareVersions(v, r.EI) > 0 {
		return false
	}
	if r.EE != "" && core.CompareVersions(v, r.EE) >= 0 {
		return false
	}
	return true
}

// appCVE is the compact stored form of one NVD CVE for one product.
type appCVE struct {
	ID        string   `json:"id"`
	Score     float64  `json:"s,omitempty"`
	Severity  string   `json:"v,omitempty"`
	Published string   `json:"p,omitempty"` // YYYY-MM-DD
	Desc      string   `json:"d,omitempty"`
	Ranges    []vrange `json:"r"`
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
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable bool   `json:"vulnerable"`
				Criteria   string `json:"criteria"`
				SI         string `json:"versionStartIncluding"`
				SE         string `json:"versionStartExcluding"`
				EI         string `json:"versionEndIncluding"`
				EE         string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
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
// the given CPE ("vendor:product"), or nil (= remove) when the CVE is
// rejected, older than cutoff, or has no usable range for that product.
func parseNVD(body []byte, cpe string, cutoff time.Time) (page nvdPage, entries map[string]*appCVE, err error) {
	if err = json.Unmarshal(body, &page); err != nil {
		return page, nil, fmt.Errorf("NVD response: %w", err)
	}
	want := splitCPE(cpe)
	entries = map[string]*appCVE{}
	for _, v := range page.Vulnerabilities {
		c := v.CVE
		id := strings.ToUpper(strings.TrimSpace(c.ID))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		entries[id] = nil
		if strings.EqualFold(c.VulnStatus, "Rejected") {
			continue
		}
		pub, _ := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(c.Published[:min(19, len(c.Published))], "Z"))
		if !pub.IsZero() && pub.Before(cutoff) {
			continue
		}
		e := &appCVE{ID: id}
		if !pub.IsZero() {
			e.Published = pub.Format("2006-01-02")
		}
		exact := 0
		for _, cfg := range c.Configurations {
			for _, n := range cfg.Nodes {
				for _, m := range n.CPEMatch {
					if !m.Vulnerable {
						continue
					}
					f := splitCPE(m.Criteria)
					if len(f) < 6 || f[2] != "a" || f[3] != want[0] || f[4] != want[1] {
						continue
					}
					r := vrange{SI: m.SI, SE: m.SE, EI: m.EI, EE: m.EE}
					switch ver := f[5]; ver {
					case "*":
						if r == (vrange{}) {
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
	return page, entries, nil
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
