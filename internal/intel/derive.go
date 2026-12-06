package intel

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Ranges read from the description of CVEs NVD has not analyzed yet
// (issue #15). NVD's virtualMatchString query only returns CVEs that have
// a CPE configuration, so a Chrome or Firefox CVE published days ago
// ("Received" / "Awaiting Analysis", or "Deferred") is missing until NVD
// analyzes it, while CrowdStrike already reports it. Google's and
// Mozilla's descriptions name the fixed version in a fixed form:
//
//	"... in Google Chrome prior to 131.0.6778.85 allowed a remote attacker ..."
//	"... in Google Chrome on Windows prior to 134.0.6998.177 allowed ..."
//	"This vulnerability affects Firefox < 133, Firefox ESR < 128.5, Firefox ESR < 115.18, Thunderbird < 133, ..."
//
// Only these vendors and forms are read; anything else (another product,
// a mobile-only Chrome CVE, two different Chrome versions) derives
// nothing. A derived entry is marked (appCVE.Derived) and never replaces
// NVD's own ranges; once NVD analyzes the CVE its configuration wins.

// derivedFromDescription is appCVE.Derived of a description range.
const derivedFromDescription = "description"

// recentQuery is one extra NVD query for recently published CVEs of a
// vendor, read for description ranges.
type recentQuery struct {
	label   string // "Google Chrome"
	keyword string // keywordSearch (every word must appear)
}

// recentQueries: keywordSearch with a publication window (at most 120
// days in NVD's API) returns CVEs with or without configurations.
var recentQueries = []recentQuery{
	{label: "Google Chrome (not yet analyzed by NVD)", keyword: "Google Chrome"},
	{label: "Mozilla Firefox (not yet analyzed by NVD)", keyword: "Firefox"},
}

const (
	maxRecentPages   = 6    // 3,000 CVEs per vendor and refresh
	maxDescRead      = 4096 // bytes of a description the patterns read
	maxDerivedPerApp = 5000
)

// derivedCPE: the product's CPE the derived ranges are stored under.
var derivedCPE = map[string]string{"chrome": "google:chrome", "firefox": "mozilla:firefox", "firefox-esr": "mozilla:firefox_esr"}

var (
	reChromePriorTo   = regexp.MustCompile(`\bGoogle Chrome(?: on (Windows|Mac|macOS|Linux|Android|iOS|ChromeOS|Fuchsia))? prior to (\d{2,4}\.\d{1,3}\.\d{1,5}\.\d{1,4})\b`)
	reChromeSeverity  = regexp.MustCompile(`\(Chromium security severity: (Critical|High|Medium|Low)\)`)
	reMozillaAffects  = regexp.MustCompile(`\bThis vulnerability affects ([^\n]{1,600}?)\.(?:\s|$)`)
	reMozillaFirefoxV = regexp.MustCompile(`^(?:and )?(Firefox ESR|Firefox) < (\d{2,4}(?:\.\d{1,4}){0,3})$`)
	// reMozillaItemSep splits the list: "A, B, and C" and also the
	// two-item form "Firefox < 137 and Thunderbird < 137".
	reMozillaItemSep = regexp.MustCompile(`,|\s+and\s+`)
)

// deriveRanges reads product ID -> ranges from a CVE description (nil
// when the description has none of the forms above).
func deriveRanges(desc string) map[string][]vrange {
	if len(desc) > maxDescRead {
		desc = desc[:maxDescRead]
	}
	out := map[string][]vrange{}
	// Google Chrome: one desktop version; platform when the text names one.
	version, platforms, anyPlatform := "", map[string]bool{}, false
	for _, m := range reChromePriorTo.FindAllStringSubmatch(desc, 4) {
		switch m[1] {
		case "Android", "iOS", "Linux", "ChromeOS", "Fuchsia":
			continue // a build Ordinode never scans
		case "Windows":
			platforms["windows"] = true
		case "Mac", "macOS":
			platforms["macos"] = true
		default:
			anyPlatform = true
		}
		if version != "" && version != m[2] {
			version = "-" // two versions: ambiguous
		} else if version == "" {
			version = m[2]
		}
	}
	if version != "" && version != "-" {
		r := vrange{EE: version}
		if !anyPlatform {
			for _, p := range []string{"macos", "windows"} {
				if platforms[p] {
					r.Platforms = append(r.Platforms, p)
				}
			}
		}
		out["chrome"] = []vrange{r}
	}
	// Mozilla: "Firefox < N" and every "Firefox ESR < N.M" of the list.
	var esr []string
	for _, m := range reMozillaAffects.FindAllStringSubmatch(desc, 2) {
		for _, item := range reMozillaItemSep.Split(m[1], -1) {
			f := reMozillaFirefoxV.FindStringSubmatch(strings.TrimSpace(item))
			if f == nil {
				continue // Thunderbird, Firefox for iOS, Focus, ...
			}
			if f[1] == "Firefox" {
				if len(out["firefox"]) == 0 {
					out["firefox"] = []vrange{{EE: f[2]}}
				}
			} else if !containsString(esr, f[2]) && len(esr) < 4 {
				esr = append(esr, f[2])
			}
		}
	}
	switch {
	case len(esr) == 1:
		out["firefox-esr"] = []vrange{{EE: esr[0]}}
	case len(esr) > 1:
		// One fixed version per ESR line: each range starts at its line
		// ("Firefox ESR < 115.18" must not flag ESR 128.4).
		for _, v := range esr {
			major := strings.SplitN(v, ".", 2)[0]
			out["firefox-esr"] = append(out["firefox-esr"], vrange{SI: major, EE: v})
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// parseNVDRecent reads one page of a recentQueries result. derived: product
// ID -> CVE -> entry for CVEs without any configuration whose description
// gives a range; settled: CVEs that NVD analyzed (have a configuration) or
// rejected, whose derived entries are dropped (NVD's own query has them).
func parseNVDRecent(body []byte, cutoff time.Time) (page nvdPage, derived map[string]map[string]*appCVE, settled map[string]bool, err error) {
	if err = json.Unmarshal(body, &page); err != nil {
		return page, nil, nil, fmt.Errorf("NVD response: %w", err)
	}
	derived, settled = map[string]map[string]*appCVE{}, map[string]bool{}
	for _, v := range page.Vulnerabilities {
		c := v.CVE
		id := strings.ToUpper(strings.TrimSpace(c.ID))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		if strings.EqualFold(c.VulnStatus, "Rejected") || len(c.Configurations) > 0 {
			settled[id] = true
			continue
		}
		pub, _ := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(c.Published[:min(19, len(c.Published))], "Z"))
		if !pub.IsZero() && pub.Before(cutoff) {
			continue
		}
		desc := ""
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		byProduct := deriveRanges(desc)
		if byProduct == nil {
			continue
		}
		score, sev := cvss(c)
		if score == 0 {
			if m := reChromeSeverity.FindStringSubmatch(desc); m != nil {
				sev = normSeverity(m[1], 0)
			}
		}
		for pid, ranges := range byProduct {
			e := &appCVE{ID: id, Score: score, Severity: sev, Desc: clip(desc, 240), Derived: derivedFromDescription,
				ByCPE: map[string][]vrange{derivedCPE[pid]: ranges}}
			if !pub.IsZero() {
				e.Published = pub.Format("2006-01-02")
			}
			if derived[pid] == nil {
				derived[pid] = map[string]*appCVE{}
			}
			derived[pid][id] = e
		}
	}
	return page, derived, settled, nil
}

// mergeDerived applies a recent query's results: derived entries are added
// where NVD has no data of the CVE (never over NVD's ranges), and derived
// entries of settled CVEs are removed.
func mergeDerived(products map[string]map[string]*appCVE, derived map[string]map[string]*appCVE, settled map[string]bool) {
	for pid := range derivedCPE {
		m := products[pid]
		for id := range settled {
			if old := m[id]; old != nil && old.Derived != "" {
				delete(m, id)
			}
		}
		for id, e := range derived[pid] {
			if settled[id] {
				continue
			}
			if old := m[id]; old != nil && old.Derived == "" {
				continue // NVD's own ranges win
			}
			if m == nil {
				m = map[string]*appCVE{}
				products[pid] = m
			}
			if len(m) >= maxDerivedPerApp && m[id] == nil {
				continue
			}
			m[id] = e
		}
	}
}
