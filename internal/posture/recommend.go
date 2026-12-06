package posture

import (
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
)

// maxRecommendations caps the ranked fix list.
const maxRecommendations = 150

var (
	reTrailingVersion = regexp.MustCompile(`\s+v?\d[\w.\-()]*$`)
	reNonSlug         = regexp.MustCompile(`[^a-z0-9]+`)
)

type recAcc struct {
	core.Recommendation
	devices   map[string]bool
	cves      map[string]int // CVE -> risk
	exploited map[string]bool
	critical  map[string]bool
	sources   map[string]bool
	feeds     map[string]bool
	appNames  map[string]int
	remedies  map[string]int
	devCVEs   map[string]int
	devVer    map[string]string
	devName   map[string][2]string
}

// recKey classifies one device vulnerability into the fix that clears it:
// an app update (Ordinode NVD app CVEs, or CrowdStrike product), or an OS
// update (Ordinode Apple / Microsoft feed CVEs). ok false when it cannot
// be attributed. Sources "apple" / "microsoft" are snapshots computed
// before findings carried Feed.
func recKey(d *core.FleetDevice, v core.Vulnerability) (kind, product string, ok bool) {
	src := v.Sources
	if len(src) == 0 {
		src = []string{firstNonEmpty(v.Source, core.VulnSourceCrowdStrike)}
	}
	switch {
	case v.Feed == string(core.FeedApple) || containsStr(src, "apple"):
		return "os", macOSLabel(d), true
	case v.Feed == string(core.FeedMicrosoft) || containsStr(src, "microsoft"):
		return "os", windowsLabel(d), true
	case v.App != "":
		return "app", v.App, true
	}
	p := strings.TrimSpace(reTrailingVersion.ReplaceAllString(strings.TrimSpace(v.Product), ""))
	if p == "" {
		return "", "", false
	}
	if n := intel.ProductName(p); n != "" {
		return "app", n, true // CrowdStrike "Chrome" and NVD "Google Chrome" are one fix
	}
	// A vendor's OS finding on this device ("Windows 11 24H2", "Windows
	// 10 1809", "macOS Tahoe 26.1") is the device's own OS: the same
	// product as Ordinode's feed findings, so the comparison and Fix
	// first put both under "Windows build 26200" / "macOS 26" (issue #15;
	// before, CrowdStrike-only OS CVEs went to "Windows 11").
	switch {
	case d.Platform == string(core.PlatformWindows) && reVendorWindowsOS.MatchString(p):
		return "os", windowsLabel(d), true
	case d.Platform == string(core.PlatformMacOS) && reVendorMacOS.MatchString(p):
		return "os", macOSLabel(d), true
	}
	if strings.HasPrefix(strings.ToLower(p), "macos") || strings.HasPrefix(strings.ToLower(p), "windows") {
		return "os", p, true
	}
	return "app", p, true
}

var (
	// reVendorWindowsOS: a Windows client OS product name without its
	// version ("Windows", "Windows 11", "Microsoft Windows 10"; not
	// "Windows Server", "Windows Defender").
	reVendorWindowsOS = regexp.MustCompile(`(?i)^(microsoft )?windows( 1[01])?( (pro|enterprise|education|home))?$`)
	// reVendorMacOS: "macOS", "macOS Tahoe", "Apple macOS", "Mac OS X".
	reVendorMacOS = regexp.MustCompile(`(?i)^(apple )?mac ?os( x)?( [a-z]+)?$`)
)

// windowsLabel is the OS product of a Windows device ("Windows build
// 26200").
func windowsLabel(d *core.FleetDevice) string {
	parts := strings.Split(d.OS.Version, ".")
	if len(parts) >= 3 && parts[2] != "" {
		return "Windows build " + parts[2]
	}
	return "Windows"
}

// macOSLabel is the OS product of a Mac ("macOS 26").
func macOSLabel(d *core.FleetDevice) string {
	major := strings.SplitN(d.OS.Version, ".", 2)[0]
	if major == "" {
		return "macOS"
	}
	return "macOS " + major
}

func platformNoun(platform string, n int) string {
	switch platform {
	case string(core.PlatformMacOS):
		if n == 1 {
			return "1 Mac"
		}
		return strconv.Itoa(n) + " Macs"
	case string(core.PlatformWindows):
		if n == 1 {
			return "1 Windows PC"
		}
		return strconv.Itoa(n) + " Windows PCs"
	}
	return plural(n, "device")
}

// recommend groups the open CVEs of every device into ranked fixes: one per
// (kind, platform, product). Each names the version that fixes all its CVEs
// on all its devices (the highest fixed-in version), how many are actively
// exploited, the highest exploit likelihood, and a ranking score that
// weighs the worst CVE risk by how many devices it reaches.
func recommend(devices []core.FleetDevice) []core.Recommendation {
	acc := map[string]*recAcc{}
	var order []string
	for i := range devices {
		d := &devices[i]
		for _, v := range d.Vulnerabilities {
			kind, product, ok := recKey(d, v)
			if !ok {
				continue
			}
			key := kind + "|" + d.Platform + "|" + strings.ToLower(product)
			a := acc[key]
			if a == nil {
				a = &recAcc{Recommendation: core.Recommendation{Kind: kind, Platform: d.Platform, Product: product},
					devices: map[string]bool{}, cves: map[string]int{}, exploited: map[string]bool{}, critical: map[string]bool{},
					sources: map[string]bool{}, feeds: map[string]bool{}, appNames: map[string]int{}, remedies: map[string]int{},
					devCVEs: map[string]int{}, devVer: map[string]string{}, devName: map[string][2]string{}}
				acc[key] = a
				order = append(order, key)
			}
			a.devices[d.ID] = true
			a.devCVEs[d.ID]++
			a.devName[d.ID] = [2]string{firstNonEmpty(d.Hostname, d.SerialNumber, d.ID), firstNonEmpty(d.User.Name, d.User.Email)}
			if ver := installedVersionOf(v, kind, d); ver != "" {
				if cur, ok := a.devVer[d.ID]; !ok || core.CompareVersions(ver, cur) < 0 {
					a.devVer[d.ID] = ver
				}
			}
			risk := core.VulnRisk(v.Severity, v.Score, v.EPSS, v.KEV, v.Exploit)
			if risk > a.cves[v.CVE] {
				a.cves[v.CVE] = risk
			}
			if v.KEV || v.Exploit == "Actively used" {
				a.exploited[v.CVE] = true
			}
			if v.Severity == core.SeverityCritical {
				a.critical[v.CVE] = true
			}
			if v.EPSS != nil && (a.MaxEPSS == nil || *v.EPSS > *a.MaxEPSS) {
				x := *v.EPSS
				a.MaxEPSS = &x
			}
			if risk > a.Risk {
				a.Risk = risk
			}
			if v.FixedIn != "" && (a.Target == "" || core.CompareVersions(v.FixedIn, a.Target) > 0) {
				a.Target = v.FixedIn
			}
			srcs := v.Sources
			if len(srcs) == 0 {
				srcs = []string{firstNonEmpty(v.Source, core.VulnSourceCrowdStrike)}
			}
			for _, s := range srcs {
				a.sources[s] = true
			}
			if v.Feed != "" {
				a.feeds[v.Feed] = true
			}
			if v.AppName != "" {
				a.appNames[v.AppName]++
			}
			for _, r := range v.Remediation {
				a.remedies[r]++
			}
		}
	}
	out := make([]core.Recommendation, 0, len(order))
	for _, key := range order {
		a := acc[key]
		r := a.Recommendation
		r.Devices, r.CVEs, r.Exploited, r.Critical = len(a.devices), len(a.cves), len(a.exploited), len(a.critical)
		r.Priority = recPriority(r)
		r.Score = recScore(r)
		r.WorstDevices, r.Outdated = worstDevices(a, r)
		r.Sources, r.Feeds = sortedKeys(a.sources), sortedKeys(a.feeds)
		type cr struct {
			id   string
			risk int
		}
		cl := make([]cr, 0, len(a.cves))
		for id, rk := range a.cves {
			cl = append(cl, cr{id, rk})
		}
		sort.Slice(cl, func(i, j int) bool {
			if cl[i].risk != cl[j].risk {
				return cl[i].risk > cl[j].risk
			}
			return cl[i].id > cl[j].id
		})
		for _, c := range cl[:min(5, len(cl))] {
			r.TopCVEs = append(r.TopCVEs, c.id)
		}
		r.Remediation = topKey(a.remedies)
		who := platformNoun(r.Platform, r.Devices)
		switch {
		case r.Kind == "os" && strings.HasPrefix(r.Product, "macOS"):
			if r.Target != "" {
				r.Title = fmt.Sprintf("Update %s to %s on %s", r.Product, r.Target, who)
			} else {
				r.Title = fmt.Sprintf("Update %s on %s", r.Product, who)
			}
		case r.Kind == "os":
			r.Title = fmt.Sprintf("Install the latest Windows cumulative update on %s (%s)", who, r.Product)
		case r.Target != "":
			r.Title = fmt.Sprintf("Update %s to %s on %s", r.Product, r.Target, who)
		default:
			r.Title = fmt.Sprintf("Update %s on %s", r.Product, who)
		}
		why := []string{plural(r.CVEs, "vulnerability")}
		why[0] = strings.Replace(why[0], "vulnerabilitys", "vulnerabilities", 1)
		if r.Exploited > 0 {
			why = append(why, fmt.Sprintf("%d actively exploited", r.Exploited))
		}
		if r.Critical > 0 {
			why = append(why, fmt.Sprintf("%d critical", r.Critical))
		}
		if r.MaxEPSS != nil && *r.MaxEPSS >= 0.01 {
			why = append(why, fmt.Sprintf("up to %s chance of exploitation in the next 30 days (EPSS)", pctText(*r.MaxEPSS)))
		}
		r.Why = strings.Join(why, ", ") + "."
		r.ID = r.Kind + "-" + r.Platform + "-" + strings.Trim(reNonSlug.ReplaceAllString(strings.ToLower(r.Product), "-"), "-")
		if r.Kind == "app" {
			if n := topKey(a.appNames); n != "" {
				r.PlanApp = `e/ Software f/ Name = "` + strings.ReplaceAll(n, `"`, "") + `"`
			}
		}
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if pa, pb := core.PriorityRank(a.Priority), core.PriorityRank(b.Priority); pa != pb {
			return pa < pb
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.ID < b.ID
	})
	return out[:min(maxRecommendations, len(out))]
}

func pctText(f float64) string {
	p := f * 100
	if p >= 10 {
		return fmt.Sprintf("%.0f%%", p)
	}
	return fmt.Sprintf("%.1f%%", p)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// topKey returns the most frequent key (ties: alphabetical).
func topKey(m map[string]int) string {
	best, n := "", 0
	for k, c := range m {
		if c > n || (c == n && k < best) {
			best, n = k, c
		}
	}
	return best
}

// installedVersionOf is the version a vulnerability was found on: the
// trailing version of its product ("Google Chrome 114.0.5735.134"), or the
// OS version for OS fixes.
func installedVersionOf(v core.Vulnerability, kind string, d *core.FleetDevice) string {
	if kind == "os" {
		return d.OS.Version
	}
	m := reTrailingVersion.FindString(strings.TrimSpace(v.Product))
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(m), "v"))
}

// recPriority: Fix now when the fix clears an actively exploited CVE;
// This week for critical or likely-to-be-exploited CVEs; This month for
// high ones; else Watch.
func recPriority(r core.Recommendation) string {
	switch {
	case r.Exploited > 0:
		return core.PriorityFixNow
	case r.Risk >= 70:
		return core.PriorityThisWeek
	case r.Risk >= 45:
		return core.PriorityThisMonth
	}
	return core.PriorityWatch
}

// recScore orders fixes: exploited CVEs cleared (up to 10), the highest
// exploit chance, critical CVEs, worst risk and CVE count, scaled by reach
// (1 + log10 devices).
func recScore(r core.Recommendation) float64 {
	epss := 0.0
	if r.MaxEPSS != nil {
		epss = *r.MaxEPSS
	}
	w := 10*math.Min(float64(r.Exploited), 10) + 20*math.Min(1, epss*2) + 15*math.Min(1, float64(r.Critical)/10) +
		float64(r.Risk)/10 + 0.02*math.Min(float64(r.CVEs), 500)
	return math.Round(w*(1+math.Log10(float64(max(r.Devices, 1))))*10) / 10
}

// worstDevices lists the devices with the most CVEs of a fix and counts
// the ones 3+ major versions behind its target (apps only).
func worstDevices(a *recAcc, r core.Recommendation) ([]core.RecDevice, int) {
	list := make([]core.RecDevice, 0, len(a.devCVEs))
	outdated := 0
	tm := majorOf(r.Target)
	for id, n := range a.devCVEs {
		nm := a.devName[id]
		dv := core.RecDevice{ID: id, Hostname: nm[0], User: nm[1], Version: a.devVer[id], CVEs: n}
		if r.Kind == "app" && tm > 0 && dv.Version != "" && majorOf(dv.Version) > 0 && tm-majorOf(dv.Version) >= 3 {
			dv.Outdated = true
			outdated++
		}
		list = append(list, dv)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].CVEs != list[j].CVEs {
			return list[i].CVEs > list[j].CVEs
		}
		return list[i].Hostname < list[j].Hostname
	})
	return list[:min(8, len(list))], outdated
}
