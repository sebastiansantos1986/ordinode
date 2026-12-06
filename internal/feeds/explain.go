package feeds

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Diagnostics (issue #15): what the feeds know for one OS version and why
// a CVE is or is not open on it. Never does I/O.

var _ core.OSVulnExplainer = (*Service)(nil)

const maxFixGroups = 20

// OSFeedSummary implements core.OSVulnExplainer (nil without feed data
// for the platform).
func (s *Service) OSFeedSummary(platform, osVersion string) *core.OSFeedSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case platform == string(core.PlatformWindows) && s.msrc != nil:
		return windowsSummary(osVersion, s.msrc, len(s.msrcMonths))
	case platform == string(core.PlatformMacOS) && s.sofa != nil:
		return macSummary(osVersion, s.sofa)
	}
	return nil
}

func windowsSummary(version string, idx MSRCIndex, months int) *core.OSFeedSummary {
	out := &core.OSFeedSummary{Feed: string(core.FeedMicrosoft), Months: months}
	build, ubr, ok := parseWindowsVersion(version)
	if !ok {
		return out
	}
	out.Build, out.UBR = build, ubr
	byCVE, known := idx[build]
	out.Known = known
	if !known {
		return out
	}
	out.Branch = servicingBranches(idx)[build]
	if latest := LatestUBRByBuild(idx)[build]; latest > 0 {
		out.Latest = fmt.Sprintf("10.0.%d.%d", build, latest)
	}
	type gk struct{ kb, fixed, product, month string }
	groups := map[gk]int{}
	out.CVEs = len(byCVE)
	for _, r := range byCVE {
		if r.UBR <= ubr {
			continue
		}
		out.Open++
		if r.Via != 0 {
			out.ViaSib++
		}
		if r.Hotpatch {
			out.Hotpatch++
		}
		groups[gk{r.KB, fmt.Sprintf("10.0.%d.%d", build, r.UBR), r.Product, r.Month}]++
	}
	for k, n := range groups {
		out.Fixes = append(out.Fixes, core.OSFeedFixGroup{KB: k.kb, FixedIn: k.fixed, Product: k.product, Month: k.month, CVEs: n})
	}
	sortFixGroups(out.Fixes)
	out.Fixes = out.Fixes[:min(maxFixGroups, len(out.Fixes))]
	return out
}

func sortFixGroups(list []core.OSFeedFixGroup) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.CVEs != b.CVEs {
			return a.CVEs > b.CVEs
		}
		if c := core.CompareVersions(a.FixedIn, b.FixedIn); c != 0 {
			return c < 0
		}
		return a.Month+a.KB+a.Product < b.Month+b.KB+b.Product
	})
}

func macSummary(version string, sofa SOFAData) *core.OSFeedSummary {
	out := &core.OSFeedSummary{Feed: string(core.FeedApple)}
	line, ok := sofa[majorOf(version)]
	if !ok || version == "" {
		return out
	}
	out.Known, out.Latest = true, line.Latest
	all := map[string]bool{}
	groups := map[string]*core.OSFeedFixGroup{}
	for _, r := range line.Releases {
		for _, c := range r.CVEs {
			all[c] = true
		}
	}
	out.CVEs = len(all)
	for _, c := range MacCVEsFor(version, sofa) {
		out.Open++
		g := groups[c.FixedIn]
		if g == nil {
			g = &core.OSFeedFixGroup{FixedIn: c.FixedIn, Product: strings.TrimPrefix(c.Fix, "Update to ")}
			groups[c.FixedIn] = g
		}
		g.CVEs++
	}
	for _, g := range groups {
		out.Fixes = append(out.Fixes, *g)
	}
	sortFixGroups(out.Fixes)
	out.Fixes = out.Fixes[:min(maxFixGroups, len(out.Fixes))]
	return out
}

// ExplainOS implements core.OSVulnExplainer: one entry per CVE, in the
// order given.
func (s *Service) ExplainOS(platform, osVersion string, cves []string) []core.OSFeedEvidence {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]core.OSFeedEvidence, 0, len(cves))
	for _, cve := range cves {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		switch {
		case platform == string(core.PlatformWindows) && s.msrc != nil:
			out = append(out, explainWindows(osVersion, cve, s.msrc))
		case platform == string(core.PlatformMacOS) && s.sofa != nil:
			out = append(out, explainMac(osVersion, cve, s.sofa))
		default:
			out = append(out, core.OSFeedEvidence{CVE: cve, Reason: "no feed data for this platform"})
		}
	}
	return out
}

func explainWindows(version, cve string, idx MSRCIndex) core.OSFeedEvidence {
	ev := core.OSFeedEvidence{CVE: cve, Feed: string(core.FeedMicrosoft)}
	other := func(skip int) {
		builds := make([]int, 0, len(idx))
		for b := range idx {
			builds = append(builds, b)
		}
		sort.Ints(builds)
		for _, b := range builds {
			if r, ok := idx[b][cve]; ok && b != skip {
				ev.OtherBuilds = append(ev.OtherBuilds, fmt.Sprintf("10.0.%d.%d", b, r.UBR))
			}
		}
	}
	build, ubr, ok := parseWindowsVersion(version)
	if !ok {
		ev.Reason = fmt.Sprintf("OS version %q has no build and UBR (10.0.<build>.<ubr>): not scanned", version)
		other(0)
		return ev
	}
	byCVE, known := idx[build]
	if !known {
		ev.Reason = fmt.Sprintf("the MSRC data has no Windows client rows for build %d (not a released client build, or older than the months loaded): not scanned", build)
		other(build)
		return ev
	}
	r, listed := byCVE[cve]
	if !listed {
		ev.Reason = fmt.Sprintf("MSRC lists no fix of this CVE for a Windows 10/11 client product of build %d in the months loaded (Server-only, another product such as Office/.NET/Edge, another build, or older than the months loaded)", build)
		other(build)
		return ev
	}
	ev.Product, ev.Month, ev.KB, ev.Hotpatch = r.Product, r.Month, r.KB, r.Hotpatch
	ev.FixedIn = fmt.Sprintf("10.0.%d.%d", build, r.UBR)
	if r.Via != 0 {
		ev.ViaBuild = r.Via
		ev.ListedFixedIn = fmt.Sprintf("10.0.%d.%d", build, r.ListedUBR)
	}
	ev.Matched = r.UBR > ubr
	switch {
	case ev.Matched && r.Via != 0:
		ev.Reason = fmt.Sprintf("open: UBR %d < %d, the fix of build %d (same servicing branch; MSRC lists %s for this build)", ubr, r.UBR, r.Via, ev.ListedFixedIn)
	case ev.Matched:
		ev.Reason = fmt.Sprintf("open: UBR %d < fixing UBR %d (%s)", ubr, r.UBR, firstNonEmptyStr(r.KB, "no KB"))
	case r.Via != 0:
		ev.Reason = fmt.Sprintf("fixed: UBR %d >= %d, the fix of build %d (same servicing branch; MSRC lists %s for this build)", ubr, r.UBR, r.Via, ev.ListedFixedIn)
	default:
		ev.Reason = fmt.Sprintf("fixed: UBR %d >= fixing UBR %d", ubr, r.UBR)
	}
	return ev
}

func explainMac(version, cve string, sofa SOFAData) core.OSFeedEvidence {
	ev := core.OSFeedEvidence{CVE: cve, Feed: string(core.FeedApple)}
	major := majorOf(version)
	majors := make([]int, 0, len(sofa))
	for m := range sofa {
		majors = append(majors, m)
	}
	sort.Ints(majors)
	var first *SOFARelease
	for _, m := range majors {
		for i := range sofa[m].Releases {
			r := &sofa[m].Releases[i]
			for _, c := range r.CVEs {
				if c != cve {
					continue
				}
				if m == major {
					if first == nil || core.CompareVersions(r.Version, first.Version) < 0 {
						first = r
					}
				} else {
					ev.OtherBuilds = append(ev.OtherBuilds, "macOS "+r.Version)
				}
			}
		}
	}
	if _, ok := sofa[major]; !ok || version == "" {
		ev.Reason = "SOFA has no macOS " + strconv.Itoa(major) + " line: not scanned"
		return ev
	}
	if first == nil {
		ev.Reason = "SOFA lists this CVE for no release of macOS " + strconv.Itoa(major) + " (Safari / app / other-major CVE, or not in SOFA)"
		return ev
	}
	ev.Product, ev.FixedIn, ev.Month = first.Name, first.Version, first.Date
	ev.Matched = core.CompareVersions(first.Version, version) > 0
	if ev.Matched {
		ev.Reason = fmt.Sprintf("open: %s < %s", version, first.Version)
	} else {
		ev.Reason = fmt.Sprintf("fixed: %s >= %s", version, first.Version)
	}
	return ev
}

func firstNonEmptyStr(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
