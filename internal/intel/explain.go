package intel

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

var _ core.AppVulnExplainer = (*Service)(nil)

// ExplainApp implements core.AppVulnExplainer (diagnostics, issue #15):
// for each CVE, whether NVD's ranges of the app's curated product contain
// the compared version on this platform, with the ranges. Never does I/O.
func (s *Service) ExplainApp(platform string, app core.SourceApp, cves []string) (product, compared string, ev []core.AppFeedEvidence) {
	p, ver := vulnscan.Identify(app)
	s.mu.Lock()
	defer s.mu.Unlock()
	synced := map[string]string{}
	if p != nil {
		product = p.Name
		for _, cpe := range p.CPEs {
			if t, ok := s.nvd.Synced[cpe]; ok {
				synced[cpe] = t.UTC().Format(time.RFC3339)
			} else {
				synced[cpe] = ""
			}
		}
	}
	compared = ver
	track := ""
	if p != nil && p.Track != nil {
		track = p.Track(ver)
	}
	for _, cve := range cves {
		cve = strings.ToUpper(strings.TrimSpace(cve))
		e := core.AppFeedEvidence{CVE: cve, App: app.Name, Product: product, Version: ver}
		if len(synced) > 0 {
			e.Synced = synced
		}
		for id, m := range s.nvd.Products {
			if p != nil && id == p.ID {
				continue
			}
			if _, ok := m[cve]; ok {
				if op := vulnscan.ByID(id); op != nil {
					e.OtherProducts = append(e.OtherProducts, op.Name)
				}
			}
		}
		sort.Strings(e.OtherProducts)
		switch {
		case p == nil:
			e.Reason = "the installed app is not a curated product (name, bundle ID / uninstall key and publisher match no entry of internal/vulnscan)"
		case len(p.CPEs) == 0:
			e.Reason = "the product is identified but not matched against NVD: " + p.Note
		case ver == "":
			e.Reason = fmt.Sprintf("the inventory version %q has no usable version number", app.Version)
		default:
			c := s.nvd.Products[p.ID][cve]
			if c == nil {
				e.Reason = "Ordinode's NVD data has no usable range of this CVE for " + p.Name +
					" (not downloaded yet, published before the lookback, rejected, not analyzed by NVD yet / no CPE configuration, only \"every version\", or listed under another CPE)"
				if missing := unsynced(synced); missing != "" {
					e.Reason += "; NVD download incomplete for " + missing
				}
				break
			}
			keys := make([]string, 0, len(c.ByCPE))
			for k := range c.ByCPE {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			byCPE := c.ByCPE
			if byCPE == nil {
				byCPE, keys = map[string][]vrange{"(saved before per-CPE ranges)": c.Ranges}, []string{"(saved before per-CPE ranges)"}
			}
			for _, k := range keys {
				for _, r := range byCPE[k] {
					hit := r.AppliesTo(platform) && r.InTrack(track) && r.Contains(ver)
					txt := k + ": " + describeRange(r)
					if c.Derived != "" {
						txt += " (derived from description)"
					}
					if hit {
						txt += " (contains)"
						e.Matched = true
						if r.EE != "" && (e.FixedIn == "" || vulnscan.Compare(r.EE, e.FixedIn) > 0) {
							e.FixedIn = vulnscan.Normalize(r.EE)
						}
					}
					if len(e.Ranges) < 40 {
						e.Ranges = append(e.Ranges, txt)
					}
				}
			}
			if c.Derived != "" {
				e.Derived = "derived from description"
			}
			switch {
			case e.Matched && c.Derived != "":
				e.Reason = fmt.Sprintf("open: %s %s is below the fixed version the CVE description names (NVD has not analyzed the CVE yet: range derived from description)", p.Name, ver)
			case e.Matched:
				e.Reason = fmt.Sprintf("open: %s %s is in an NVD range of the CVE", p.Name, ver)
			default:
				e.Reason = fmt.Sprintf("not open: no NVD range of the CVE contains %s %s on %s", p.Name, ver, platform)
				if track != "" {
					e.Reason += " (" + track + " track)"
				}
			}
		}
		ev = append(ev, e)
	}
	return product, compared, ev
}

func unsynced(synced map[string]string) string {
	var out []string
	for cpe, t := range synced {
		if t == "" {
			out = append(out, cpe)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// describeRange writes a range as "= 1.2", ">= a, < b", with its
// platforms and edition.
func describeRange(r vrange) string {
	var parts []string
	if r.Exact != "" {
		parts = append(parts, "= "+r.Exact)
	}
	if r.SI != "" {
		parts = append(parts, ">= "+r.SI)
	}
	if r.SE != "" {
		parts = append(parts, "> "+r.SE)
	}
	if r.EI != "" {
		parts = append(parts, "<= "+r.EI)
	}
	if r.EE != "" {
		parts = append(parts, "< "+r.EE)
	}
	out := strings.Join(parts, ", ")
	if out == "" {
		out = "any version"
	}
	if len(r.Platforms) > 0 {
		out += " [" + strings.Join(r.Platforms, ", ") + "]"
	}
	if r.Ed != "" {
		out += " [" + r.Ed + "]"
	}
	return out
}
