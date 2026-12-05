package posture

import (
	"sort"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

// maxCompareProducts caps ScannerComparison.Products.
const maxCompareProducts = 15

// scannedApps maps the display name of every curated product Ordinode
// matches against NVD (recKey's product for app findings) to true.
var scannedApps = func() map[string]bool {
	m := map[string]bool{}
	for _, p := range vulnscan.Products {
		if len(p.CPEs) > 0 {
			m[p.Name] = true
		}
	}
	return m
}()

// compareScanners compares Ordinode's scanner with CrowdStrike Spotlight
// (issue #13, accuracy): on every device that has CrowdStrike data and
// that Ordinode can scan (an app inventory), each device+CVE finding is
// counted as found by both, by Ordinode only, or by CrowdStrike only; a
// CrowdStrike-only finding for a product Ordinode does not scan (not a
// curated app, not the OS) counts as not covered, not as a miss. nil
// when no device has CrowdStrike vulnerability data.
func compareScanners(devices []core.FleetDevice) *core.ScannerComparison {
	spotlight := false
	for i := range devices {
		for _, v := range devices[i].Vulnerabilities {
			if containsStr(v.Sources, core.VulnSourceCrowdStrike) {
				spotlight = true
				break
			}
		}
		if spotlight {
			break
		}
	}
	if !spotlight {
		return nil
	}
	out := &core.ScannerComparison{Products: []core.ScannerProductCompare{}}
	byProduct := map[string]*core.ScannerProductCompare{}
	for i := range devices {
		d := &devices[i]
		if _, cs := d.Sources[core.SourceCrowdStrike]; !cs || d.AppsSource == "" || d.Vulnerabilities == nil {
			continue
		}
		out.Devices++
		for _, v := range d.Vulnerabilities {
			cs := containsStr(v.Sources, core.VulnSourceCrowdStrike)
			od := containsStr(v.Sources, core.VulnSourceOrdinode)
			kind, product, ok := recKey(d, v)
			if !ok {
				product = "Other"
			}
			if cs && !od && !(kind == "os" || scannedApps[product]) {
				out.NotCovered++
				continue
			}
			pc := byProduct[product]
			if pc == nil {
				pc = &core.ScannerProductCompare{Product: product}
				byProduct[product] = pc
			}
			switch {
			case cs && od:
				out.Both++
				pc.Both++
			case od:
				out.OrdinodeOnly++
				pc.OrdinodeOnly++
			case cs:
				out.CrowdStrikeOnly++
				pc.CrowdStrikeOnly++
			}
		}
	}
	for _, pc := range byProduct {
		out.Products = append(out.Products, *pc)
	}
	sort.Slice(out.Products, func(i, j int) bool {
		a, b := out.Products[i], out.Products[j]
		da, db := a.OrdinodeOnly+a.CrowdStrikeOnly, b.OrdinodeOnly+b.CrowdStrikeOnly
		if da != db {
			return da > db
		}
		if a.Both != b.Both {
			return a.Both > b.Both
		}
		return a.Product < b.Product
	})
	out.Products = out.Products[:min(maxCompareProducts, len(out.Products))]
	return out
}
