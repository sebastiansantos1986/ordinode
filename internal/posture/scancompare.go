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
		if !comparedDevice(d) {
			continue
		}
		out.Devices++
		countDevice(d, out, byProduct)
	}
	out.Products = sortedProducts(byProduct)
	out.Products = out.Products[:min(maxCompareProducts, len(out.Products))]
	return out
}

// comparedDevice: the device counts in the comparison (a CrowdStrike
// record, an app inventory and vulnerability data).
func comparedDevice(d *core.FleetDevice) bool {
	_, cs := d.Sources[core.SourceCrowdStrike]
	return cs && d.AppsSource != "" && d.Vulnerabilities != nil
}

// compareBucket classifies one finding of a device: found by both, by
// Ordinode only, by CrowdStrike only, or a CrowdStrike finding for a
// product Ordinode does not scan (not covered); kind and product as
// recKey ("Other" when it cannot be attributed).
func compareBucket(d *core.FleetDevice, v core.Vulnerability) (bucket, kind, product string) {
	cs := containsStr(v.Sources, core.VulnSourceCrowdStrike)
	od := containsStr(v.Sources, core.VulnSourceOrdinode)
	kind, product, ok := recKey(d, v)
	if !ok {
		product = "Other"
	}
	switch {
	case cs && od:
		return core.VulnBucketBoth, kind, product
	case od:
		return core.VulnBucketOrdinodeOnly, kind, product
	case kind == "os" || scannedApps[product]:
		return core.VulnBucketCrowdStrikeOnly, kind, product
	}
	return core.VulnBucketNotCovered, kind, product
}

// countDevice adds one device's findings to out and byProduct.
func countDevice(d *core.FleetDevice, out *core.ScannerComparison, byProduct map[string]*core.ScannerProductCompare) {
	for _, v := range d.Vulnerabilities {
		bucket, _, product := compareBucket(d, v)
		if bucket == core.VulnBucketNotCovered {
			out.NotCovered++
			continue
		}
		pc := byProduct[product]
		if pc == nil {
			pc = &core.ScannerProductCompare{Product: product}
			byProduct[product] = pc
		}
		switch bucket {
		case core.VulnBucketBoth:
			out.Both++
			pc.Both++
		case core.VulnBucketOrdinodeOnly:
			out.OrdinodeOnly++
			pc.OrdinodeOnly++
		case core.VulnBucketCrowdStrikeOnly:
			out.CrowdStrikeOnly++
			pc.CrowdStrikeOnly++
		}
	}
}

// sortedProducts lists byProduct, most disagreement first.
func sortedProducts(byProduct map[string]*core.ScannerProductCompare) []core.ScannerProductCompare {
	list := make([]core.ScannerProductCompare, 0, len(byProduct))
	for _, pc := range byProduct {
		list = append(list, *pc)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		da, db := a.OrdinodeOnly+a.CrowdStrikeOnly, b.OrdinodeOnly+b.CrowdStrikeOnly
		if da != db {
			return da > db
		}
		if a.Both != b.Both {
			return a.Both > b.Both
		}
		return a.Product < b.Product
	})
	return list
}
