package posture

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/vulnscan"
)

// Scanner diagnostics (issue #15): one device's comparison findings with
// the evidence Ordinode used. Read-only: it reads the cached snapshot and
// the feeds' in-memory data, never builds or downloads.

var _ core.VulnDiagnoser = (*Service)(nil)

var bucketOrder = map[string]int{core.VulnBucketOrdinodeOnly: 0, core.VulnBucketCrowdStrikeOnly: 1, core.VulnBucketNotCovered: 2, core.VulnBucketBoth: 3}

// reVendorVersion: the version at the end of a vendor product name
// ("Chrome 142.0.7444.162").
var reVendorVersion = regexp.MustCompile(`\s+v?(\d[\w.\-()]*)$`)

// DiagnoseVulnerabilities implements core.VulnDiagnoser. The device is
// matched by posture ID, Ordinode Device ID, serial number or hostname
// (case-insensitive).
func (s *Service) DiagnoseVulnerabilities(ctx context.Context, req core.VulnDiagnoseRequest) (*core.VulnDiagnosis, error) {
	req.Device = strings.TrimSpace(req.Device)
	if req.Device == "" || len(req.Device) > 200 || len(req.Product) > 200 || len(req.CVE) > 40 {
		return nil, fmt.Errorf("%w: device is required (at most 200 characters; product 200, cve 40)", core.ErrInvalid)
	}
	switch req.Bucket {
	case "", "all", core.VulnBucketBoth, core.VulnBucketOrdinodeOnly, core.VulnBucketCrowdStrikeOnly, core.VulnBucketNotCovered:
	default:
		return nil, fmt.Errorf("%w: bucket must be both, ordinode_only, crowdstrike_only, not_covered or all", core.ErrInvalid)
	}
	switch {
	case req.Limit < 0 || req.Limit > core.VulnDiagnoseMaxLimit:
		return nil, fmt.Errorf("%w: limit must be between 1 and %d", core.ErrInvalid, core.VulnDiagnoseMaxLimit)
	case req.Limit == 0:
		req.Limit = core.VulnDiagnoseDefaultLimit
	}
	snap, err := s.readSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	d := diagnoseDevice(snap, req.Device)
	if d == nil {
		return nil, fmt.Errorf("%w: posture device %q", core.ErrNotFound, req.Device)
	}
	return diagnose(snap, d, req, s.cfg.Feeds, s.cfg.Intel), nil
}

// diagnoseDevice finds a device by ID, Device.ID, serial or hostname.
func diagnoseDevice(snap *core.PostureSnapshot, key string) *core.FleetDevice {
	if d := findDevice(snap, key); d != nil {
		return d
	}
	serial := core.NormalizeSerial(key)
	for i := range snap.Devices {
		d := snap.Devices[i]
		if serial != "" && core.NormalizeSerial(d.SerialNumber) == serial || strings.EqualFold(d.Hostname, key) {
			return &d
		}
	}
	return nil
}

func diagnose(snap *core.PostureSnapshot, d *core.FleetDevice, req core.VulnDiagnoseRequest, feeds core.FeedService, intel core.IntelService) *core.VulnDiagnosis {
	out := &core.VulnDiagnosis{GeneratedAt: snap.GeneratedAt, DeviceID: d.ID, Hostname: d.Hostname, Platform: d.Platform,
		Compared: comparedDevice(d), AppsSource: d.AppsSource, Products: []core.ScannerProductCompare{}, Findings: []core.VulnDiagnosisFinding{}}
	if !out.Compared {
		out.Note = "not in the comparison card: the device needs a CrowdStrike record, an app inventory and vulnerability data; buckets are shown for information"
	}
	out.OS = core.VulnDiagnosisOS{Name: d.OS.Name, Version: d.OS.Version, Source: d.OSSource, Sources: []core.VulnDiagnosisOSSource{}}
	kinds := make([]string, 0, len(d.Sources))
	for k := range d.Sources {
		kinds = append(kinds, string(k))
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		p := d.Sources[core.SourceKind(k)]
		out.OS.Sources = append(out.OS.Sources, core.VulnDiagnosisOSSource{Source: core.SourceKind(k), Version: p.OSVersion,
			LastCheckIn: copyTime(p.LastCheckIn), Used: core.SourceKind(k) == d.OSSource, Unconfirmed: p.Unconfirmed})
	}
	osx, _ := feeds.(core.OSVulnExplainer)
	if osx != nil {
		out.OS.Feed = osx.OSFeedSummary(d.Platform, d.OS.Version)
	}

	cmp := &core.ScannerComparison{}
	byProduct := map[string]*core.ScannerProductCompare{}
	countDevice(d, cmp, byProduct)
	out.Products = sortedProducts(byProduct)

	wantProduct := strings.ToLower(strings.TrimSpace(req.Product))
	wantCVE := strings.ToUpper(strings.TrimSpace(req.CVE))
	type item struct {
		f core.VulnDiagnosisFinding
		v core.Vulnerability
	}
	var items []item
	for _, v := range d.Vulnerabilities {
		bucket, kind, product := compareBucket(d, v)
		switch {
		case wantCVE != "" && v.CVE != wantCVE,
			wantProduct != "" && !strings.Contains(strings.ToLower(product), wantProduct),
			req.Bucket == "" && wantCVE == "" && bucket == core.VulnBucketBoth,
			req.Bucket != "" && req.Bucket != "all" && bucket != req.Bucket:
			continue
		}
		f := core.VulnDiagnosisFinding{CVE: v.CVE, Bucket: bucket, Kind: kind, Product: product}
		if containsStr(v.Sources, core.VulnSourceCrowdStrike) {
			f.CrowdStrike = &core.VulnDiagnosisReport{Product: v.Product, Severity: v.Severity, KBs: v.KBs, Remediation: v.Remediation, Status: v.Status}
		}
		if containsStr(v.Sources, core.VulnSourceOrdinode) {
			r := &core.VulnDiagnosisReport{Feed: v.Feed, FixedIn: v.FixedIn}
			if f.CrowdStrike == nil {
				r.Product, r.Severity, r.KBs, r.Remediation = v.Product, v.Severity, v.KBs, v.Remediation
			}
			f.Ordinode = r
		}
		items = append(items, item{f, v})
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i].f, items[j].f
		if bucketOrder[a.Bucket] != bucketOrder[b.Bucket] {
			return bucketOrder[a.Bucket] < bucketOrder[b.Bucket]
		}
		if a.Product != b.Product {
			return a.Product < b.Product
		}
		return a.CVE < b.CVE
	})
	out.Total = len(items)
	if len(items) > req.Limit {
		items, out.Truncated = items[:req.Limit], true
	}

	// Evidence: OS CVEs in one call; app CVEs per installed app.
	var osCVEs []string
	for _, it := range items {
		if it.f.Kind == "os" {
			osCVEs = append(osCVEs, it.f.CVE)
		}
	}
	osEv := map[string]core.OSFeedEvidence{}
	if osx != nil && len(osCVEs) > 0 {
		for _, e := range osx.ExplainOS(d.Platform, d.OS.Version, osCVEs) {
			osEv[e.CVE] = e
		}
	}
	appx, _ := intel.(core.AppVulnExplainer)
	// The installed apps of each curated product on the device.
	appsOf := map[string][]core.SourceApp{}
	for _, a := range d.Apps {
		if p, _ := vulnscan.Identify(a); p != nil {
			appsOf[p.Name] = append(appsOf[p.Name], a)
		}
	}
	type appKey struct{ name, version, bundle, publisher string }
	appCVEs := map[appKey][]string{}
	appOf := map[appKey]core.SourceApp{}
	findingApp := map[string]appKey{}
	for _, it := range items {
		if it.f.Kind != "app" {
			continue
		}
		var app *core.SourceApp
		for _, a := range appsOf[it.f.Product] {
			if it.v.AppName == "" || a.Name == it.v.AppName {
				a := a
				app = &a
				break
			}
		}
		if app == nil {
			continue
		}
		k := appKey{app.Name, app.Version, app.BundleID, app.Publisher}
		appCVEs[k] = append(appCVEs[k], it.f.CVE)
		appOf[k] = *app
		findingApp[it.f.CVE+"|"+it.f.Product] = k
	}
	appEv := map[string]core.AppFeedEvidence{}
	if appx != nil {
		for k, cves := range appCVEs {
			_, _, ev := appx.ExplainApp(d.Platform, appOf[k], cves)
			for _, e := range ev {
				appEv[e.CVE+"|"+k.name+"|"+k.version] = e
			}
		}
	}
	products := map[string]bool{}
	for i := range items {
		f := &items[i].f
		switch f.Kind {
		case "os":
			if e, ok := osEv[f.CVE]; ok {
				e := e
				f.OS = &e
			}
		case "app":
			products[f.Product] = true
			if k, ok := findingApp[f.CVE+"|"+f.Product]; ok {
				if e, ok := appEv[f.CVE+"|"+k.name+"|"+k.version]; ok {
					e := e
					f.App = &e
				}
			} else if scannedApps[f.Product] {
				f.App = &core.AppFeedEvidence{CVE: f.CVE, Product: f.Product,
					Reason: fmt.Sprintf("Ordinode's app inventory (%s) has no app identified as %s on this device", firstNonEmpty(string(d.AppsSource), "none"), f.Product)}
			}
		}
		out.Findings = append(out.Findings, *f)
	}
	if wantProduct != "" {
		for name := range appsOf {
			if strings.Contains(strings.ToLower(name), wantProduct) {
				products[name] = true
			}
		}
	}
	out.Apps = diagnosisApps(d, products, appsOf)
	return out
}

// diagnosisApps lists the installed apps of products with the version
// Ordinode compares and the versions CrowdStrike's findings name.
func diagnosisApps(d *core.FleetDevice, products map[string]bool, appsOf map[string][]core.SourceApp) []core.VulnDiagnosisApp {
	csVersions := map[string][]string{}
	for _, v := range d.Vulnerabilities {
		if !containsStr(v.Sources, core.VulnSourceCrowdStrike) || v.Product == "" {
			continue
		}
		_, product, ok := recKey(d, core.Vulnerability{Product: v.Product, Sources: []string{core.VulnSourceCrowdStrike}})
		if !ok || !products[product] {
			continue
		}
		if m := reVendorVersion.FindStringSubmatch(strings.TrimSpace(v.Product)); m != nil && !containsStr(csVersions[product], m[1]) && len(csVersions[product]) < 10 {
			csVersions[product] = append(csVersions[product], m[1])
		}
	}
	names := make([]string, 0, len(products))
	for p := range products {
		names = append(names, p)
	}
	sort.Strings(names)
	var out []core.VulnDiagnosisApp
	for _, p := range names {
		for _, a := range appsOf[p] {
			_, ver := vulnscan.Identify(a)
			out = append(out, core.VulnDiagnosisApp{Name: a.Name, Version: a.Version, BundleID: a.BundleID, Publisher: a.Publisher, Path: a.Path,
				Product: p, Compared: ver, CrowdStrike: csVersions[p]})
			if len(out) >= 50 {
				return out
			}
		}
		if len(appsOf[p]) == 0 && len(csVersions[p]) > 0 {
			out = append(out, core.VulnDiagnosisApp{Product: p, CrowdStrike: csVersions[p]})
		}
	}
	return out
}
