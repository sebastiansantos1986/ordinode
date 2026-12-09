package posture

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/intel"
)

// Third-party apps vulnerability & patch view (GET /posture/app-risk,
// GET /posture/apps?sort=risk). One row per app per platform across the
// fleet, built from the cached posture snapshot: the merged app inventory
// (FleetDevice.Apps), the open app CVEs of every device (CrowdStrike
// Spotlight and Ordinode's NVD scanner, FleetDevice.Vulnerabilities) and
// the app targets of the snapshot (catalog approved version, else the
// newest version in the fleet). Nothing is read from the store here.

// App statuses (AppRiskItem.Status), in risk order.
const (
	AppStatusVulnerable = "vulnerable" // at least one open CVE on at least one device
	AppStatusOutdated   = "outdated"   // no CVE, but an install is below the latest known version
	AppStatusCompliant  = "compliant"  // every install is on the latest version and no CVE is open
	AppStatusUnknown    = "unknown"    // no install reports a version
)

// Hints shown next to the status.
const (
	hintUrgent    = "Patch urgently"
	hintAvailable = "Patch available"
	hintUpToDate  = "Up to date"
	hintNoVersion = "No version data"
)

// AppRiskQuery filters and pages the app list. Every list field accepts
// any of its values (OR); empty = no filter.
type AppRiskQuery struct {
	Platform   string   // "" | all | windows | macos
	Q          string   // app name, publisher or CVE ID contains (case-insensitive)
	Status     []string // vulnerable | outdated | compliant | unknown
	Severity   []string // critical | high | medium | low | none
	AutoUpdate []string // on | off | unknown
	Manageable []string // agent | jamf | intune | none
	Sort       string   // risk (default) | name | devices | cvss | cves
	Offset     int
	Limit      int // 0 -> 50, max 500
}

// AppRiskItem is one app on one platform across the fleet.
type AppRiskItem struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	Platform  string `json:"platform"`
	Status    string `json:"status"`
	Hint      string `json:"hint"`
	// InstalledVersions: distinct versions, newest first (at most 20;
	// VersionCount has the full number).
	InstalledVersions []string `json:"installed_versions"`
	VersionCount      int      `json:"version_count"`
	LatestVersion     string   `json:"latest_version"`
	// LatestSource: catalog (approved version) | fleet (newest seen) |
	// nvd (NVD fixed-in version) | vendor (CrowdStrike fixed-in) | "".
	LatestSource string `json:"latest_source"`
	TopCVE       string `json:"top_cve"`
	// TopCVSS: CVSS base score of TopCVE; null when not scored.
	TopCVSS       *float64 `json:"top_cvss"`
	TopCVEDevices int      `json:"top_cve_devices"`
	Severity      string   `json:"severity"` // highest CVE severity, or none
	CVEs          int      `json:"cves"`
	KEV           bool     `json:"kev"`
	Devices       int      `json:"devices"`
	// DevicesVulnerable: devices with at least one of the app's CVEs;
	// DevicesOutdated: devices below LatestVersion.
	DevicesVulnerable int     `json:"devices_vulnerable"`
	DevicesOutdated   int     `json:"devices_outdated"`
	AutoUpdate        string  `json:"auto_update"` // on | off | unknown (no source reports it yet: unknown)
	Manageable        string  `json:"manageable"`  // agent | jamf | intune | none
	Patchable         bool    `json:"patchable"`   // phase 1: always false
	Risk              float64 `json:"risk"`        // 0-100, the default sort

	cveIDs []string // every CVE of the app (search)
}

// AppCompliance is the compliance donut (apps, exclusive).
type AppCompliance struct {
	Compliant    int `json:"compliant"`
	NotCompliant int `json:"not_compliant"` // outdated, no CVE
	Vulnerable   int `json:"vulnerable"`
	Unknown      int `json:"unknown"`
}

// SeverityCounts is a severity donut.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func (c *SeverityCounts) add(sev string) {
	switch sev {
	case core.SeverityCritical:
		c.Critical++
	case core.SeverityHigh:
		c.High++
	case core.SeverityMedium:
		c.Medium++
	case core.SeverityLow:
		c.Low++
	}
}

// CVSSBucket is one bar of the CVSS distribution.
type CVSSBucket struct {
	Range string `json:"range"`
	Count int    `json:"count"`
}

var cvssRanges = []struct {
	label string
	min   float64
}{{"9.0-10.0", 9}, {"7.0-8.9", 7}, {"4.0-6.9", 4}, {"0.1-3.9", 0.1}}

func newCVSSBuckets() []CVSSBucket {
	out := make([]CVSSBucket, len(cvssRanges))
	for i, r := range cvssRanges {
		out[i].Range = r.label
	}
	return out
}

func addCVSS(b []CVSSBucket, score *float64) {
	if score == nil {
		return
	}
	for i, r := range cvssRanges {
		if *score >= r.min {
			b[i].Count++
			return
		}
	}
}

// AppRiskSummary is the donuts and tiles for one platform scope. It does
// not depend on the q / status / severity / auto_update / manageable
// filters, so the charts stay put while the table is filtered.
type AppRiskSummary struct {
	Compliance      AppCompliance  `json:"compliance"`
	TotalApps       int            `json:"total_apps"`
	Outdated        int            `json:"outdated"` // = compliance.not_compliant
	Vulnerable      int            `json:"vulnerable"`
	DevicesAffected int            `json:"devices_affected"` // devices with a vulnerable or outdated app
	Severity        SeverityCounts `json:"severity"`         // vulnerable apps by their highest CVE severity
	CVSS            []CVSSBucket   `json:"cvss"`             // vulnerable apps by the CVSS of their top CVE
	// Distinct CVEs (an app CVE counted once however many apps/devices).
	CVESeverity SeverityCounts `json:"cve_severity"`
	CVECVSS     []CVSSBucket   `json:"cve_cvss"`
	KEVApps     int            `json:"kev_apps"`
}

// AppRiskResult is GET /posture/app-risk.
type AppRiskResult struct {
	GeneratedAt time.Time      `json:"generated_at"` // snapshot time
	LastScanAt  *time.Time     `json:"last_scan_at"` // set by the API (source syncs, scans)
	CoveragePct float64        `json:"coverage_pct"` // devices with app inventory, % of Devices
	Devices     int            `json:"devices"`
	Sources     []string       `json:"sources"` // app inventory and app CVE sources in use
	Summary     AppRiskSummary `json:"summary"`
	Items       []AppRiskItem  `json:"items"`
	Total       int            `json:"total"`
	Offset      int            `json:"offset"`
	Limit       int            `json:"limit"`
}

// AppRiskDevice is one device that has the app.
type AppRiskDevice struct {
	ID               string          `json:"id"` // FleetDevice.ID (posture/devices/{id})
	DeviceID         string          `json:"device_id,omitempty"`
	Name             string          `json:"name"`
	Serial           string          `json:"serial,omitempty"`
	User             string          `json:"user"`
	Platform         string          `json:"platform"`
	InstalledVersion string          `json:"installed_version"`
	Status           string          `json:"status"` // vulnerable | outdated | compliant | unknown (this install)
	Source           core.SourceKind `json:"source"` // app inventory source of the device
	CVEs             int             `json:"cves"`
	TopCVE           string          `json:"top_cve,omitempty"`
	LastCheckIn      *time.Time      `json:"last_check_in,omitempty"`
}

// AppRiskDevicesResult is GET /posture/app-risk/{id}/devices.
type AppRiskDevicesResult struct {
	App    AppRiskItem     `json:"app"`
	Items  []AppRiskDevice `json:"items"`
	Total  int             `json:"total"`
	Offset int             `json:"offset"`
	Limit  int             `json:"limit"`
}

// ---------------------------------------------------------------------------
// Index (built once per snapshot)

type appInstall struct {
	dev      int // index into snap.Devices
	version  string
	cves     map[string]bool
	outdated bool // version below the app's latest version (finishApp)
}

type appCVE struct {
	id       string
	score    *float64
	severity string
	kev      bool
	risk     int
	devices  map[int]bool
}

type appAgg struct {
	item       AppRiskItem
	key        string
	installs   []*appInstall // in device order: the last one may be the current device's
	versions   map[string]int
	publishers map[string]int
	cves       map[string]*appCVE
	fixedIn    string
	fixedSrc   string
	manage     map[string]int
}

type appRiskIndex struct {
	snap      *core.PostureSnapshot
	apps      []*appAgg // risk order
	byID      map[string]*appAgg
	summaries map[string]*appRiskScope
}

type appRiskScope struct {
	summary     AppRiskSummary
	devices     int
	coveragePct float64
	sources     []string
}

// appRiskEntry is the index of one snapshot, built once (once).
type appRiskEntry struct {
	snap *core.PostureSnapshot
	once sync.Once
	idx  *appRiskIndex
}

var appRiskCache struct {
	sync.Mutex
	cur *appRiskEntry // the newest snapshot asked for
}

// appRiskFor returns the index of snap, building it once per snapshot:
// concurrent callers for the same snapshot wait for the one build, callers
// for another snapshot do not (the build runs outside the cache lock). Only
// the newest snapshot is cached: a request that read the previous snapshot
// just before a rebuild published the next one gets an index built for it
// alone, instead of evicting the newer index (and the one after it then
// rebuilding that again).
func appRiskFor(snap *core.PostureSnapshot) *appRiskIndex {
	appRiskCache.Lock()
	e := appRiskCache.cur
	if e == nil || e.snap != snap {
		if e != nil && snap.GeneratedAt.Before(e.snap.GeneratedAt) {
			appRiskCache.Unlock()
			return buildAppRisk(snap)
		}
		e = &appRiskEntry{snap: snap}
		appRiskCache.cur = e
	}
	appRiskCache.Unlock()
	e.once.Do(func() { e.idx = buildAppRisk(snap) })
	if e.idx == nil {
		// The build panicked in another caller (once is spent): build
		// again for this one, so it panics or answers on its own.
		return buildAppRisk(snap)
	}
	return e.idx
}

// AppRiskID is the stable row ID of an app: "app:<platform>:<slug>.<hash>"
// (hash of platform + AppKey, so names that slug alike stay apart).
func AppRiskID(platform, name string) string {
	key := platform + ":" + AppKey(name)
	sum := sha256.Sum256([]byte(key))
	var b strings.Builder
	dash := false
	for _, r := range AppKey(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
			if b.Len() >= 60 {
				break
			}
		} else {
			dash = true
		}
	}
	slug := b.String()
	if slug == "" {
		slug = "app"
	}
	return "app:" + platform + ":" + slug + "." + hex.EncodeToString(sum[:4])
}

func severityFromScore(score *float64) string {
	if score == nil {
		return ""
	}
	switch s := *score; {
	case s >= 9:
		return core.SeverityCritical
	case s >= 7:
		return core.SeverityHigh
	case s >= 4:
		return core.SeverityMedium
	case s > 0:
		return core.SeverityLow
	}
	return ""
}

func deviceChannel(d *core.FleetDevice) string {
	if d.AgentActionable() {
		return "agent"
	}
	if _, ok := d.Sources[core.SourceJamf]; ok && d.Platform == string(core.PlatformMacOS) && (d.JamfManaged == nil || *d.JamfManaged) {
		return "jamf"
	}
	if _, ok := d.Sources[core.SourceIntune]; ok && d.Platform == string(core.PlatformWindows) {
		return "intune"
	}
	return "none"
}

var sourceOrder = []core.SourceKind{core.SourceMDM, core.SourceAgent, core.SourceJamf, core.SourceIntune, core.SourceCrowdStrike}

func buildAppRisk(snap *core.PostureSnapshot) *appRiskIndex {
	idx := &appRiskIndex{snap: snap, byID: map[string]*appAgg{}, summaries: map[string]*appRiskScope{}}
	targets := map[string]core.AppSummary{}
	for _, a := range snap.Apps {
		targets[a.Platform+":"+AppKey(a.Name)] = a
	}
	aggs := map[string]*appAgg{}
	var order []*appAgg
	get := func(platform, name, appKey string) *appAgg {
		key := platform + ":" + appKey
		g := aggs[key]
		if g == nil {
			g = &appAgg{key: key, versions: map[string]int{}, publishers: map[string]int{},
				cves: map[string]*appCVE{}, manage: map[string]int{}}
			g.item = AppRiskItem{ID: AppRiskID(platform, name), Name: name, Platform: platform}
			aggs[key] = g
			order = append(order, g)
		}
		return g
	}
	// Devices are walked in order, so a device's install of g, if any,
	// is the last one.
	current := func(g *appAgg, dev int) *appInstall {
		if n := len(g.installs); n > 0 && g.installs[n-1].dev == dev {
			return g.installs[n-1]
		}
		return nil
	}
	install := func(g *appAgg, dev int, version string, channel string) *appInstall {
		in := current(g, dev)
		if in == nil {
			in = &appInstall{dev: dev, version: version}
			g.installs = append(g.installs, in)
			g.manage[channel]++
		} else if version != "" && (in.version == "" || core.CompareVersions(version, in.version) < 0) {
			in.version = version // the oldest copy on the device counts
		}
		if version != "" {
			g.versions[version]++
		}
		return in
	}
	canon := map[string]string{} // app name -> intel product name (memo)
	canonical := func(name string) string {
		c, ok := canon[name]
		if !ok {
			c = strings.ToLower(intel.ProductName(name))
			canon[name] = c
		}
		return c
	}
	sources := map[string]map[core.SourceKind]bool{"windows": {}, "macos": {}}
	local := map[string]*appAgg{} // AppKey -> agg of the current device's apps
	for i := range snap.Devices {
		d := &snap.Devices[i]
		if d.Platform != string(core.PlatformMacOS) && d.Platform != string(core.PlatformWindows) {
			continue
		}
		if d.AppsSource != "" {
			sources[d.Platform][d.AppsSource] = true
		}
		channel := deviceChannel(d)
		clear(local)
		for _, a := range d.Apps {
			if strings.TrimSpace(a.Name) == "" || (d.Platform == string(core.PlatformMacOS) && IsMacSystemApp(a)) {
				continue
			}
			k := AppKey(a.Name)
			g := local[k]
			if g == nil {
				g = get(d.Platform, a.Name, k)
				local[k] = g
			}
			install(g, i, a.Version, channel)
			if a.Publisher != "" {
				g.publishers[a.Publisher]++
			}
		}
		for _, v := range d.Vulnerabilities {
			kind, product, ok := recKey(d, v)
			if !ok || kind != "app" || v.CVE == "" {
				continue
			}
			var g *appAgg
			if v.AppName != "" {
				g = local[AppKey(v.AppName)]
			}
			if g == nil {
				g = local[AppKey(product)]
			}
			if g == nil {
				want := strings.ToLower(product)
				if c := canonical(product); c != "" {
					want = c
				}
				for _, a := range d.Apps {
					if c := canonical(a.Name); c != "" && c == want {
						g = local[AppKey(a.Name)]
						break
					}
				}
			}
			if g == nil {
				// A CVE for an app the inventory does not list (e.g.
				// CrowdStrike sees it, the device's inventory source does
				// not): its own row, version from the vendor product name.
				g = get(d.Platform, product, AppKey(product))
				install(g, i, installedVersionOf(v, "app", d), channel)
			}
			in := current(g, i)
			if in == nil {
				in = install(g, i, "", channel)
			}
			if in.cves == nil {
				in.cves = map[string]bool{}
			}
			in.cves[v.CVE] = true
			for _, s := range v.Sources {
				if s == core.VulnSourceCrowdStrike {
					sources[d.Platform][core.SourceCrowdStrike] = true
				}
			}
			if v.Source == core.VulnSourceCrowdStrike {
				sources[d.Platform][core.SourceCrowdStrike] = true
			}
			c := g.cves[v.CVE]
			if c == nil {
				c = &appCVE{id: v.CVE, devices: map[int]bool{}}
				g.cves[v.CVE] = c
			}
			c.devices[i] = true
			if v.Score != nil && (c.score == nil || *v.Score > *c.score) {
				s := *v.Score
				c.score = &s
			}
			sev := strings.ToLower(v.Severity)
			if !core.ValidSeverity(sev) {
				sev = severityFromScore(v.Score)
			}
			if core.SeverityWeight(sev) > core.SeverityWeight(c.severity) {
				c.severity = sev
			}
			if v.KEV || v.Exploit == "Actively used" {
				c.kev = true
			}
			if r := core.VulnRisk(sev, v.Score, v.EPSS, v.KEV, v.Exploit); r > c.risk {
				c.risk = r
			}
			if v.FixedIn != "" && (g.fixedIn == "" || core.CompareVersions(v.FixedIn, g.fixedIn) > 0) {
				g.fixedIn, g.fixedSrc = v.FixedIn, "vendor"
				if v.Feed == string(core.FeedNVD) {
					g.fixedSrc = "nvd"
				}
			}
		}
	}
	for _, g := range order {
		finishApp(g, targets[g.key])
		idx.byID[g.item.ID] = g
	}
	sortApps(order, "risk")
	idx.apps = order

	for _, scope := range []string{"all", "windows", "macos"} {
		sc := &appRiskScope{}
		s := &sc.summary
		s.CVSS, s.CVECVSS = newCVSSBuckets(), newCVSSBuckets()
		affected := map[int]bool{}
		seenCVE := map[string]bool{}
		for _, g := range order {
			if scope != "all" && g.item.Platform != scope {
				continue
			}
			s.TotalApps++
			switch g.item.Status {
			case AppStatusVulnerable:
				s.Compliance.Vulnerable++
				s.Vulnerable++
				s.Severity.add(g.item.Severity)
				addCVSS(s.CVSS, g.item.TopCVSS)
				if g.item.KEV {
					s.KEVApps++
				}
			case AppStatusOutdated:
				s.Compliance.NotCompliant++
				s.Outdated++
			case AppStatusCompliant:
				s.Compliance.Compliant++
			default:
				s.Compliance.Unknown++
			}
			for _, in := range g.installs {
				if len(in.cves) > 0 || in.outdated {
					affected[in.dev] = true
				}
			}
			for id, c := range g.cves {
				if seenCVE[id] {
					continue
				}
				seenCVE[id] = true
				s.CVESeverity.add(c.severity)
				addCVSS(s.CVECVSS, c.score)
			}
		}
		s.DevicesAffected = len(affected)
		withApps := 0
		srcSet := map[core.SourceKind]bool{}
		for i := range snap.Devices {
			d := &snap.Devices[i]
			if d.Platform != string(core.PlatformMacOS) && d.Platform != string(core.PlatformWindows) {
				continue
			}
			if scope != "all" && d.Platform != scope {
				continue
			}
			sc.devices++
			if d.AppsSource != "" {
				withApps++
			}
		}
		for p, m := range sources {
			if scope != "all" && p != scope {
				continue
			}
			for k := range m {
				srcSet[k] = true
			}
		}
		sc.sources = []string{}
		for _, k := range sourceOrder {
			if srcSet[k] {
				sc.sources = append(sc.sources, string(k))
			}
		}
		if p := pct(withApps, sc.devices); p != nil {
			sc.coveragePct = *p
		}
		idx.summaries[scope] = sc
	}
	return idx
}

func installOutdated(version, latest string) bool {
	return version != "" && latest != "" && version != latest && core.CompareVersions(version, latest) < 0
}

func finishApp(g *appAgg, target core.AppSummary) {
	it := &g.item
	// Latest version: the catalog's approved version, else the newest
	// version seen in the fleet, raised to the highest fixed-in version
	// of the app's CVEs.
	if target.TargetVersion != "" {
		it.LatestVersion = target.TargetVersion
		it.LatestSource = "fleet"
		if target.TargetSource == "approved_baseline" {
			it.LatestSource = "catalog"
		}
	} else {
		vs := make([]string, 0, len(g.versions))
		for v := range g.versions {
			vs = append(vs, v)
		}
		if n := newest(vs); n != "" {
			it.LatestVersion, it.LatestSource = n, "fleet"
		}
	}
	if g.fixedIn != "" && it.LatestSource != "catalog" && (it.LatestVersion == "" || core.CompareVersions(g.fixedIn, it.LatestVersion) > 0) {
		it.LatestVersion, it.LatestSource = g.fixedIn, g.fixedSrc
	}

	it.Devices = len(g.installs)
	hasVersion := false
	for _, in := range g.installs {
		if in.version != "" {
			hasVersion = true
		}
		if len(in.cves) > 0 {
			it.DevicesVulnerable++
		}
		if in.outdated = installOutdated(in.version, it.LatestVersion); in.outdated {
			it.DevicesOutdated++
		}
	}
	vs := make([]string, 0, len(g.versions))
	for v := range g.versions {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool {
		if c := core.CompareVersions(vs[i], vs[j]); c != 0 {
			return c > 0
		}
		return vs[i] < vs[j]
	})
	it.VersionCount = len(vs)
	it.InstalledVersions = vs[:min(20, len(vs))]

	best, bestN := "", 0
	for p, n := range g.publishers {
		if n > bestN || (n == bestN && p < best) {
			best, bestN = p, n
		}
	}
	it.Publisher = best

	var top *appCVE
	maxRisk := 0
	it.Severity = "none"
	it.cveIDs = make([]string, 0, len(g.cves))
	for id, c := range g.cves {
		it.cveIDs = append(it.cveIDs, id)
		if c.kev {
			it.KEV = true
		}
		if core.SeverityWeight(c.severity) > core.SeverityWeight(it.Severity) {
			it.Severity = c.severity
		}
		if c.risk > maxRisk {
			maxRisk = c.risk
		}
		if top == nil || cveBefore(c, top) {
			top = c
		}
	}
	sort.Strings(it.cveIDs)
	it.CVEs = len(g.cves)
	if top != nil {
		it.TopCVE, it.TopCVSS, it.TopCVEDevices = top.id, top.score, len(top.devices)
	}

	switch {
	case it.CVEs > 0:
		it.Status = AppStatusVulnerable
		it.Hint = hintAvailable
		if it.KEV || it.Severity == core.SeverityCritical {
			it.Hint = hintUrgent
		}
	case !hasVersion:
		it.Status, it.Hint = AppStatusUnknown, hintNoVersion
	case it.DevicesOutdated > 0:
		it.Status, it.Hint = AppStatusOutdated, hintAvailable
	default:
		it.Status, it.Hint = AppStatusCompliant, hintUpToDate
	}

	// Risk: vulnerable apps 30-100 (worst CVE risk, KEV, reach), outdated
	// apps 5-25 (share of installs behind), others 0.
	switch it.Status {
	case AppStatusVulnerable:
		r := 30 + 0.55*float64(maxRisk) + 5*math.Log10(1+float64(it.DevicesVulnerable))
		if it.KEV {
			r += 10
		}
		it.Risk = math.Round(math.Min(100, r)*10) / 10
	case AppStatusOutdated:
		it.Risk = math.Round((5+20*float64(it.DevicesOutdated)/float64(max(1, it.Devices)))*10) / 10
	}

	it.AutoUpdate = "unknown"
	it.Manageable = "none"
	bestN = 0
	for _, ch := range []string{"agent", "jamf", "intune"} {
		if n := g.manage[ch]; n > bestN {
			it.Manageable, bestN = ch, n
		}
	}
	it.Patchable = false
}

// cveBefore orders an app's CVEs: highest CVSS, then risk, KEV, reach, ID.
func cveBefore(a, b *appCVE) bool {
	sa, sb := -1.0, -1.0
	if a.score != nil {
		sa = *a.score
	}
	if b.score != nil {
		sb = *b.score
	}
	switch {
	case sa != sb:
		return sa > sb
	case a.risk != b.risk:
		return a.risk > b.risk
	case a.kev != b.kev:
		return a.kev
	case len(a.devices) != len(b.devices):
		return len(a.devices) > len(b.devices)
	}
	return a.id > b.id
}

var statusRank = map[string]int{AppStatusVulnerable: 0, AppStatusOutdated: 1, AppStatusUnknown: 2, AppStatusCompliant: 3}

func sortApps(list []*appAgg, by string) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := &list[i].item, &list[j].item
		switch by {
		case "name":
			if !strings.EqualFold(a.Name, b.Name) {
				return localeLess(a.Name, b.Name)
			}
		case "devices":
			if a.Devices != b.Devices {
				return a.Devices > b.Devices
			}
		case "cvss":
			sa, sb := -1.0, -1.0
			if a.TopCVSS != nil {
				sa = *a.TopCVSS
			}
			if b.TopCVSS != nil {
				sb = *b.TopCVSS
			}
			if sa != sb {
				return sa > sb
			}
		case "cves":
			if a.CVEs != b.CVEs {
				return a.CVEs > b.CVEs
			}
		}
		if a.Risk != b.Risk {
			return a.Risk > b.Risk
		}
		if ra, rb := statusRank[a.Status], statusRank[b.Status]; ra != rb {
			return ra < rb
		}
		if a.Devices != b.Devices {
			return a.Devices > b.Devices
		}
		if !strings.EqualFold(a.Name, b.Name) {
			return localeLess(a.Name, b.Name)
		}
		return a.ID < b.ID
	})
}

// ---------------------------------------------------------------------------
// Queries

var (
	appRiskStatuses   = map[string]bool{AppStatusVulnerable: true, AppStatusOutdated: true, AppStatusCompliant: true, AppStatusUnknown: true}
	appRiskSeverities = map[string]bool{core.SeverityCritical: true, core.SeverityHigh: true, core.SeverityMedium: true, core.SeverityLow: true, "none": true}
	appRiskAutoUpdate = map[string]bool{"on": true, "off": true, "unknown": true}
	appRiskManageable = map[string]bool{"agent": true, "jamf": true, "intune": true, "none": true}
	appRiskSorts      = map[string]bool{"": true, "risk": true, "name": true, "devices": true, "cvss": true, "cves": true}
)

// SplitList splits repeated and comma-separated query values, trimmed and
// lower-cased, empty ones dropped.
func SplitList(values []string) []string {
	var out []string
	for _, v := range values {
		for _, p := range strings.Split(v, ",") {
			if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func checkValues(field string, values []string, allowed map[string]bool) error {
	if len(values) > 20 {
		return fmt.Errorf("%w: too many %s values", core.ErrInvalid, field)
	}
	for _, v := range values {
		if !allowed[v] {
			return fmt.Errorf("%w: unknown %s %q", core.ErrInvalid, field, v)
		}
	}
	return nil
}

func (q *AppRiskQuery) normalize() error {
	q.Platform = strings.ToLower(strings.TrimSpace(q.Platform))
	switch q.Platform {
	case "", "all":
		q.Platform = "all"
	case "windows", "macos":
	default:
		return fmt.Errorf("%w: platform must be all, windows or macos", core.ErrInvalid)
	}
	q.Q = strings.TrimSpace(q.Q)
	if len(q.Q) > 200 {
		return fmt.Errorf("%w: search is too long", core.ErrInvalid)
	}
	q.Sort = strings.ToLower(strings.TrimSpace(q.Sort))
	if !appRiskSorts[q.Sort] {
		return fmt.Errorf("%w: sort must be risk, name, devices, cvss or cves", core.ErrInvalid)
	}
	if q.Sort == "" {
		q.Sort = "risk"
	}
	for _, c := range []struct {
		name    string
		v       *[]string
		allowed map[string]bool
	}{{"status", &q.Status, appRiskStatuses}, {"severity", &q.Severity, appRiskSeverities},
		{"auto_update", &q.AutoUpdate, appRiskAutoUpdate}, {"manageable", &q.Manageable, appRiskManageable}} {
		*c.v = SplitList(*c.v)
		if err := checkValues(c.name, *c.v, c.allowed); err != nil {
			return err
		}
	}
	if q.Offset < 0 {
		q.Offset = 0
	}
	if q.Limit <= 0 {
		q.Limit = 50
	}
	if q.Limit > 500 {
		q.Limit = 500
	}
	return nil
}

func anyOf(list []string, v string) bool {
	if len(list) == 0 {
		return true
	}
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func (it *AppRiskItem) matches(q *AppRiskQuery, text string) bool {
	if q.Platform != "all" && it.Platform != q.Platform {
		return false
	}
	if !anyOf(q.Status, it.Status) || !anyOf(q.Severity, it.Severity) || !anyOf(q.AutoUpdate, it.AutoUpdate) || !anyOf(q.Manageable, it.Manageable) {
		return false
	}
	if text == "" {
		return true
	}
	if strings.Contains(strings.ToLower(it.Name), text) || strings.Contains(strings.ToLower(it.Publisher), text) {
		return true
	}
	up := strings.ToUpper(text)
	for _, id := range it.cveIDs {
		if strings.Contains(id, up) {
			return true
		}
	}
	return false
}

func filterApps(idx *appRiskIndex, q *AppRiskQuery) []*appAgg {
	text := strings.ToLower(q.Q)
	out := make([]*appAgg, 0, len(idx.apps))
	for _, g := range idx.apps {
		if g.item.matches(q, text) {
			out = append(out, g)
		}
	}
	if q.Sort != "risk" {
		sortApps(out, q.Sort)
	}
	return out
}

// AppRisk answers the 3rd-party apps view for snap.
func AppRisk(snap *core.PostureSnapshot, q AppRiskQuery) (*AppRiskResult, error) {
	if err := q.normalize(); err != nil {
		return nil, err
	}
	idx := appRiskFor(snap)
	sc := idx.summaries[q.Platform]
	list := filterApps(idx, &q)
	res := &AppRiskResult{GeneratedAt: snap.GeneratedAt, CoveragePct: sc.coveragePct, Devices: sc.devices, Sources: sc.sources,
		Summary: sc.summary, Items: []AppRiskItem{}, Total: len(list), Offset: q.Offset, Limit: q.Limit}
	for i := q.Offset; i < len(list) && i < q.Offset+q.Limit; i++ {
		res.Items = append(res.Items, list[i].item)
	}
	return res, nil
}

// AppRiskSummaryOf is the donuts and tiles only (dashboard widgets):
// platform all | windows | macos.
func AppRiskSummaryOf(snap *core.PostureSnapshot, platform string) (*AppRiskResult, error) {
	q := AppRiskQuery{Platform: platform}
	if err := q.normalize(); err != nil {
		return nil, err
	}
	sc := appRiskFor(snap).summaries[q.Platform]
	return &AppRiskResult{GeneratedAt: snap.GeneratedAt, CoveragePct: sc.coveragePct, Devices: sc.devices, Sources: sc.sources,
		Summary: sc.summary, Items: []AppRiskItem{}, Total: sc.summary.TotalApps}, nil
}

// AppRiskDevices lists the devices that have the app id: vulnerable
// first, then outdated, unknown, compliant; then by name. ErrNotFound for
// an unknown id.
func AppRiskDevices(snap *core.PostureSnapshot, id string, offset, limit int) (*AppRiskDevicesResult, error) {
	idx := appRiskFor(snap)
	g := idx.byID[id]
	if g == nil {
		return nil, fmt.Errorf("posture: app %q: %w", id, core.ErrNotFound)
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	rows := make([]AppRiskDevice, 0, len(g.installs))
	for _, in := range g.installs {
		d := &snap.Devices[in.dev]
		st := AppStatusCompliant
		switch {
		case len(in.cves) > 0:
			st = AppStatusVulnerable
		case in.version == "":
			st = AppStatusUnknown
		case in.outdated:
			st = AppStatusOutdated
		}
		row := AppRiskDevice{ID: d.ID, DeviceID: d.DeviceID, Name: firstNonEmpty(d.Hostname, d.SerialNumber, d.ID), Serial: d.SerialNumber,
			User: firstNonEmpty(d.User.Name, d.User.Email), Platform: d.Platform, InstalledVersion: in.version, Status: st,
			Source: d.AppsSource, CVEs: len(in.cves), LastCheckIn: d.LastCheckIn}
		var top *appCVE
		for cve := range in.cves {
			if c := g.cves[cve]; c != nil && (top == nil || cveBefore(c, top)) {
				top = c
			}
		}
		if top != nil {
			row.TopCVE = top.id
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if ra, rb := statusRank[a.Status], statusRank[b.Status]; ra != rb {
			return ra < rb
		}
		if a.CVEs != b.CVEs {
			return a.CVEs > b.CVEs
		}
		if !strings.EqualFold(a.Name, b.Name) {
			return localeLess(a.Name, b.Name)
		}
		return a.ID < b.ID
	})
	res := &AppRiskDevicesResult{App: g.item, Items: []AppRiskDevice{}, Total: len(rows), Offset: offset, Limit: limit}
	if offset < len(rows) {
		res.Items = rows[offset:min(len(rows), offset+limit)]
	}
	return res, nil
}

// WriteAppRiskCSV writes every app matching q (offset/limit ignored).
// Cells starting with = + - @ TAB CR are prefixed with '.
func WriteAppRiskCSV(snap *core.PostureSnapshot, q AppRiskQuery, w io.Writer) error {
	if err := q.normalize(); err != nil {
		return err
	}
	list := filterApps(appRiskFor(snap), &q)
	cw := csv.NewWriter(w)
	header := []string{"App", "Publisher", "Platform", "Status", "Hint", "Installed versions", "Latest version", "Latest source",
		"Top CVE", "Top CVSS", "Severity", "CVEs", "Known exploited", "Devices", "Devices vulnerable", "Devices outdated",
		"Auto-update", "Manageable", "Patchable", "Risk"}
	if err := cw.Write(header); err != nil {
		return err
	}
	yes := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	for _, g := range list {
		it := &g.item
		score := ""
		if it.TopCVSS != nil {
			score = strconv.FormatFloat(*it.TopCVSS, 'f', 1, 64)
		}
		vers := strings.Join(g.item.InstalledVersions, "; ")
		if it.VersionCount > len(it.InstalledVersions) {
			vers += fmt.Sprintf("; +%d more", it.VersionCount-len(it.InstalledVersions))
		}
		row := []string{it.Name, it.Publisher, it.Platform, it.Status, it.Hint, vers, it.LatestVersion, it.LatestSource,
			it.TopCVE, score, it.Severity, strconv.Itoa(it.CVEs), yes(it.KEV), strconv.Itoa(it.Devices),
			strconv.Itoa(it.DevicesVulnerable), strconv.Itoa(it.DevicesOutdated), it.AutoUpdate, it.Manageable, yes(it.Patchable),
			strconv.FormatFloat(it.Risk, 'f', 1, 64)}
		for i := range row {
			row[i] = NeutralizeCSVCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
