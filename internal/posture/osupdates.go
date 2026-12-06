package posture

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// macOS updates (issue #27, Phase 0 of docs/plans/mac-updates.md). Read
// only: this says which release fixes each Mac and how many OS CVEs it
// closes; nothing is installed and no MDM command or Jamf write is made.
//
// Inputs are the posture OS baselines (osBaselines: SOFA latest per
// major, else the newest version seen in the fleet; macOS majors more than
// supportedMacMajors behind the newest are no longer supported, as in
// osStatus), the device's merged OS vulnerabilities (recKey kind "os":
// Apple feed CVEs of the same major, CrowdStrike OS findings) and SOFA's
// supported-model list (core.OSBaselines.MacModelMajors).

// macOSUpdate computes MacOSUpdate for a Mac (nil for other platforms).
func macOSUpdate(d *core.FleetDevice, b osBaseline, models map[string][]int) *core.MacOSUpdate {
	if d.Platform != "macos" {
		return nil
	}
	u := &core.MacOSUpdate{Status: core.MacUpdateUnknown, Current: d.OS.Version, CurrentSource: d.OSSource, Hardware: "unknown"}
	if d.OS.Version == "" {
		u.CurrentSource = ""
	}
	if b.macPublished {
		u.TargetFrom = "apple"
	} else {
		u.TargetFrom = "fleet"
	}
	// Hardware: the newest supported major SOFA lists for the model.
	if majors := modelMajors(d, models); majors != nil {
		u.HardwareMaxMajor = majors[0]
		u.Hardware = "unsupported"
		if b.macLatestMajor != 0 && supportedMajor(majors[0], b.macLatestMajor) {
			u.Hardware = "supported"
		}
	}
	for _, v := range d.Vulnerabilities {
		if kind, _, ok := recKey(d, v); !ok || kind != "os" {
			continue
		}
		u.CVEsClosed++
		if v.KEV || v.Exploit == "Actively used" {
			u.ExploitedClosed++
		}
	}
	if d.OS.Version == "" || b.macLatestMajor == 0 {
		u.CVEsClosed, u.ExploitedClosed = 0, 0 // no target: nothing to close them with
		return u
	}
	major := majorOf(d.OS.Version)
	u.Major = major
	supported := supportedMajor(major, b.macLatestMajor)
	u.MajorSupported = &supported
	if latest := b.macLatestByMajor[major]; latest != "" && core.CompareVersions(d.OS.Version, latest) < 0 {
		u.SecurityTarget = latest
	}
	// Newest major this Mac can run: the hardware limit when known.
	top := b.macLatestMajor
	if u.HardwareMaxMajor != 0 && u.HardwareMaxMajor < top {
		top = u.HardwareMaxMajor
	}
	if top > major {
		u.MajorTarget = b.macLatestByMajor[top]
		if u.MajorTarget == "" && top == b.macLatestMajor {
			u.MajorTarget = b.macLatest
		}
	}
	// No longer supported: the newest major it can run, else at least the
	// last release of its own major (closes what that line fixed).
	switch {
	case !supported && u.Hardware == "unsupported":
		u.Status = core.MacUnsupported
		u.Target = firstNonEmpty(u.MajorTarget, u.SecurityTarget)
	case !supported:
		u.Status = core.MacMajorUpgrade
		u.Target = firstNonEmpty(u.MajorTarget, u.SecurityTarget)
	case u.SecurityTarget != "":
		u.Status = core.MacSecurityUpdate
		u.Target = u.SecurityTarget
	default:
		u.Status = core.MacUpToDate
	}
	if u.Target == "" {
		// Up to date (CrowdStrike may still list OS CVEs it has not
		// re-checked since the last update), or an unsupported Mac already
		// on the last release it can run: no update closes anything.
		u.CVEsClosed, u.ExploitedClosed = 0, 0
	}
	return u
}

// supportedMajor: major still gets security fixes (same rule as osStatus).
func supportedMajor(major, latestMajor int) bool {
	return core.MacReleaseIndex(latestMajor)-core.MacReleaseIndex(major) < supportedMacMajors
}

// modelMajors returns the majors SOFA lists for the Mac's model identifier
// or marketing name (newest first), nil when the model is not listed.
func modelMajors(d *core.FleetDevice, models map[string][]int) []int {
	if len(models) == 0 {
		return nil
	}
	for _, k := range []string{d.ModelIdentifier, d.Model} {
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			if m := models[k]; len(m) > 0 {
				return m
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// GET /posture/os-updates

// OSUpdatesQuery filters the macOS updates list.
type OSUpdatesQuery struct {
	Status    string // "" | up_to_date | security_update | major_upgrade | unsupported | unknown | needs_update (security_update + major_upgrade + unsupported)
	Source    string // "" | mdm | agent | jamf | intune | crowdstrike : only Macs that source reports
	Exploited bool   // only Macs where the update closes an actively exploited CVE
	MinCVEs   int    // only Macs where the update closes at least this many CVEs
	Major     int    // only Macs on this macOS major (0 = any)
	Search    string // computer, user or serial contains
	Offset    int
	Limit     int // 0 -> 100, max 1000
}

// OSUpdateRow is one Mac.
type OSUpdateRow struct {
	DeviceID  string            `json:"device_id"`
	Computer  string            `json:"computer"`
	Serial    string            `json:"serial,omitempty"`
	User      string            `json:"user,omitempty"`
	Model     string            `json:"model,omitempty"`
	ManagedBy []core.SourceKind `json:"managed_by"` // every source reporting the Mac (mdm, jamf, intune, agent, crowdstrike)
	core.MacOSUpdate
	// JamfID / JamfURL: the computer in Jamf Pro (JamfURL only when the
	// server knows the Jamf URL).
	JamfID   string     `json:"jamf_id,omitempty"`
	JamfURL  string     `json:"jamf_url,omitempty"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// PendingUpdates: OS updates the Ordinode Agent sees waiting on the Mac
	// (softwareupdate), nil when the agent does not report them.
	PendingUpdates []string `json:"pending_updates,omitempty"`
}

// OSUpdateCounts tallies Macs by status.
type OSUpdateCounts struct {
	Total          int `json:"total"`
	UpToDate       int `json:"up_to_date"`
	SecurityUpdate int `json:"security_update"`
	MajorUpgrade   int `json:"major_upgrade"`
	Unsupported    int `json:"unsupported"`
	Unknown        int `json:"unknown"`
	// Exploited: Macs whose update closes an actively exploited CVE.
	Exploited int `json:"exploited"`
	// CVEsClosed: OS CVE findings the updates close, summed over the Macs.
	CVEsClosed int `json:"cves_closed"`
	// MajorNotSupported: Macs on a major Apple no longer fixes.
	MajorNotSupported int `json:"major_not_supported"`
	// HardwareUnknown: Macs whose model is not in the SOFA model list.
	HardwareUnknown int `json:"hardware_unknown"`
}

func (c *OSUpdateCounts) add(r *OSUpdateRow) {
	c.Total++
	switch r.Status {
	case core.MacUpToDate:
		c.UpToDate++
	case core.MacSecurityUpdate:
		c.SecurityUpdate++
	case core.MacMajorUpgrade:
		c.MajorUpgrade++
	case core.MacUnsupported:
		c.Unsupported++
	default:
		c.Unknown++
	}
	if r.ExploitedClosed > 0 {
		c.Exploited++
	}
	c.CVEsClosed += r.CVEsClosed
	if r.MajorSupported != nil && !*r.MajorSupported {
		c.MajorNotSupported++
	}
	if r.Hardware == "unknown" {
		c.HardwareUnknown++
	}
}

// OSUpdatesResult is the macOS updates page.
type OSUpdatesResult struct {
	All      OSUpdateCounts                      `json:"all"`
	BySource map[core.SourceKind]*OSUpdateCounts `json:"by_source"`
	// Latest: newest macOS release per major the targets come from;
	// LatestMajor the newest major; From "apple" (SOFA) or "fleet".
	Latest      map[string]string `json:"latest"`
	LatestMajor int               `json:"latest_major,omitempty"`
	From        string            `json:"from"`
	// ModelData: the release data includes Apple's supported-model list
	// (hardware support can be told).
	ModelData bool `json:"model_data"`
	// JamfLinks: the server knows the Jamf Pro URL ("Open in Jamf").
	JamfLinks   bool          `json:"jamf_links"`
	Total       int           `json:"total"` // rows matching the filter
	Rows        []OSUpdateRow `json:"rows"`
	Offset      int           `json:"offset"`
	Limit       int           `json:"limit"`
	GeneratedAt time.Time     `json:"generated_at"`
}

// OSUpdatesOptions are server settings the list needs.
type OSUpdatesOptions struct {
	JamfURL string // Jamf Pro base URL ("" = no Open in Jamf links)
	// Published: release data the snapshot was built with (Latest,
	// ModelData). Zero = from the devices only.
	Published core.OSBaselines
}

var osUpdateOrder = map[string]int{core.MacUnsupported: 0, core.MacMajorUpgrade: 1, core.MacSecurityUpdate: 2, core.MacUpdateUnknown: 3, core.MacUpToDate: 4}

// JamfComputerURL is the Jamf Pro page of a computer ("" when either part
// is missing or the ID is not a number).
func JamfComputerURL(base, id string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" || id == "" {
		return ""
	}
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return ""
	}
	return base + "/computers.html?id=" + id + "&o=r"
}

func osUpdateRow(d *core.FleetDevice, jamfURL string) OSUpdateRow {
	r := OSUpdateRow{DeviceID: d.ID, Computer: d.Hostname, Serial: d.SerialNumber, Model: d.Model, LastSeen: d.LastCheckIn, ManagedBy: []core.SourceKind{}}
	r.User = d.User.Email
	if r.User == "" {
		r.User = d.User.Name
	}
	if d.MacOSUpdate != nil {
		r.MacOSUpdate = *d.MacOSUpdate
	} else {
		r.MacOSUpdate = core.MacOSUpdate{Status: core.MacUpdateUnknown, Current: d.OS.Version, Hardware: "unknown"}
	}
	for _, k := range []core.SourceKind{core.SourceMDM, core.SourceJamf, core.SourceIntune, core.SourceAgent, core.SourceCrowdStrike} {
		if _, ok := d.Sources[k]; ok {
			r.ManagedBy = append(r.ManagedBy, k)
		}
	}
	if p, ok := d.Sources[core.SourceJamf]; ok {
		r.JamfID = p.ID
		r.JamfURL = JamfComputerURL(jamfURL, p.ID)
	}
	if d.UpdatesAt != nil {
		r.PendingUpdates = []string{}
		for _, p := range d.PendingUpdates {
			r.PendingUpdates = append(r.PendingUpdates, p.Name)
		}
	}
	return r
}

func osUpdateRows(devices []core.FleetDevice, q OSUpdatesQuery, opts OSUpdatesOptions) ([]OSUpdateRow, *OSUpdatesResult, error) {
	status := strings.ToLower(strings.TrimSpace(q.Status))
	switch status {
	case "", core.MacUpToDate, core.MacSecurityUpdate, core.MacMajorUpgrade, core.MacUnsupported, core.MacUpdateUnknown, "needs_update":
	default:
		return nil, nil, fmt.Errorf("%w: status must be up_to_date, security_update, major_upgrade, unsupported, unknown or needs_update", core.ErrInvalid)
	}
	source := core.SourceKind(strings.ToLower(strings.TrimSpace(q.Source)))
	switch source {
	case "", core.SourceMDM, core.SourceAgent, core.SourceJamf, core.SourceIntune, core.SourceCrowdStrike:
	default:
		return nil, nil, fmt.Errorf("%w: source must be mdm, agent, jamf, intune or crowdstrike", core.ErrInvalid)
	}
	if len(q.Search) > 200 {
		return nil, nil, fmt.Errorf("%w: search is too long", core.ErrInvalid)
	}
	if q.MinCVEs < 0 {
		q.MinCVEs = 0
	}
	needle := strings.ToLower(strings.TrimSpace(q.Search))
	res := &OSUpdatesResult{BySource: map[core.SourceKind]*OSUpdateCounts{}, Latest: map[string]string{}, JamfLinks: JamfComputerURL(opts.JamfURL, "1") != ""}
	for m, v := range opts.Published.MacLatestByMajor {
		res.Latest[strconv.Itoa(m)] = v
		res.LatestMajor = max(res.LatestMajor, m)
	}
	res.From = "apple"
	if len(res.Latest) == 0 {
		res.From = "fleet"
	}
	res.ModelData = len(opts.Published.MacModelMajors) > 0
	var rows []OSUpdateRow
	for i := range devices {
		d := &devices[i]
		if d.Platform != "macos" {
			continue
		}
		r := osUpdateRow(d, opts.JamfURL)
		if res.From == "fleet" && r.Major != 0 {
			// No feed: show the newest version seen per major.
			if cur := res.Latest[strconv.Itoa(r.Major)]; cur == "" || core.CompareVersions(r.Current, cur) > 0 {
				res.Latest[strconv.Itoa(r.Major)] = r.Current
				res.LatestMajor = max(res.LatestMajor, r.Major)
			}
		}
		res.All.add(&r)
		for _, k := range r.ManagedBy {
			if res.BySource[k] == nil {
				res.BySource[k] = &OSUpdateCounts{}
			}
			res.BySource[k].add(&r)
		}
		if source != "" && !containsSource(r.ManagedBy, source) {
			continue
		}
		switch {
		case status == "needs_update":
			if r.Status != core.MacSecurityUpdate && r.Status != core.MacMajorUpgrade && r.Status != core.MacUnsupported {
				continue
			}
		case status != "" && r.Status != status:
			continue
		}
		if q.Exploited && r.ExploitedClosed == 0 {
			continue
		}
		if q.MinCVEs > 0 && r.CVEsClosed < q.MinCVEs {
			continue
		}
		if q.Major > 0 && r.Major != q.Major {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(r.Computer+" "+r.User+" "+r.Serial), needle) {
			continue
		}
		rows = append(rows, r)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := &rows[i], &rows[j]
		if osUpdateOrder[a.Status] != osUpdateOrder[b.Status] {
			return osUpdateOrder[a.Status] < osUpdateOrder[b.Status]
		}
		if a.ExploitedClosed != b.ExploitedClosed {
			return a.ExploitedClosed > b.ExploitedClosed
		}
		if a.CVEsClosed != b.CVEsClosed {
			return a.CVEsClosed > b.CVEsClosed
		}
		return localeLess(a.Computer, b.Computer)
	})
	res.Total = len(rows)
	return rows, res, nil
}

func containsSource(list []core.SourceKind, k core.SourceKind) bool {
	for _, x := range list {
		if x == k {
			return true
		}
	}
	return false
}

// OSUpdates builds the macOS updates page.
func OSUpdates(devices []core.FleetDevice, q OSUpdatesQuery, opts OSUpdatesOptions) (*OSUpdatesResult, error) {
	rows, res, err := osUpdateRows(devices, q, opts)
	if err != nil {
		return nil, err
	}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	q.Limit = min(q.Limit, 1000)
	q.Offset = max(q.Offset, 0)
	res.Offset, res.Limit = q.Offset, q.Limit
	res.Rows = []OSUpdateRow{}
	if q.Offset < len(rows) {
		res.Rows = rows[q.Offset:min(len(rows), q.Offset+q.Limit)]
	}
	return res, nil
}

// OSUpdateStatusLabel is the plain-words status (CSV, descriptions).
func OSUpdateStatusLabel(s string) string {
	switch s {
	case core.MacUpToDate:
		return "Up to date"
	case core.MacSecurityUpdate:
		return "Needs a security update"
	case core.MacMajorUpgrade:
		return "Needs a major upgrade"
	case core.MacUnsupported:
		return "Hardware unsupported"
	}
	return "Unknown"
}

var sourceCSVNames = map[core.SourceKind]string{core.SourceMDM: "Ordinode MDM", core.SourceAgent: "Ordinode Agent", core.SourceJamf: "Jamf", core.SourceIntune: "Intune", core.SourceCrowdStrike: "CrowdStrike"}

// WriteOSUpdatesCSV writes every matching Mac.
func WriteOSUpdatesCSV(devices []core.FleetDevice, q OSUpdatesQuery, opts OSUpdatesOptions, loc *time.Location, w io.Writer) error {
	rows, _, err := osUpdateRows(devices, q, opts)
	if err != nil {
		return err
	}
	if loc == nil {
		loc = time.UTC
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Computer", "Serial number", "User", "Model", "Current macOS", "Reported by", "Status", "Target", "Security update (same major)", "Newest major it can run",
		"CVEs closed", "Actively exploited closed", "Major supported by Apple", "Hardware supports a supported macOS", "Managed by", "Jamf computer ID", "Jamf link", "Last seen"}); err != nil {
		return err
	}
	for _, r := range rows {
		var managed []string
		for _, k := range r.ManagedBy {
			managed = append(managed, sourceCSVNames[k])
		}
		sup := "Unknown"
		if r.MajorSupported != nil {
			sup = map[bool]string{true: "Yes", false: "No"}[*r.MajorSupported]
		}
		hw := map[string]string{"supported": "Yes", "unsupported": "No"}[r.Hardware]
		if hw == "" {
			hw = "Unknown"
		}
		seen := ""
		if r.LastSeen != nil {
			seen = r.LastSeen.In(loc).Format("2006-01-02 15:04")
		}
		row := []string{r.Computer, r.Serial, r.User, r.Model, r.Current, sourceCSVNames[r.CurrentSource], OSUpdateStatusLabel(r.Status), r.Target, r.SecurityTarget, r.MajorTarget,
			strconv.Itoa(r.CVEsClosed), strconv.Itoa(r.ExploitedClosed), sup, hw, strings.Join(managed, ", "), r.JamfID, r.JamfURL, seen}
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

// WriteJamfSerialsCSV writes the serial numbers of the matching Macs that
// Jamf manages (one column "Serial Number", what Jamf Pro's static group
// and mass-action CSV upload reads), for Jamf's own managed software
// updates. Ordinode never writes to Jamf.
func WriteJamfSerialsCSV(devices []core.FleetDevice, q OSUpdatesQuery, opts OSUpdatesOptions, w io.Writer) error {
	q.Source = string(core.SourceJamf)
	rows, _, err := osUpdateRows(devices, q, opts)
	if err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Serial Number"}); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if r.Serial == "" || seen[r.Serial] {
			continue
		}
		seen[r.Serial] = true
		if err := cw.Write([]string{NeutralizeCSVCell(r.Serial)}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
