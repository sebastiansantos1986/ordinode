package posture

import (
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// AppInventoryQuery filters the fleet-wide app inventory.
type AppInventoryQuery struct {
	App      string   // case-insensitive substring of the app name ("" = every app)
	Names    []string // exact app names, any of them (case-insensitive); when set, App is ignored
	Version  string   // "24.3" (starts with), "=24.3.1" (exact), or "<24.3" / "<=" / ">" / ">=" (compare)
	Platform string   // "" | windows | macos
	Sort     string   // computer (default) | app | version
	// Missing lists computers with no matching app instead: none of the
	// names (or the App text), or only versions outside Version. Only
	// platforms where a matching app exists are checked, unless Platform
	// is set. Computers without app inventory are listed as no_inventory.
	Missing bool
	Offset  int
	Limit   int // 0 -> 100, max 1000
}

// AppInventoryRow is one app on one computer.
type AppInventoryRow struct {
	DeviceID      string          `json:"device_id"`
	Computer      string          `json:"computer"`
	Serial        string          `json:"serial,omitempty"`
	Platform      string          `json:"platform"`
	User          string          `json:"user,omitempty"`
	App           string          `json:"app"`
	Version       string          `json:"version"`
	Publisher     string          `json:"publisher,omitempty"`
	Path          string          `json:"path,omitempty"`
	Source        core.SourceKind `json:"source"`
	Status        string          `json:"status,omitempty"` // missing mode: missing | other_version | no_inventory
	JamfSeen      *time.Time      `json:"jamf_last_check_in,omitempty"`
	IntuneSeen    *time.Time      `json:"intune_last_check_in,omitempty"`
	CrowdStrikeAt *time.Time      `json:"crowdstrike_last_seen,omitempty"`
}

// AppInventoryCount is a name or version tally.
type AppInventoryCount struct {
	Value    string `json:"value"`
	Platform string `json:"platform,omitempty"`
	Devices  int    `json:"devices"`
}

// AppInventoryResult is one page of rows plus tallies over every match.
type AppInventoryResult struct {
	Total       int                 `json:"total"`        // matching rows
	Computers   int                 `json:"computers"`    // computers with a matching row
	ByPlatform  map[string]int      `json:"by_platform"`  // computers per platform
	Apps        []AppInventoryCount `json:"apps"`         // top matching app names (max 50)
	Versions    []AppInventoryCount `json:"versions"`     // versions of the matching apps (max 50)
	WithoutApps map[string]int      `json:"without_apps"` // computers with no app inventory, per platform
	Rows        []AppInventoryRow   `json:"rows"`
	Missing     bool                `json:"missing"`             // rows are computers without the app
	MissingBy   map[string]int      `json:"missing_by_platform"` // missing mode: computers per platform (incl. no inventory)
	Offset      int                 `json:"offset"`
	Limit       int                 `json:"limit"`
	SingleApp   bool                `json:"single_app"` // every match has the same name (versions are meaningful)
	GeneratedAt time.Time           `json:"generated_at"`
}

var reVersionOp = regexp.MustCompile(`^(<=|>=|<|>|=)\s*(.+)$`)

// versionMatcher accepts one filter or a comma-separated list (any of):
// "30.9" starts with, "=30.9.208" exact, "<30.9" / "<=" / ">" / ">=" compare.
func versionMatcher(v string) (func(string) bool, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return func(string) bool { return true }, nil
	}
	if len(v) > 2000 {
		return nil, fmt.Errorf("%w: version filter is too long", core.ErrInvalid)
	}
	var ms []func(string) bool
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		if len(ms) >= 100 {
			return nil, fmt.Errorf("%w: choose at most 100 versions", core.ErrInvalid)
		}
		ms = append(ms, oneVersionMatcher(part))
	}
	if len(ms) == 0 {
		return func(string) bool { return true }, nil
	}
	return func(x string) bool {
		for _, m := range ms {
			if m(x) {
				return true
			}
		}
		return false
	}, nil
}

func oneVersionMatcher(v string) func(string) bool {
	m := reVersionOp.FindStringSubmatch(v)
	if m == nil {
		lv := strings.ToLower(v)
		return func(x string) bool { return strings.HasPrefix(strings.ToLower(x), lv) }
	}
	want := strings.TrimSpace(m[2])
	return func(x string) bool {
		if x == "" {
			return false
		}
		c := core.CompareVersions(x, want)
		switch m[1] {
		case "=":
			return strings.EqualFold(x, want) || c == 0
		case "<":
			return c < 0
		case "<=":
			return c <= 0
		case ">":
			return c > 0
		default:
			return c >= 0
		}
	}
}

// AppInventory filters every app on every device.
func AppInventory(devices []core.FleetDevice, q AppInventoryQuery) (*AppInventoryResult, error) {
	rows, res, err := appInventoryRows(devices, q)
	if err != nil {
		return nil, err
	}
	if q.Limit <= 0 {
		q.Limit = 100
	}
	q.Limit = min(q.Limit, 1000)
	q.Offset = max(q.Offset, 0)
	res.Offset, res.Limit = q.Offset, q.Limit
	if q.Offset < len(rows) {
		res.Rows = rows[q.Offset:min(len(rows), q.Offset+q.Limit)]
	} else {
		res.Rows = []AppInventoryRow{}
	}
	return res, nil
}

func appInventoryRows(devices []core.FleetDevice, q AppInventoryQuery) ([]AppInventoryRow, *AppInventoryResult, error) {
	if len(q.App) > 200 {
		return nil, nil, fmt.Errorf("%w: application filter is too long", core.ErrInvalid)
	}
	if len(q.Names) > 50 {
		return nil, nil, fmt.Errorf("%w: choose at most 50 applications", core.ErrInvalid)
	}
	wanted := map[string]bool{}
	for _, n := range q.Names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" && len(n) <= 200 {
			wanted[n] = true
		}
	}
	vm, err := versionMatcher(q.Version)
	if err != nil {
		return nil, nil, err
	}
	needle := strings.ToLower(strings.TrimSpace(q.App))
	platform := strings.ToLower(strings.TrimSpace(q.Platform))
	if q.Missing && needle == "" && len(wanted) == 0 {
		return nil, nil, fmt.Errorf("%w: choose the applications to look for", core.ErrInvalid)
	}
	res := &AppInventoryResult{ByPlatform: map[string]int{}, WithoutApps: map[string]int{}, MissingBy: map[string]int{}, Missing: q.Missing, GeneratedAt: time.Now().UTC()}
	nameOK := func(n string) bool {
		if len(wanted) > 0 {
			return wanted[strings.ToLower(n)]
		}
		return needle == "" || strings.Contains(strings.ToLower(n), needle)
	}
	appPlatforms := map[string]bool{}
	type candidate struct {
		d     core.FleetDevice
		other *core.SourceApp
	}
	var candidates []candidate
	seen := func(d core.FleetDevice, k core.SourceKind) *time.Time {
		if p, ok := d.Sources[k]; ok {
			return p.LastCheckIn
		}
		return nil
	}
	type key struct{ v, p string }
	names := map[key]map[string]bool{}
	versions := map[key]map[string]bool{}
	var rows []AppInventoryRow
	for _, d := range devices {
		if platform != "" && d.Platform != platform {
			continue
		}
		if d.AppsSource == "" {
			res.WithoutApps[d.Platform]++
			if q.Missing {
				candidates = append(candidates, candidate{d: d})
			}
			continue
		}
		user := d.User.Email
		if user == "" {
			user = d.User.Name
		}
		hit := false
		var other *core.SourceApp
		for i, a := range d.Apps {
			if !nameOK(a.Name) {
				continue
			}
			appPlatforms[d.Platform] = true
			// Versions are tallied before the version filter, so every version
			// stays listed (and selectable) while some are picked.
			vk := key{a.Version, d.Platform}
			if versions[vk] == nil {
				versions[vk] = map[string]bool{}
			}
			versions[vk][d.ID] = true
			if !vm(a.Version) {
				if other == nil {
					other = &d.Apps[i]
				}
				continue
			}
			hit = true
			if q.Missing {
				continue
			}
			rows = append(rows, AppInventoryRow{DeviceID: d.ID, Computer: d.Hostname, Serial: d.SerialNumber, Platform: d.Platform, User: user,
				App: a.Name, Version: a.Version, Publisher: a.Publisher, Path: a.Path, Source: d.AppsSource,
				JamfSeen: seen(d, core.SourceJamf), IntuneSeen: seen(d, core.SourceIntune), CrowdStrikeAt: seen(d, core.SourceCrowdStrike)})
			nk := key{a.Name, d.Platform}
			if names[nk] == nil {
				names[nk] = map[string]bool{}
			}
			names[nk][d.ID] = true
		}
		if hit {
			res.Computers++
			res.ByPlatform[d.Platform]++
		} else if q.Missing {
			candidates = append(candidates, candidate{d: d, other: other})
		}
	}
	for _, c := range candidates {
		d := c.d
		if platform == "" && !appPlatforms[d.Platform] {
			continue // the app does not exist on this platform at all
		}
		user := d.User.Email
		if user == "" {
			user = d.User.Name
		}
		row := AppInventoryRow{DeviceID: d.ID, Computer: d.Hostname, Serial: d.SerialNumber, Platform: d.Platform, User: user, Source: d.AppsSource,
			JamfSeen: seen(d, core.SourceJamf), IntuneSeen: seen(d, core.SourceIntune), CrowdStrikeAt: seen(d, core.SourceCrowdStrike)}
		switch {
		case d.AppsSource == "":
			row.Status, row.App = "no_inventory", "(no app inventory)"
		case c.other != nil:
			row.Status, row.App, row.Version, row.Publisher, row.Path = "other_version", c.other.Name, c.other.Version, c.other.Publisher, c.other.Path
		default:
			row.Status, row.App = "missing", "(not installed)"
		}
		res.MissingBy[d.Platform]++
		rows = append(rows, row)
	}
	tally := func(m map[key]map[string]bool, byVersion bool) []AppInventoryCount {
		out := make([]AppInventoryCount, 0, len(m))
		for k, ids := range m {
			v := k.v
			if v == "" && byVersion {
				v = "(no version)"
			}
			out = append(out, AppInventoryCount{Value: v, Platform: k.p, Devices: len(ids)})
		}
		sort.Slice(out, func(i, j int) bool {
			if byVersion && out[i].Platform == out[j].Platform {
				return core.CompareVersions(out[i].Value, out[j].Value) > 0
			}
			if out[i].Devices != out[j].Devices {
				return out[i].Devices > out[j].Devices
			}
			return out[i].Value < out[j].Value
		})
		if len(out) > 50 {
			out = out[:50]
		}
		return out
	}
	res.Apps = tally(names, false)
	distinct := map[string]bool{}
	for k := range names {
		distinct[strings.ToLower(k.v)] = true
	}
	res.SingleApp = len(distinct) == 1 || len(wanted) > 0
	res.Versions = []AppInventoryCount{}
	if res.SingleApp || needle != "" {
		res.Versions = tally(versions, true)
		sort.SliceStable(res.Versions, func(i, j int) bool { return res.Versions[i].Platform < res.Versions[j].Platform })
	}

	switch q.Sort {
	case "app":
		sort.SliceStable(rows, func(i, j int) bool {
			if !strings.EqualFold(rows[i].App, rows[j].App) {
				return strings.ToLower(rows[i].App) < strings.ToLower(rows[j].App)
			}
			return strings.ToLower(rows[i].Computer) < strings.ToLower(rows[j].Computer)
		})
	case "version":
		sort.SliceStable(rows, func(i, j int) bool {
			if c := core.CompareVersions(rows[i].Version, rows[j].Version); c != 0 {
				return c < 0
			}
			return strings.ToLower(rows[i].Computer) < strings.ToLower(rows[j].Computer)
		})
	default:
		sort.SliceStable(rows, func(i, j int) bool {
			if !strings.EqualFold(rows[i].Computer, rows[j].Computer) {
				return strings.ToLower(rows[i].Computer) < strings.ToLower(rows[j].Computer)
			}
			return strings.ToLower(rows[i].App) < strings.ToLower(rows[j].App)
		})
	}
	res.Total = len(rows)
	return rows, res, nil
}

// WriteAppInventoryCSV writes every matching row (no paging).
func WriteAppInventoryCSV(devices []core.FleetDevice, q AppInventoryQuery, loc *time.Location, w io.Writer) error {
	rows, _, err := appInventoryRows(devices, q)
	if err != nil {
		return err
	}
	if loc == nil {
		loc = time.UTC
	}
	ts := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.In(loc).Format("2006-01-02 15:04")
	}
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"Computer", "Serial number", "Platform", "User", "Application", "Version", "Publisher", "Application path",
		"App inventory from", "Jamf last check-in", "Intune last check-in", "CrowdStrike last seen", "Status"}); err != nil {
		return err
	}
	for _, r := range rows {
		row := []string{r.Computer, r.Serial, platformLabel(r.Platform), r.User, r.App, r.Version, r.Publisher, r.Path, string(r.Source),
			ts(r.JamfSeen), ts(r.IntuneSeen), ts(r.CrowdStrikeAt), statusLabel(r.Status)}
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

func statusLabel(s string) string {
	switch s {
	case "missing":
		return "Missing"
	case "other_version":
		return "Other version"
	case "no_inventory":
		return "No app inventory"
	}
	return "Installed"
}
