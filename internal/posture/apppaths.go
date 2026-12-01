package posture

import (
	"encoding/csv"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/posture/query"
)

// AppPathsQuery selects the rows of the app-paths CSV.
type AppPathsQuery struct {
	App      string             // case-insensitive substring of the app name
	Rule     *core.SoftwareRule // or: match apps the way this software rule does
	Platform string             // "" | windows | macos
	Show     string             // "" or all | installed | missing
	Location *time.Location     // check-in times are written in this zone (nil = UTC)
}

// AppPathsColumns is the CSV header.
var AppPathsColumns = []string{"Computer", "Serial number", "Platform", "User", "Application", "Version", "Application path",
	"App inventory from", "Jamf last check-in", "Intune last check-in", "CrowdStrike last seen"}

// WriteAppPathsCSV writes one row per matching app per device, plus one
// "(not installed)" row for devices with app inventory but no match, and
// one "(no app inventory)" row for devices with no inventory at all.
func WriteAppPathsCSV(devices []core.FleetDevice, q AppPathsQuery, w io.Writer) error {
	needle := strings.ToLower(strings.TrimSpace(q.App))
	var cr *compiledRule
	if q.Rule != nil {
		if q.Rule.Kind == core.RuleKindOS {
			return fmt.Errorf("%w: %q is an OS rule, not a software rule", core.ErrInvalid, q.Rule.Name)
		}
		c, err := cachedRule(*q.Rule)
		if err != nil {
			return fmt.Errorf("%w: rule %q: %v", core.ErrInvalid, q.Rule.Name, err)
		}
		cr = &c
	} else if needle == "" {
		return fmt.Errorf("%w: choose an application", core.ErrInvalid)
	}
	now := time.Now()
	show := strings.ToLower(q.Show)
	switch show {
	case "", "all", "installed", "missing":
	default:
		return fmt.Errorf("%w: show must be all, installed or missing", core.ErrInvalid)
	}
	platform := strings.ToLower(q.Platform)
	loc := q.Location
	if loc == nil {
		loc = time.UTC
	}
	when := func(d core.FleetDevice, k core.SourceKind) string {
		if p, ok := d.Sources[k]; ok && p.LastCheckIn != nil {
			return p.LastCheckIn.In(loc).Format("2006-01-02 15:04")
		}
		return ""
	}

	sorted := append([]core.FleetDevice(nil), devices...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return strings.ToLower(sorted[i].Hostname) < strings.ToLower(sorted[j].Hostname)
	})

	cw := csv.NewWriter(w)
	if err := cw.Write(AppPathsColumns); err != nil {
		return err
	}
	write := func(d core.FleetDevice, app, version, path string) error {
		row := []string{d.Hostname, d.SerialNumber, platformLabel(d.Platform), d.User.Email, app, version, path,
			string(d.AppsSource), when(d, core.SourceJamf), when(d, core.SourceIntune), when(d, core.SourceCrowdStrike)}
		if row[3] == "" {
			row[3] = d.User.Name
		}
		for i := range row {
			row[i] = NeutralizeCSVCell(row[i])
		}
		return cw.Write(row)
	}
	for _, d := range sorted {
		if platform != "" && strings.ToLower(d.Platform) != platform {
			continue
		}
		var matches []core.SourceApp
		if cr != nil {
			cond := cr.apps[d.Platform]
			if cond == nil || (cr.scope != nil && !query.MatchDevice(cr.scope, &d, now)) {
				continue // the rule does not apply to this device
			}
			for _, a := range d.Apps {
				if query.MatchApp(cond, a, now) {
					matches = append(matches, a)
				}
			}
		} else {
			for _, a := range d.Apps {
				if strings.Contains(strings.ToLower(a.Name), needle) {
					matches = append(matches, a)
				}
			}
		}
		switch {
		case len(matches) > 0:
			if show == "missing" {
				continue
			}
			for _, a := range matches {
				if err := write(d, a.Name, a.Version, a.Path); err != nil {
					return err
				}
			}
		case show == "installed":
			continue
		case d.AppsSource == "":
			if err := write(d, "(no app inventory)", "", ""); err != nil {
				return err
			}
		default:
			if err := write(d, "(not installed)", "", ""); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

func platformLabel(p string) string {
	switch strings.ToLower(p) {
	case "windows":
		return "Windows"
	case "macos":
		return "macOS"
	}
	return p
}
