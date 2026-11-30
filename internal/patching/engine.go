package patching

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Catalog field limits (PatchOps store.mjs saveCatalogEntry).
const (
	maxCatalogName       = 120
	maxCatalogIdentifier = 180
	maxCatalogVersion    = 80
)

// CatalogSourceAdministrator is CatalogEntry.Source for every entry.
const CatalogSourceAdministrator = "administrator_baseline"

// invalidError is a readable validation message that wraps core.ErrInvalid
// without the "invalid argument" prefix (the API shows Error() as is).
type invalidError struct{ msg string }

func (e *invalidError) Error() string { return e.msg }
func (e *invalidError) Unwrap() error { return core.ErrInvalid }

func invalidf(format string, a ...any) error { return &invalidError{msg: fmt.Sprintf(format, a...)} }

// conflictError is the ErrConflict counterpart of invalidError.
type conflictError struct{ msg string }

func (e *conflictError) Error() string { return e.msg }
func (e *conflictError) Unwrap() error { return core.ErrConflict }

// clip trims s and cuts it to at most max runes (PatchOps
// String(v).trim().slice(0, max)).
func clip(s string, max int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:max]))
}

// SanitizeCatalogInput validates and trims a catalog input and returns it
// with its identity. Errors wrap core.ErrInvalid.
func SanitizeCatalogInput(in core.CatalogInput) (core.CatalogInput, string, error) {
	out := core.CatalogInput{
		Platform:        core.Platform(strings.ToLower(strings.TrimSpace(string(in.Platform)))),
		Name:            clip(in.Name, maxCatalogName),
		Identifier:      clip(in.Identifier, maxCatalogIdentifier),
		ApprovedVersion: clip(in.ApprovedVersion, maxCatalogVersion),
		Severity:        strings.ToLower(strings.TrimSpace(in.Severity)),
	}
	switch {
	case !out.Platform.Valid():
		return core.CatalogInput{}, "", invalidf("Platform must be macos or windows")
	case out.Name == "":
		return core.CatalogInput{}, "", invalidf("Give the software a name")
	case out.Identifier == "":
		return core.CatalogInput{}, "", invalidf("Set the bundle identifier or product code")
	case out.ApprovedVersion == "":
		return core.CatalogInput{}, "", invalidf("Set the approved version")
	}
	if !core.ValidSeverity(out.Severity) {
		out.Severity = core.SeverityMedium
	}
	identity := core.SoftwareIdentity(string(out.Platform), out.Name, out.Identifier, out.Identifier)
	return out, identity, nil
}

// AppIdentity is the catalog identity of an installed app on a platform
// (PatchOps softwareIdentity with the app's bundle id / name).
func AppIdentity(platform string, app core.SourceApp) string {
	return core.SoftwareIdentity(platform, app.Name, app.BundleID, "")
}

// Assess compares a device's apps with the catalog (PatchOps assessDevice).
func Assess(d *core.FleetDevice, catalog []core.CatalogEntry) ([]core.Finding, core.DevicePatchSummary) {
	sum := core.DevicePatchSummary{HighestSeverity: "none"}
	if d == nil {
		return []core.Finding{}, sum
	}
	byIdentity := make(map[string]*core.CatalogEntry, len(catalog))
	for i := range catalog {
		byIdentity[catalog[i].Identity] = &catalog[i]
	}
	findings := make([]core.Finding, 0, len(d.Apps))
	critical, high := false, false
	for _, app := range d.Apps {
		f := core.Finding{
			DeviceID:         d.ID,
			Hostname:         d.Hostname,
			Platform:         d.Platform,
			SoftwareName:     app.Name,
			Identity:         AppIdentity(d.Platform, app),
			InstalledVersion: app.Version,
			Status:           core.FindingUnmanaged,
		}
		if e := byIdentity[f.Identity]; e != nil {
			f.CatalogID = e.ID
			f.ApprovedVersion = e.ApprovedVersion
			f.Severity = e.Severity
			sum.Managed++
			if core.CompareVersions(app.Version, e.ApprovedVersion) < 0 {
				f.Status = core.FindingOutdated
				sum.Outdated++
				critical = critical || e.Severity == core.SeverityCritical
				high = high || e.Severity == core.SeverityHigh
			} else {
				f.Status = core.FindingCompliant
				sum.Compliant++
			}
		}
		findings = append(findings, f)
	}
	sum.Installed = len(findings)
	switch {
	case critical:
		sum.HighestSeverity = core.SeverityCritical
	case high:
		sum.HighestSeverity = core.SeverityHigh
	case sum.Outdated > 0:
		sum.HighestSeverity = core.SeverityMedium
	}
	return findings, sum
}

// filterFindings applies a FindingFilter (without paging) and sorts by
// severity (highest first), hostname, software name.
func filterFindings(all []core.Finding, f core.FindingFilter) []core.Finding {
	status := strings.ToLower(strings.TrimSpace(f.Status))
	out := make([]core.Finding, 0)
	for _, x := range all {
		switch status {
		case "":
			if x.Status != core.FindingOutdated {
				continue
			}
		case core.FindingStatusAll:
		default:
			if x.Status != status {
				continue
			}
		}
		if f.Platform != "" && !strings.EqualFold(x.Platform, f.Platform) {
			continue
		}
		if f.Severity != "" && !strings.EqualFold(x.Severity, f.Severity) {
			continue
		}
		if f.DeviceID != "" && x.DeviceID != f.DeviceID {
			continue
		}
		if f.CatalogID != "" && x.CatalogID != f.CatalogID {
			continue
		}
		out = append(out, x)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if wa, wb := core.SeverityWeight(a.Severity), core.SeverityWeight(b.Severity); wa != wb {
			return wa > wb
		}
		if ha, hb := strings.ToLower(a.Hostname), strings.ToLower(b.Hostname); ha != hb {
			return ha < hb
		}
		if a.DeviceID != b.DeviceID {
			return a.DeviceID < b.DeviceID
		}
		return strings.ToLower(a.SoftwareName) < strings.ToLower(b.SoftwareName)
	})
	return out
}

// page applies offset pagination to a slice.
func page[T any](items []T, p core.Page) []T {
	p = p.Normalize()
	if p.Offset >= len(items) {
		return []T{}
	}
	end := p.Offset + p.Limit
	if end > len(items) {
		end = len(items)
	}
	return items[p.Offset:end]
}

// NeutralizeCSVCell prefixes cells starting with = + - @ TAB CR with "'".
func NeutralizeCSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
