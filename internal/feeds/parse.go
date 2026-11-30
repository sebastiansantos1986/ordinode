package feeds

import (
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SOFARelease is one macOS security release.
type SOFARelease struct {
	Version   string   `json:"version"`
	Name      string   `json:"name"` // UpdateName, default "macOS <version>"
	Date      string   `json:"date,omitempty"`
	URL       string   `json:"url,omitempty"` // SecurityInfo
	CVEs      []string `json:"cves"`
	Exploited []string `json:"exploited,omitempty"` // ActivelyExploitedCVEs ∪ CVEs marked true / ActivelyExploited
}

// SOFAMajor is one macOS major release line.
type SOFAMajor struct {
	Name     string        `json:"name"`   // OSVersion, e.g. "Tahoe 26"
	Latest   string        `json:"latest"` // Latest.ProductVersion
	Releases []SOFARelease `json:"releases"`
}

// SOFAData maps the macOS major (trailing number of OSVersion) to its line.
type SOFAData map[int]SOFAMajor

// ParseSOFA parses the SOFA macos_data_feed.json document. Entries whose
// OSVersion has no trailing number are skipped. Malformed JSON -> ErrInvalid.
func ParseSOFA(data []byte) (SOFAData, error) { return nil, core.ErrNotImplemented }

// MacCVE is an OS CVE a Mac is missing.
type MacCVE struct {
	CVE       string
	FixedIn   string
	Fix       string // "Update to <release name>"
	URL       string
	Exploited bool
}

// MacCVEsFor returns the CVEs fixed in releases of version's major that are
// newer than version (first fixing release wins, release order of the
// feed). nil when the major is not in the feed or version is empty.
func MacCVEsFor(version string, sofa SOFAData) []MacCVE { return nil }

// MSRCMonth is one entry of the MSRC updates list.
type MSRCMonth struct {
	ID       string // "2026-Nov"
	Title    string // DocumentTitle
	CvrfURL  string
	Released time.Time // InitialReleaseDate
	Revision string    // CurrentReleaseDate (or InitialReleaseDate)
}

// ParseMSRCUpdates parses the updates list and keeps the months with an ID
// like "2026-Nov", a CvrfUrl, released within months*31 days before now and
// not later than now + 24h, newest first.
func ParseMSRCUpdates(data []byte, now time.Time, months int) ([]MSRCMonth, error) {
	return nil, core.ErrNotImplemented
}

// MSRCRow is one Windows client fix: on feature Build, CVE is fixed from UBR.
type MSRCRow struct {
	Build     int      `json:"b"`
	CVE       string   `json:"c"`
	UBR       int      `json:"u"`
	KB        string   `json:"k,omitempty"` // "KB5070001"
	Severity  string   `json:"s"`
	Score     *float64 `json:"x,omitempty"`
	Exploited bool     `json:"e,omitempty"`
	Title     string   `json:"t,omitempty"`
}

// ParseCVRF flattens one monthly CVRF document into rows (Windows 10/11
// client products only; earliest UBR per (build, CVE)).
func ParseCVRF(data []byte) ([]MSRCRow, error) { return nil, core.ErrNotImplemented }

// MSRCIndex is build -> CVE -> earliest fixing row.
type MSRCIndex map[int]map[string]MSRCRow

// IndexMSRC merges monthly rows keeping the earliest UBR per (build, CVE).
func IndexMSRC(months ...[]MSRCRow) MSRCIndex { return nil }

// WindowsCVE is an OS CVE a PC is missing.
type WindowsCVE struct {
	CVE       string
	FixedIn   string // "10.0.<build>.<ubr>"
	Fix       string // "Install KB5070001 (build 26200.9974)" or "Update to build 26200.9974"
	KB        string
	Severity  string
	Score     *float64
	Exploited bool
	Title     string
}

// WindowsCVEsFor returns the CVEs of version's feature build whose fixing
// UBR is greater than version's UBR; nil when the build is not indexed or
// version has no UBR.
func WindowsCVEsFor(version string, idx MSRCIndex) []WindowsCVE { return nil }

// ParseKEV parses the CISA KEV catalog (keys upper-cased CVE IDs).
func ParseKEV(data []byte) (map[string]core.KEVEntry, error) { return nil, core.ErrNotImplemented }

// LatestUBRByBuild returns, per feature build, the highest fixing UBR in idx.
func LatestUBRByBuild(idx MSRCIndex) map[int]int { return nil }

// LatestMacByMajor returns, per major, SOFAMajor.Latest (non-empty only).
func LatestMacByMajor(sofa SOFAData) map[int]string { return nil }
