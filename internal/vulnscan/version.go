package vulnscan

import (
	"regexp"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var leadingVersion = regexp.MustCompile(`\d+(?:\.\d+)*`)

// CleanVersion returns the first dotted number of an inventory version
// ("6.2.11 (45591)" -> "6.2.11", "v1.106.2" -> "1.106.2"); "" when there
// is none. Inventories put build numbers, channels and architectures
// after the version; NVD ranges never contain them.
func CleanVersion(v string) string {
	return leadingVersion.FindString(v)
}

// Normalize returns the comparable form of a version from NVD or an
// inventory: surrounding space and a leading "v" removed, semver build
// metadata ("+build.5") dropped (it has no precedence), and NVD's
// escaping ("1.0\-beta") undone. Pre-release parts ("-rc.1", "beta") are
// kept: Compare ranks them below the release.
func Normalize(v string) string {
	v = strings.TrimSpace(strings.ReplaceAll(v, `\`, ""))
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if i := strings.IndexByte(v, '+'); i > 0 {
		v = v[:i]
	}
	return v
}

// Compare compares two versions: numeric parts numerically (any count of
// parts, so Windows 4-part "10.0.26100.7171" and Office "16.0.19328.20190"
// work, and "25.001" equals "25.1"), missing parts as 0 ("26.1" equals
// "26.1.0"), pre-releases below the release ("1.2.0-rc.1" < "1.2.0").
// See core.CompareVersions for the token rules. Returns -1, 0 or 1.
func Compare(a, b string) int {
	return core.CompareVersions(Normalize(a), Normalize(b))
}

// Range is one vulnerable version range of a product, as NVD's cpeMatch
// writes it: empty bounds are open, Exact matches one version. Platforms
// limits it to "macos" / "windows" when NVD's configuration says the
// product is only vulnerable running on that OS (nil = any).
type Range struct {
	Exact     string   `json:"x,omitempty"`
	SI        string   `json:"si,omitempty"` // versionStartIncluding
	SE        string   `json:"se,omitempty"` // versionStartExcluding
	EI        string   `json:"ei,omitempty"` // versionEndIncluding
	EE        string   `json:"ee,omitempty"` // versionEndExcluding (= first fixed version)
	Platforms []string `json:"p,omitempty"`
}

// Contains reports whether version v (already cleaned) is in the range.
func (r Range) Contains(v string) bool {
	if v == "" {
		return false
	}
	if r.Exact != "" {
		return Compare(v, r.Exact) == 0
	}
	if r.SI != "" && Compare(v, r.SI) < 0 {
		return false
	}
	if r.SE != "" && Compare(v, r.SE) <= 0 {
		return false
	}
	if r.EI != "" && Compare(v, r.EI) > 0 {
		return false
	}
	if r.EE != "" && Compare(v, r.EE) >= 0 {
		return false
	}
	return true
}

// AppliesTo reports whether the range applies to a device platform.
func (r Range) AppliesTo(platform string) bool {
	if len(r.Platforms) == 0 {
		return true
	}
	for _, p := range r.Platforms {
		if p == platform {
			return true
		}
	}
	return false
}
