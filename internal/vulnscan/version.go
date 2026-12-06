package vulnscan

import (
	"regexp"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var (
	leadingVersion = regexp.MustCompile(`\d+(?:\.\d+)*`)
	// preReleaseTag: a pre-release tag right after the version (the tags
	// core.CompareVersions ranks below a release) with its number; the tag
	// must end the word ("1.0 build 5" has none).
	preReleaseTag = regexp.MustCompile(`(?i)^[-._~ ]?(alpha|beta|preview|pre|rc|dev|snapshot|nightly|canary|ea|a|b)(?:[ .-]?(\d+))?(?:[^a-z0-9]|$)`)
)

// CleanVersion returns the first dotted number of an inventory version
// and its pre-release tag ("6.2.11 (45591)" -> "6.2.11", "v1.106.2" ->
// "1.106.2", "1.2.0-rc.1" -> "1.2.0-rc.1", "8.6b2" -> "8.6-b.2"); "" when
// there is none. Inventories put build numbers, channels and
// architectures after the version, which NVD ranges never contain. The
// pre-release tag is kept so a release candidate compares below the
// release that fixes a CVE (otherwise "1.2.0-rc.1" would count as fixed
// by "1.2.0"); other words ("1.96.0-insider", "140.4.0esr") are dropped.
func CleanVersion(v string) string {
	loc := leadingVersion.FindStringIndex(v)
	if loc == nil {
		return ""
	}
	out := v[loc[0]:loc[1]]
	if m := preReleaseTag.FindStringSubmatch(v[loc[1]:]); m != nil {
		out += "-" + strings.ToLower(m[1])
		if m[2] != "" {
			out += "." + m[2]
		}
	}
	return out
}

// Normalize returns the comparable form of a version from NVD (or one
// CleanVersion returned): surrounding space and a leading "v" removed,
// semver build metadata ("+build.5") dropped (it has no precedence), and
// NVD's escaping ("1.0\-beta") undone. Pre-release parts ("-rc.1",
// "beta") are kept: Compare ranks them below the release.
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
	// Ed is the CPE sw_edition when it names a release track ("classic",
	// "continuous": Adobe Acrobat / Reader); "" = any track.
	Ed string `json:"ed,omitempty"`
}

// InTrack reports whether the range applies to an installed version of
// track (Product.Track; "" = unknown, every range applies).
func (r Range) InTrack(track string) bool {
	return r.Ed == "" || track == "" || strings.EqualFold(r.Ed, track)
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
