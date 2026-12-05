package core

import (
	"math"
	"strconv"
	"strings"
)

// Small pure helpers shared by the PatchOps-derived modules (posture,
// patching, agentapi, connectors, store). They are part of the architect's
// contract and are IMPLEMENTED here (not stubs) because several modules
// depend on them in parallel. Ported from PatchOps
// services/control-plane/src/patch-engine.mjs and posture-engine.mjs.

// CompareVersions compares two software version strings the way PatchOps'
// compareVersions does: both strings are lower-cased and split into runs of
// digits and runs of letters ("10.0.26100.7171" -> 10,0,26100,7171;
// "1.2b3" -> 1,2,b,3). Missing parts count as "0". Two numeric parts compare
// numerically; otherwise the parts compare as strings, except that a
// pre-release marker (a, alpha, b, beta, rc, pre, preview, dev, ...) ranks
// below any number, including the implicit "0" of a missing part, so
// "1.0b1" < "1.0" < "1.0.1" and "143.0-beta" < "143.0" as in semver. Other
// letters keep string order ("8u391" > "8", "1.1.1w" > "1.1.1"). Returns
// -1, 0 or +1.
//
//	CompareVersions("142.0.7444.59", "142.0.7444.162") == -1
//	CompareVersions("26.1", "26.1.0") == 0
//	CompareVersions("2.0", "10.0") == -1
func CompareVersions(a, b string) int {
	// Tokens are read in place (no slices): posture builds compare
	// versions hundreds of thousands of times (issue #12).
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	i, j := 0, 0
	for {
		var l, r string
		l, i = nextVersionToken(a, i)
		r, j = nextVersionToken(b, j)
		if l == "" && r == "" {
			return 0
		}
		if l == "" {
			l = "0"
		}
		if r == "" {
			r = "0"
		}
		ln, lok := numericToken(l)
		rn, rok := numericToken(r)
		if lok && rok {
			if c := compareDigits(ln, rn); c != 0 {
				return c
			}
			continue
		}
		if lok && preReleaseTokens[r] {
			return 1
		}
		if rok && preReleaseTokens[l] {
			return -1
		}
		if c := strings.Compare(l, r); c != 0 {
			return c
		}
	}
}

// versionKind is 1 for an ASCII digit, 2 for a lower-case ASCII letter and
// 0 for a separator (anything else, including non-ASCII bytes).
func versionKind(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return 1
	case c >= 'a' && c <= 'z':
		return 2
	}
	return 0
}

// nextVersionToken returns the run of digits or letters of s at or after
// i and the index after it ("" at the end).
func nextVersionToken(s string, i int) (string, int) {
	for i < len(s) && versionKind(s[i]) == 0 {
		i++
	}
	if i >= len(s) {
		return "", i
	}
	start, kind := i, versionKind(s[i])
	for i < len(s) && versionKind(s[i]) == kind {
		i++
	}
	return s[start:i], i
}

// preReleaseTokens are letter parts that mark a pre-release.
var preReleaseTokens = map[string]bool{
	"a": true, "alpha": true, "b": true, "beta": true, "rc": true, "pre": true, "preview": true,
	"dev": true, "snapshot": true, "nightly": true, "canary": true, "ea": true,
}

func numericToken(t string) (string, bool) {
	if t == "" {
		return "", false
	}
	for _, r := range t {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	t = strings.TrimLeft(t, "0")
	return t, true
}

// compareDigits compares two non-negative decimal strings without leading
// zeros (arbitrary length, so very long build numbers cannot overflow).
func compareDigits(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// placeholderSerials are firmware defaults that must never be used to
// correlate two records (PatchOps PLACEHOLDER_SERIALS).
var placeholderSerials = map[string]bool{
	"": true, "0": true, "NA": true, "NONE": true, "UNKNOWN": true,
	"DEFAULTSTRING": true, "TOBEFILLEDBYOEM": true, "SYSTEMSERIALNUMBER": true,
	"NOTAVAILABLE": true, "0123456789": true, "CHASSISSERIALNUMBER": true,
}

// NormalizeSerial returns the correlation form of a hardware serial number:
// upper-case ASCII letters and digits only. It returns "" for placeholder
// serials ("To Be Filled By O.E.M.", "N/A", "0", ...) and for anything
// shorter than 5 characters, which therefore never match anything.
//
// Device/agent/external-source correlation (posture merge, agent enrollment
// linking, Store.ListDevicesBySerial) uses exactly this function.
func NormalizeSerial(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if placeholderSerials[out] || len(out) < 5 {
		return ""
	}
	return out
}

// SoftwareIdentity is the stable catalog key of an application
// (PatchOps softwareIdentity): "<platform>:<identifier>" lower-cased, where
// identifier is the bundle identifier on macOS (falling back to the name)
// and the product code / bundle identifier / name on Windows (first
// non-empty). platform is lower-cased as given.
func SoftwareIdentity(platform, name, bundleID, productCode string) string {
	p := strings.ToLower(strings.TrimSpace(platform))
	var id string
	if p == string(PlatformMacOS) {
		id = firstNonEmpty(bundleID, name)
	} else {
		id = firstNonEmpty(productCode, bundleID, name)
	}
	return p + ":" + strings.ToLower(strings.TrimSpace(id))
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}

// Severity levels used by posture issues, catalog entries, rules, CVEs.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// SeverityWeight is the risk-score weight of a severity (PatchOps
// SEVERITY_WEIGHT): critical 40, high 20, medium 8, low 3, anything else 0.
// A device's risk score is the capped (100) sum over its issues; the fleet
// posture score is the average of 100 - risk.
func SeverityWeight(s string) int {
	switch s {
	case SeverityCritical:
		return 40
	case SeverityHigh:
		return 20
	case SeverityMedium:
		return 8
	case SeverityLow:
		return 3
	}
	return 0
}

// ValidSeverity reports whether s is critical, high, medium or low.
func ValidSeverity(s string) bool {
	return s == SeverityCritical || s == SeverityHigh || s == SeverityMedium || s == SeverityLow
}

// NormalizeKB returns "KB" + digits for inputs like "kb5032190", "5032190"
// or "KB5032190", or "" when the result is not KB followed by 4-8 digits.
func NormalizeKB(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "KB")
	if len(s) < 4 || len(s) > 8 {
		return ""
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return "KB" + s
}

// WindowsBuildParts splits a Windows version "10.0.<build>.<ubr>" into the
// feature build and the update build revision (0 when absent/invalid).
func WindowsBuildParts(version string) (build, ubr int) {
	parts := strings.Split(strings.TrimSpace(version), ".")
	if len(parts) > 2 {
		build, _ = strconv.Atoi(parts[2])
	}
	if len(parts) > 3 {
		ubr, _ = strconv.Atoi(parts[3])
	}
	return build, ubr
}

// MacReleaseIndex orders macOS major versions across the 15 -> 26 jump
// (macOS 26 "Tahoe" follows macOS 15 "Sequoia"): majors >= 26 map to
// 15 + (major - 25); others are returned unchanged.
func MacReleaseIndex(major int) int {
	if major >= 26 {
		return 15 + (major - 25)
	}
	return major
}

// VulnRisk scores one CVE from 0 to 100: severity (CVSS x 7, or the
// severity band), plus exploit likelihood (40 x sqrt(EPSS)), plus 10 when a
// public exploit exists; actively exploited CVEs (CISA KEV or "Actively
// used") score at least 85.
func VulnRisk(severity string, score, epss *float64, kev bool, exploit string) int {
	var r float64
	if score != nil && *score > 0 {
		r = *score * 7
	} else {
		switch severity {
		case SeverityCritical:
			r = 63
		case SeverityHigh:
			r = 52
		case SeverityMedium:
			r = 35
		case SeverityLow:
			r = 14
		default:
			r = 4
		}
	}
	if epss != nil && *epss > 0 {
		r += 40 * math.Sqrt(*epss)
	}
	switch exploit {
	case "Available", "Easily accessible":
		r += 10
	}
	if kev || exploit == "Actively used" {
		r = math.Max(r+25, 85)
	}
	return int(math.Min(100, math.Round(r)))
}

// VulnPriority is the band of a VulnRisk score.
func VulnPriority(risk int) string {
	switch {
	case risk >= 80:
		return PriorityFixNow
	case risk >= 60:
		return PriorityThisWeek
	case risk >= 35:
		return PriorityThisMonth
	}
	return PriorityWatch
}

// PriorityRank orders priorities (fix_now first).
func PriorityRank(p string) int {
	switch p {
	case PriorityFixNow:
		return 0
	case PriorityThisWeek:
		return 1
	case PriorityThisMonth:
		return 2
	}
	return 3
}
