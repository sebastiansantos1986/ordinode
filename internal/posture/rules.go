package posture

import (
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SanitizeSoftwareRule validates and normalizes a rule (PatchOps
// sanitizeSoftwareRule): name required (<= 80), kind software|os, mode,
// severity (default high, prohibited medium), detect conditions must parse
// (App clause for software, Device query for os; Device conditions may not
// mention SoftwareRule), legacy name-pattern rules (fields "macos"/"windows"
// lists in old JSON) upgraded to conditions, CrowdStrike/Falcon required
// rules default DetectSource "crowdstrike", ID generated "rule_" + 12 hex
// when missing or malformed. Errors wrap core.ErrInvalid.
func SanitizeSoftwareRule(in core.SoftwareRule) (core.SoftwareRule, error) {
	return core.SoftwareRule{}, core.ErrNotImplemented
}

// DefaultSoftwareRules returns the PatchOps defaults: required CrowdStrike
// Falcon (critical, sensor), BeyondTrust EPM, Okta Verify (high);
// prohibited Tenable Nessus Agent, CyberArk EPM (medium).
func DefaultSoftwareRules() []core.SoftwareRule { return nil }

// EvaluateSoftwareRule returns installed / missing / unknown /
// not_applicable for one device.
func EvaluateSoftwareRule(rule core.SoftwareRule, d *core.FleetDevice, now time.Time) core.RuleResult {
	return core.RuleResult{}
}

// DescribeRule returns the plain-English scope and per-platform detection texts.
func DescribeRule(rule core.SoftwareRule) (scope string, detect map[string]string) { return "", nil }

// SanitizeTrackedPatch normalizes KB (core.NormalizeKB, 6-8 digits),
// builds ("10.0.26100.7171" or "26100.7171" -> "26100.7171", max 8),
// severity (default high), released date. Invalid KB -> ErrInvalid.
func SanitizeTrackedPatch(in core.TrackedPatch) (core.TrackedPatch, error) {
	return core.TrackedPatch{}, core.ErrNotImplemented
}

// EvaluateTrackedPatch infers a KB from the Windows build revision or the
// reported KB list (PatchOps evaluateTrackedPatch).
func EvaluateTrackedPatch(p core.TrackedPatch, d *core.FleetDevice) core.PatchState {
	return core.PatchState{}
}

// SanitizeDashboard validates a dashboard (name <= 80, <= 40 widgets,
// <= 8 series each, known types/tones, IDs "dash_"/"w_" generated); widgets
// without a valid series are dropped. Series queries are NOT parsed here.
func SanitizeDashboard(in core.Dashboard) (core.Dashboard, error) {
	return core.Dashboard{}, core.ErrNotImplemented
}

// CoverageWidget is the ready-made widget of a rule (donut per platform
// installed/missing/no data; trend for prohibited rules).
func CoverageWidget(rule core.SoftwareRule) core.Widget { return core.Widget{} }

// DefaultDashboards returns "IT - Security Agents Status" (one coverage
// widget per rule), "Windows Patch Rollout" and "Device Health".
func DefaultDashboards(rules []core.SoftwareRule) []core.Dashboard { return nil }

// SuggestedWidgets returns the "Add widget" templates (rule coverage,
// CrowdStrike sync/trend and CVE widgets when CrowdStrike is connected).
func SuggestedWidgets(rules []core.SoftwareRule, crowdstrike bool) []core.SuggestedWidget {
	return nil
}
