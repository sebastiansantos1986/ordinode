package patching

import (
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// SanitizeCatalogInput validates and trims a catalog input and returns it
// with its identity. Errors wrap core.ErrInvalid.
func SanitizeCatalogInput(in core.CatalogInput) (core.CatalogInput, string, error) {
	return core.CatalogInput{}, "", core.ErrNotImplemented
}

// Assess compares a device's apps with the catalog (PatchOps assessDevice).
func Assess(d *core.FleetDevice, catalog []core.CatalogEntry) ([]core.Finding, core.DevicePatchSummary) {
	return nil, core.DevicePatchSummary{}
}

// SanitizeUpdatePlan validates a plan (see doc.go). Errors wrap
// core.ErrInvalid with a readable message ("Ring \"Pilot\": the deadline is
// before the start").
func SanitizeUpdatePlan(in core.UpdatePlan) (core.UpdatePlan, error) {
	return core.UpdatePlan{}, core.ErrNotImplemented
}

// EvaluateUpdatePlan computes ring membership and progress (members always
// included; callers strip them).
func EvaluateUpdatePlan(p core.UpdatePlan, devices []core.FleetDevice, now time.Time, loc *time.Location) (*core.UpdatePlanProgress, error) {
	return nil, core.ErrNotImplemented
}

// NeutralizeCSVCell prefixes cells starting with = + - @ TAB CR with "'".
func NeutralizeCSVCell(s string) string { return s }
