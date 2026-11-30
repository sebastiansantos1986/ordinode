package patching

import (
	"errors"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestAssessOutdated(t *testing.T) {
	catalog := []core.CatalogEntry{{ID: "cat_1", Identity: "macos:com.google.chrome", Platform: core.PlatformMacOS,
		Name: "Google Chrome", Identifier: "com.google.Chrome", ApprovedVersion: "142.0.7444.162", Severity: core.SeverityHigh}}
	d := &core.FleetDevice{ID: "dev-1", Platform: "macos", AppsSource: core.SourceAgent,
		Apps: []core.SourceApp{{Name: "Google Chrome", BundleID: "com.google.Chrome", Version: "142.0.7444.59"}}}
	_, _, err := SanitizeCatalogInput(core.CatalogInput{Platform: core.PlatformMacOS, Name: "x", Identifier: "y", ApprovedVersion: "1"})
	testutil.SkipIfNotImplemented(t, err)
	findings, sum := Assess(d, catalog)
	if len(findings) != 1 || findings[0].Status != core.FindingOutdated || sum.Outdated != 1 || sum.HighestSeverity != core.SeverityHigh {
		t.Fatalf("findings = %+v summary = %+v", findings, sum)
	}
}

func TestPlanValidation(t *testing.T) {
	_, err := SanitizeUpdatePlan(core.UpdatePlan{Name: ""})
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}
