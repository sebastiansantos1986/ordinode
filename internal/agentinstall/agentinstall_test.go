package agentinstall

import (
	"errors"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

func TestValidatePackageRejectsHTTP(t *testing.T) {
	err := ValidatePackage(core.AgentPackage{Platform: core.PlatformWindows, URL: "http://x/agent.msi"})
	testutil.SkipIfNotImplemented(t, err)
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}
