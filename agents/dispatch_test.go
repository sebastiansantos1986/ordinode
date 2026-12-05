package agents

import (
	"os/exec"
	"testing"
)

// The macOS agent reads its install arguments from the command line, from a
// Jamf Pro policy (parameters 4 and 5) or from the environment
// (macos/test-jamf-dispatch.sh; needs zsh, skipped without it).
func TestMacOSInstallArguments(t *testing.T) {
	zsh, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}
	if testing.Short() {
		t.Skip("short mode")
	}
	out, err := exec.Command(zsh, "--no-rcs", "macos/test-jamf-dispatch.sh").CombinedOutput()
	if err != nil {
		t.Fatalf("macos/test-jamf-dispatch.sh: %v\n%s", err, out)
	}
}
