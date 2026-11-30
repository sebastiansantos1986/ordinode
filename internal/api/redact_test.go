package api

import (
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Agent install commands queued before delivery-time tickets hold a live
// ticket: the API never shows it, to any role.
func TestRedactAgentInstallCommands(t *testing.T) {
	win := core.Command{ID: "c1", Type: core.CommandInstallAgent, Platform: core.PlatformWindows, WindowsOps: []core.WindowsOp{
		{Verb: core.VerbAdd, LocURI: "./x"},
		{Verb: core.VerbExec, LocURI: "./x", Data: `<CommandLine>/quiet SERVERURL=&quot;https://m&quot; ENROLLMENTTOKEN=&quot;ticket:SECRETabc_-1&quot;</CommandLine>`},
	}}
	mac := core.Command{ID: "c2", Type: core.CommandInstallAgentConfig, Platform: core.PlatformMacOS, ApplePayload: []byte("<plist>secret</plist>")}
	other := core.Command{ID: "c3", Type: core.CommandDeviceInformation, ApplePayload: []byte("x")}
	out := redactCommands([]core.Command{win, mac, other})
	if strings.Contains(out[0].WindowsOps[1].Data, "SECRETabc") || !strings.Contains(out[0].WindowsOps[1].Data, "ticket:REDACTED") {
		t.Fatal(out[0].WindowsOps[1].Data)
	}
	if !strings.Contains(win.WindowsOps[1].Data, "SECRETabc") {
		t.Fatal("input modified")
	}
	if out[1].ApplePayload != nil || string(out[2].ApplePayload) != "x" {
		t.Fatalf("%+v", out)
	}
}
