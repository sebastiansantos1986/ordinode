package web

import (
	"io/fs"
	"os/exec"
	"strings"
	"testing"
)

// TestSourceTag runs app.js's sourceList / sourceTag under node (skipped
// when node is not installed): an Ordinode Agent joined by an unconfirmed
// serial claim ("unconfirmed" on its posture source) is listed as seen,
// labelled "(unconfirmed)" (Echo review, #27).
func TestSourceTag(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	b, err := fs.ReadFile(FS(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	start := strings.Index(js, "  var SOURCE_LABELS = ")
	if start < 0 {
		t.Fatal("SOURCE_LABELS not found in app.js")
	}
	consts := js[start : start+strings.Index(js[start:], "\n  function ")]
	script := consts + "\n" + extractJSFunc(t, js, "sourceList") + extractJSFunc(t, js, "sourceTag") + `
var claim = { jamf: { id: 'j' }, agent: { id: 'a', unconfirmed: true } }, trusted = { jamf: { id: 'j' }, agent: { id: 'a' } };
var tags = function (s, l) { return sourceList(s).map(function (k) { return sourceTag(s, k, l); }).join('|'); };
process.stdout.write([tags(claim), tags(trusted), tags(claim, SOURCE_LABELS), tags(claim, {})].join('\n'));
`
	out, err := exec.Command(node, "-e", script).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	want := "Agent (unconfirmed)|Jamf\nAgent|Jamf\nOrdinode Agent (unconfirmed)|Jamf\nagent (unconfirmed)|jamf"
	if string(out) != want {
		t.Fatalf("got\n%s\nwant\n%s", out, want)
	}
}
