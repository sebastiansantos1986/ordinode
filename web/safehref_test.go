package web

import (
	"encoding/json"
	"io/fs"
	"os/exec"
	"strings"
	"testing"
)

// extractJSFunc returns the source of "function name(" up to the first line
// that closes it at the same indentation.
func extractJSFunc(t *testing.T, js, name string) string {
	t.Helper()
	start := strings.Index(js, "  function "+name+"(")
	if start < 0 {
		t.Fatalf("function %s not found in app.js", name)
	}
	end := strings.Index(js[start:], "\n  }\n")
	if end < 0 {
		t.Fatalf("end of function %s not found", name)
	}
	return js[start : start+end+len("\n  }\n")]
}

// TestSafeHref runs app.js's safeHref under node (skipped when node is not
// installed): only fragments, same-origin "/path" links, absolute http(s)
// URLs and ms-device-enrollment: links pass.
func TestSafeHref(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	b, err := fs.ReadFile(FS(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	fn := extractJSFunc(t, string(b), "safeHref")
	cases := map[string]string{
		"#/devices/abc":                      "#/devices/abc",
		"/ui/":                               "/ui/",
		"/mdm/apple/enroll?token=x":          "/mdm/apple/enroll?token=x",
		"https://mdm.example.com/x":          "https://mdm.example.com/x",
		"http://localhost:8080/":             "http://localhost:8080/",
		"ms-device-enrollment:?mode=mdm&a=b": "ms-device-enrollment:?mode=mdm&a=b",
		"//evil.example":                     "#",
		"/\\evil.example":                    "#",
		"\\\\evil.example":                   "#",
		"/\t/evil.example":                   "#",
		"https:\\\\evil.example":             "#",
		"javascript:alert(1)":                "#",
		"JavaScript:alert(1)":                "#",
		" javascript:alert(1)":               "#",
		"data:text/html,<script>x</script>":  "#",
		"vbscript:x":                         "#",
		"evil.example/path":                  "#",
		"../api/v1/devices":                  "#",
		"https:evil.example":                 "https:evil.example", // parses to https://evil.example/ — absolute http(s) is allowed
		"":                                   "#",
	}
	inputs := make([]string, 0, len(cases))
	for in := range cases {
		inputs = append(inputs, in)
	}
	inJSON, _ := json.Marshal(inputs)
	script := "var location = { href: 'https://mdm.example.com/ui/' };\n" + fn +
		"\nprocess.stdout.write(JSON.stringify(" + string(inJSON) + ".map(safeHref)));\n"
	out, err := exec.Command(node, "-e", script).Output()
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	for i, in := range inputs {
		if got[i] != cases[in] {
			t.Errorf("safeHref(%q) = %q, want %q", in, got[i], cases[in])
		}
	}
}
