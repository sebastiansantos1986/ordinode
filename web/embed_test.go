package web

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestFSContainsAssets(t *testing.T) {
	for _, name := range append([]string{"index.html", "style.css", "favicon.svg"}, scripts...) {
		b, err := fs.ReadFile(FS(), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(b) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
	index, _ := fs.ReadFile(FS(), "index.html")
	for _, want := range []string{`href="style.css"`, `name="viewport"`} {
		if !strings.Contains(string(index), want) {
			t.Errorf("index.html missing %s", want)
		}
	}
}

// The UI must work offline and under a strict CSP: no external resources,
// no inline scripts or style attributes, no innerHTML.
func TestNoExternalOrInlineContent(t *testing.T) {
	external := regexp.MustCompile(`(?i)(src|href)\s*=\s*["']?(https?:)?//`)
	for _, name := range append([]string{"index.html", "style.css"}, scripts...) {
		b, _ := fs.ReadFile(FS(), name)
		s := string(b)
		if external.MatchString(s) {
			t.Errorf("%s references an external resource", name)
		}
		if strings.Contains(s, "@import") || strings.Contains(s, "fonts.googleapis") {
			t.Errorf("%s imports external CSS/fonts", name)
		}
	}
	index, _ := fs.ReadFile(FS(), "index.html")
	if regexp.MustCompile(`<script>|<script\s+[^>]*>[^<]+</script>`).Match(index) {
		t.Error("index.html contains an inline script")
	}
	if regexp.MustCompile(`\sstyle\s*=`).Match(index) {
		t.Error("index.html contains style attributes (blocked by CSP)")
	}
	for _, name := range scripts {
		js, _ := fs.ReadFile(FS(), name)
		code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(string(js), "")
		for _, bad := range []string{".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'", ".cssText"} {
			if strings.Contains(code, bad) {
				t.Errorf("%s uses %s", name, bad)
			}
		}
	}
}

func TestHandler(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle(core.PathUIPrefix, Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cases := map[string]string{
		"/ui/":          "text/html",
		"/ui/app.js":    "javascript",
		"/ui/style.css": "text/css",
	}
	for path, ctype := range cases {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Errorf("%s: status %d", path, res.StatusCode)
		}
		if !strings.Contains(res.Header.Get("Content-Type"), ctype) {
			t.Errorf("%s: content-type %q", path, res.Header.Get("Content-Type"))
		}
		if path == "/ui/" && !strings.Contains(string(body), "<main") {
			t.Errorf("/ui/ did not serve index.html")
		}
	}
	res, err := http.Get(srv.URL + "/ui/missing.js")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("missing asset: %d", res.StatusCode)
	}
}

// scripts are the console's JavaScript files, in load order (plain script
// tags, no build step).
var scripts = []string{"app.js", "criteria.js", "fleet.js", "patching.js", "agents.js", "popups.js"}

// Every script is loaded by index.html, deferred, after app.js (the feature
// scripts register on window.Ordinode, which app.js defines).
func TestScriptsLoadedInOrder(t *testing.T) {
	index, _ := fs.ReadFile(FS(), "index.html")
	last := -1
	for _, name := range scripts {
		tag := `<script src="` + name + `" defer></script>`
		i := strings.Index(string(index), tag)
		if i < 0 {
			t.Errorf("index.html does not load %s with %s", name, tag)
			continue
		}
		if i < last {
			t.Errorf("%s is loaded before an earlier script", name)
		}
		last = i
	}
}

// Every console page is reachable: either a sidebar link or a section tab
// (SUBNAV in app.js) under a sidebar entry, and a script registers its route.
func TestSidebarRoutes(t *testing.T) {
	index, _ := fs.ReadFile(FS(), "index.html")
	var js strings.Builder
	for _, name := range scripts {
		b, _ := fs.ReadFile(FS(), name)
		js.Write(b)
	}
	sidebar := []string{"#/dashboard", "#/fix-first", "#/posture/dashboards", "#/devices", "#/apps", "#/groups", "#/posture",
		"#/posture/vulnerabilities", "#/encryption", "#/compliance", "#/patch-tuesday", "#/update-plans",
		"#/popups", "#/reports/evidence", "#/settings/sources"}
	tabs := []string{"#/posture/explore", "#/posture/rules", "#/findings", "#/catalog",
		"#/remediations", "#/notifications", "#/audit", "#/agents", "#/settings/agent", "#/enrollment",
		"#/settings/users", "#/settings"}
	visible := 0
	for _, href := range sidebar {
		link := regexp.MustCompile(`<a class="nav-(link|top)" href="` + regexp.QuoteMeta(href) + `" data-section="[a-z-]+">`)
		if !link.Match(index) {
			t.Errorf("sidebar has no entry for %s", href)
		}
		visible++
	}
	if visible > 15 {
		t.Errorf("sidebar has %d always-visible entries; keep it short", visible)
	}
	for _, href := range tabs {
		if !strings.Contains(js.String(), `'`+href+`'`) {
			t.Errorf("no section tab links to %s", href)
		}
	}
	for _, href := range append(sidebar, tabs...) {
		re := `/^` + strings.ReplaceAll(strings.TrimPrefix(href, "#"), "/", `\/`) + `$/`
		if !strings.Contains(js.String(), re) {
			t.Errorf("no script registers the route %s (%s)", href, re)
		}
	}
}

// Every admin API path the feature scripts call is one of api.FleetRoutes
// or an existing route (listed in NOTES.md for the e2e UI test).
func TestFleetCallsDocumented(t *testing.T) {
	notes, err := fs.ReadFile(os.DirFS("."), "NOTES.md")
	if err != nil {
		t.Fatal(err)
	}
	call := regexp.MustCompile(`(?:\bapi\(\s*'[A-Z]+'\s*,\s*|\bget\(\s*|download\(\s*)'(/[^']*)'`)
	for _, name := range scripts[1:] {
		b, _ := fs.ReadFile(FS(), name)
		for _, m := range call.FindAllStringSubmatch(string(b), -1) {
			if !strings.Contains(string(notes), " "+m[1]) && !strings.Contains(string(notes), "`"+m[1]) {
				t.Errorf("%s calls %s, which web/NOTES.md does not list", name, m[1])
			}
		}
	}
}

// The status of agent-only devices is labelled "Agent only"
// (docs/merge-patchops.md §5.3).
func TestUnmanagedLabel(t *testing.T) {
	b, _ := fs.ReadFile(FS(), "app.js")
	if !strings.Contains(string(b), "case 'unmanaged': return ['Agent only', 'gray'];") {
		t.Error("app.js does not label status unmanaged as Agent only")
	}
}

// Remediation drafts and notifications are labelled as a simulation.
func TestSimulationLabelled(t *testing.T) {
	b, _ := fs.ReadFile(FS(), "patching.js")
	for _, want := range []string{"Simulation only", "pill('Simulation'"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("patching.js lacks %q", want)
		}
	}
}
