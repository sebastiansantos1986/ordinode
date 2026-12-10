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

	"github.com/sebastiansantos1986/ordinode/docs"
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
var scripts = []string{"app.js", "criteria.js", "dashlayout.js", "fleet.js", "apprisk.js", "patching.js", "agents.js", "popups.js", "setupmodel.js", "setup.js", "kbsynonyms.js", "kbsearch.js", "help.js"}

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
	// Setup (Ordinode Setup) has its own entry; Encryption moved to a tab of
	// Compliance to keep the sidebar at 15 + Knowledge Base.
	sidebar := []string{"#/dashboard", "#/fix-first", "#/posture/dashboards", "#/devices", "#/apps", "#/groups", "#/setup", "#/posture",
		"#/posture/vulnerabilities", "#/compliance", "#/patch-tuesday", "#/update-plans",
		"#/popups", "#/reports/evidence", "#/settings/sources", "#/help"}
	tabs := []string{"#/posture/explore", "#/posture/rules", "#/posture/macos-updates", "#/posture/third-party-apps", "#/findings", "#/catalog",
		"#/remediations", "#/notifications", "#/audit", "#/agents", "#/settings/agent", "#/enrollment",
		"#/settings/users", "#/settings", "#/encryption", "#/setup/builder", "#/setup/devices", "#/setup/settings"}
	visible := 0
	// Every always-visible link counts (Configuration profiles and Management
	// commands hide while their list is empty: EMPTY_NAV in app.js).
	all := regexp.MustCompile(`<a class="nav-(?:link|top)" href="(#/[^"]+)"`).FindAllSubmatch(index, -1)
	hidden := map[string]bool{"#/profiles": true, "#/commands": true}
	for _, m := range all {
		if !hidden[string(m[1])] {
			visible++
		}
	}
	for _, href := range sidebar {
		link := regexp.MustCompile(`<a class="nav-(link|top)" href="` + regexp.QuoteMeta(href) + `" data-section="[a-z-]+">`)
		if !link.Match(index) {
			t.Errorf("sidebar has no entry for %s", href)
		}
	}
	// At most 15 feature entries, plus the Knowledge Base at the bottom (the 16th).
	if visible > 16 {
		t.Errorf("sidebar has %d always-visible entries; keep it short (15 + Knowledge Base)", visible)
	}
	if i, j := strings.Index(string(index), `href="#/help"`), strings.Index(string(index), `href="#/settings/sources" data-section`); i < j {
		t.Error("the Knowledge Base must be the last sidebar entry, after Settings")
	}
	// The entry is called "Knowledge Base" (it was "Help"); #/kb is an alias.
	kb := regexp.MustCompile(`(?s)<a class="nav-top" href="#/help" data-section="help">.*?</a>`).Find(index)
	if !strings.Contains(string(kb), "Knowledge Base") || strings.Contains(string(kb), "Help\n") {
		t.Errorf("the #/help sidebar entry is not labelled Knowledge Base: %s", kb)
	}
	for _, re := range []string{`/^\/kb$/`, `/^\/kb\/([^/]+)$/`} {
		if !strings.Contains(js.String(), re) {
			t.Errorf("no script registers the #/kb alias %s", re)
		}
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

// The knowledge base (docs/kb) is served read-only under /ui/kb/: articles
// and screenshots only, no directory listings, nothing else.
func TestKnowledgeBaseServed(t *testing.T) {
	mux := http.NewServeMux()
	mux.Handle(core.PathUIPrefix, Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cases := []struct {
		path, ctype string
		status      int
	}{
		{"/ui/kb/README.md", "text/markdown", http.StatusOK},
		{"/ui/kb/send-user-popups.md", "text/markdown", http.StatusOK},
		{"/ui/kb/images/send-user-popups/02-user-popups-page.png", "image/png", http.StatusOK},
		{"/ui/kb/", "", http.StatusNotFound},
		{"/ui/kb/images/", "", http.StatusNotFound},
		{"/ui/kb/missing.md", "", http.StatusNotFound},
		{"/ui/kb/kb.go", "", http.StatusNotFound},
		{"/ui/kb/%2e%2e/kb.go", "", http.StatusNotFound},
	}
	for _, c := range cases {
		res, err := http.Get(srv.URL + c.path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != c.status {
			t.Errorf("%s: status %d, want %d", c.path, res.StatusCode, c.status)
		}
		if c.ctype != "" && !strings.Contains(res.Header.Get("Content-Type"), c.ctype) {
			t.Errorf("%s: content-type %q", c.path, res.Header.Get("Content-Type"))
		}
	}
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/ui/kb/README.md", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d", res.StatusCode)
	}
}

// Every article in the index exists, has the standard sections and at
// least one screenshot, and every screenshot it shows exists and is served.
func TestKnowledgeBaseArticles(t *testing.T) {
	kb := docs.KB()
	index, err := fs.ReadFile(kb, "README.md")
	if err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`\]\(([a-z0-9-]+)\.md\)`).FindAllStringSubmatch(string(index), -1)
	if len(links) < 7 {
		t.Fatalf("README.md links %d articles, want at least 7", len(links))
	}
	img := regexp.MustCompile(`(?m)^!\[[^\]]*\]\(([^)]+)\)$`)
	for _, l := range links {
		name := l[1] + ".md"
		b, err := fs.ReadFile(kb, name)
		if err != nil {
			t.Errorf("README.md links %s: %v", name, err)
			continue
		}
		s := string(b)
		for _, want := range []string{"# ", "**What you'll get:**", "## Before you start", "## Related articles"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		if strings.Contains(s, "e/ ") || strings.Contains(s, "f/ ") {
			t.Errorf("%s shows query syntax", name)
		}
		shots := img.FindAllStringSubmatch(s, -1)
		if len(shots) == 0 {
			t.Errorf("%s has no screenshot", name)
		}
		for _, m := range shots {
			if !kbName.MatchString(m[1]) {
				t.Errorf("%s: image path %q is not served (images/<article>/<name>.png)", name, m[1])
				continue
			}
			if _, err := fs.Stat(kb, m[1]); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		for _, m := range regexp.MustCompile(`\]\(([a-z0-9-]+)\.md\)`).FindAllStringSubmatch(s, -1) {
			if _, err := fs.Stat(kb, m[1]+".md"); err != nil {
				t.Errorf("%s links to a missing article %s.md", name, m[1])
			}
		}
	}
}

// Help builds screenshot links ("Open full size") and fetches articles with
// absolute /ui/kb/ paths: relative hrefs are turned into "#" by safeHref.
func TestHelpUsesAbsoluteKBPaths(t *testing.T) {
	b, err := fs.ReadFile(FS(), "help.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	if !strings.Contains(js, "var KB = '"+KBPrefix+"';") {
		t.Errorf("help.js does not define KB = %q", KBPrefix)
	}
	for _, bad := range []string{"'kb/' +", "\"kb/\" +"} {
		if strings.Contains(js, bad) {
			t.Errorf("help.js builds a relative knowledge-base path (%s)", bad)
		}
	}
	if !strings.Contains(js, "var src = KB + m[2];") || !strings.Contains(js, "h('a', { href: src,") {
		t.Error("help.js: the full-size screenshot link must use the absolute KB path")
	}
}

// macOS updates (issue #27) is read-only: the page only reads
// posture/os-updates and downloads CSVs; it offers Open in Jamf and the Jamf
// serials download, and no button that installs or sends anything.
func TestMacOSUpdatesReadOnly(t *testing.T) {
	b, _ := fs.ReadFile(FS(), "fleet.js")
	js := string(b)
	i := strings.Index(js, "function viewMacUpdates(ctx)")
	j := strings.Index(js, "O.route(/^\\/posture$/")
	if i < 0 || j < i {
		t.Fatal("viewMacUpdates not found")
	}
	view := js[i:j]
	for _, bad := range []string{"api(", "'POST'", "data-write", "Install", "Schedule", "innerHTML"} {
		if strings.Contains(view, bad) {
			t.Errorf("macOS updates page contains %q", bad)
		}
	}
	for _, want := range []string{"get('/posture/os-updates'", "O.download('/posture/os-updates.csv?", "format: 'jamf_serials'", "'Open in Jamf'", "'Download serials (CSV)'", "rel: 'noopener noreferrer'"} {
		if !strings.Contains(view, want) {
			t.Errorf("macOS updates page lacks %s", want)
		}
	}
	app, _ := fs.ReadFile(FS(), "app.js")
	if !strings.Contains(string(app), "vulnerabilities: [['vulnerabilities', '#/posture/vulnerabilities', 'Vulnerabilities'], ['macos-updates', '#/posture/macos-updates', 'macOS updates'], ['third-party-apps', '#/posture/third-party-apps', '3rd-party apps']]") {
		t.Error("macOS updates must be a tab next to Vulnerabilities")
	}
	if !strings.Contains(js, "href: '#/posture/macos-updates?' + mq.toString()") {
		t.Error("Fix first macOS cards must link to macOS updates")
	}
}

// 3rd-party apps: a tab next to Vulnerabilities; it reads posture/app-risk,
// downloads its CSV, opens an app's devices, and its only write is Scan now
// (admins: data-write). Patching is not built: Patch now, Bulk patch and
// Patch policies are placeholders that never call the API.
func TestThirdPartyAppsPage(t *testing.T) {
	b, _ := fs.ReadFile(FS(), "apprisk.js")
	js := string(b)
	for _, want := range []string{
		"var LIST = '/posture/app-risk';", "var CSV = '/posture/app-risk.csv';", "get(LIST, params(",
		"O.download(CSV + '?'", "get('/posture/app-risk/' + enc(a.id) + '/devices')", "api('POST', '/posture/scan')", "get('/posture/scan')",
		"O.actionButton('Scan now'", "var SOON = 'Coming with patching';", "softButton('Patch now'", "softButton('Bulk patch'",
		"softButton('Patch policies'", "'aria-disabled': 'true'", "role: 'dialog', 'aria-modal': 'true'",
		"O.route(/^\\/posture\\/third-party-apps$/, viewAppRisk, 'third-party-apps', '3rd-party apps');",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("apprisk.js lacks %s", want)
		}
	}
	if n := strings.Count(js, "api("); n != 1 {
		t.Errorf("apprisk.js makes %d api() calls; only Scan now may write", n)
	}
	i := strings.Index(js, "function softButton(")
	j := strings.Index(js[i:], "\n  }\n")
	if i < 0 || j < 0 || strings.Contains(js[i:i+j], "api(") || strings.Contains(js[i:i+j], "data-write") {
		t.Error("the patching placeholders must not call the API")
	}
	for _, bad := range []string{"'/posture/apps?", "'/posture/apps.csv"} {
		if strings.Contains(js, bad) {
			t.Errorf("apprisk.js uses the App inventory path %s", bad)
		}
	}
}
