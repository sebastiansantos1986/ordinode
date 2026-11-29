package web

import (
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func TestFSContainsAssets(t *testing.T) {
	for _, name := range []string{"index.html", "app.js", "style.css", "favicon.svg"} {
		b, err := fs.ReadFile(FS(), name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(b) == 0 {
			t.Errorf("%s is empty", name)
		}
	}
	index, _ := fs.ReadFile(FS(), "index.html")
	for _, want := range []string{`src="app.js"`, `href="style.css"`, `name="viewport"`} {
		if !strings.Contains(string(index), want) {
			t.Errorf("index.html missing %s", want)
		}
	}
}

// The UI must work offline and under a strict CSP: no external resources,
// no inline scripts or style attributes, no innerHTML.
func TestNoExternalOrInlineContent(t *testing.T) {
	external := regexp.MustCompile(`(?i)(src|href)\s*=\s*["']?(https?:)?//`)
	for _, name := range []string{"index.html", "app.js", "style.css"} {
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
	js, _ := fs.ReadFile(FS(), "app.js")
	code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(string(js), "")
	for _, bad := range []string{".innerHTML", ".outerHTML", "insertAdjacentHTML", "document.write", "eval("} {
		if strings.Contains(code, bad) {
			t.Errorf("app.js uses %s", bad)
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
