// Package web embeds the admin UI (vanilla HTML/CSS/JS, no build step).
//
// OWNER: implementer #12. The UI talks only to the REST API documented in
// internal/api/doc.go, authenticating with a bearer token the user pastes
// (kept in sessionStorage, so it is dropped when the tab closes). All assets live in web/static/.
package web

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/docs"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

//go:embed static
var static embed.FS

// FS returns the UI assets rooted at static/.
func FS() fs.FS {
	sub, err := fs.Sub(static, "static")
	if err != nil {
		panic(err)
	}
	return sub
}

// KBPrefix is where the knowledge base (docs/kb) is served, read-only:
// /ui/kb/<article>.md and /ui/kb/images/<article>/<name>.png.
const KBPrefix = core.PathUIPrefix + "kb/"

// kbName is every path the knowledge base serves (no directory listings,
// nothing else from the embedded tree).
var kbName = regexp.MustCompile(`^(?:[A-Za-z0-9-]+\.md|images/[a-z0-9-]+/[a-z0-9-]+\.png)$`)

// Handler serves the UI under core.PathUIPrefix ("/ui/"); register it with
// mux.Handle(core.PathUIPrefix, web.Handler()). The knowledge base is served
// under KBPrefix.
func Handler() http.Handler {
	ui := http.StripPrefix(core.PathUIPrefix[:len(core.PathUIPrefix)-1], http.FileServerFS(FS()))
	kb := kbHandler(docs.KB())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, KBPrefix) {
			kb.ServeHTTP(w, r)
			return
		}
		ui.ServeHTTP(w, r)
	})
}

// kbHandler serves the Markdown articles and screenshots of fsys.
func kbHandler(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, KBPrefix)
		if !kbName.MatchString(name) {
			http.NotFound(w, r)
			return
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if path.Ext(name) == ".md" {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "image/png")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
	})
}
