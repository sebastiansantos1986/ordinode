// Package web embeds the admin UI (vanilla HTML/CSS/JS, no build step).
//
// OWNER: implementer #12. The UI talks only to the REST API documented in
// internal/api/doc.go, authenticating with a bearer token the user pastes
// (kept in sessionStorage, so it is dropped when the tab closes). All assets live in web/static/.
package web

import (
	"embed"
	"io/fs"
	"net/http"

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

// Handler serves the UI under core.PathUIPrefix ("/ui/"); register it with
// mux.Handle(core.PathUIPrefix, web.Handler()).
func Handler() http.Handler {
	return http.StripPrefix(core.PathUIPrefix[:len(core.PathUIPrefix)-1], http.FileServerFS(FS()))
}
