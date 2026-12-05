// Package docs embeds the knowledge base (docs/kb: Markdown articles and
// their PNG screenshots) so the console can show it under Help.
package docs

import (
	"embed"
	"io/fs"
)

//go:embed kb/*.md kb/images
var kb embed.FS

// KB returns the knowledge base rooted at kb/ (README.md, <article>.md,
// images/<article>/<name>.png).
func KB() fs.FS {
	sub, err := fs.Sub(kb, "kb")
	if err != nil {
		panic(err)
	}
	return sub
}
