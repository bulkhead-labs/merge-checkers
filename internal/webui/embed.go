// Package webui serves the embedded React SPA and its not-built placeholder.
package webui

import (
	"embed"
	"io/fs"
)

// assets is the embed directory. A clean checkout contains only
// placeholder.txt; make web copies the Vite build output next to it.
//
//go:embed assets
var assets embed.FS

// EmbeddedFS returns the UI files embedded in the mc binary. When the real
// build was not run, it contains only placeholder.txt and no index.html.
func EmbeddedFS() fs.FS {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	return sub
}
