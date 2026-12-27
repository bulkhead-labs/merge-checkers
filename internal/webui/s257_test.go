package webui_test

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

func TestS_257_1_FontAssetTypeAndCaching(t *testing.T) {
	font := []byte("wOF2-test-font-bytes")
	modTime := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	licenseText := []byte("SIL Open Font License 1.1")
	fsys := fstest.MapFS{
		"index.html": &fstest.MapFile{Data: []byte("<!doctype html><div id=root></div>")},
		"assets/atkinson-abc.woff2": &fstest.MapFile{
			Data:    font,
			ModTime: modTime,
		},
		"assets/licenses/OFL-AtkinsonHyperlegible.txt": &fstest.MapFile{
			Data:    licenseText,
			ModTime: modTime,
		},
	}
	h := webui.NewHandler(fsys)

	t.Run("woff2 is served as font/woff2 with immutable asset caching", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/assets/atkinson-abc.woff2")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "font/woff2" {
			t.Errorf("Content-Type = %q, want font/woff2", got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("Cache-Control = %q, want public, max-age=31536000, immutable", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != webui.ContentSecurityPolicy {
			t.Errorf("Content-Security-Policy = %q, want %q", got, webui.ContentSecurityPolicy)
		}
		if !bytes.Equal(rec.Body.Bytes(), font) {
			t.Errorf("body = %q, want font bytes", rec.Body.String())
		}
	})

	t.Run("head request returns the same headers without a body", func(t *testing.T) {
		rec := request(t, h, http.MethodHead, "/assets/atkinson-abc.woff2")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "font/woff2" {
			t.Errorf("Content-Type = %q, want font/woff2", got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("Cache-Control = %q, want public, max-age=31536000, immutable", got)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("HEAD body length = %d, want 0", rec.Body.Len())
		}
	})

	t.Run("font license text is served as UTF-8 text with immutable caching", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/assets/licenses/OFL-AtkinsonHyperlegible.txt")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Errorf("Content-Type = %q, want text/plain; charset=utf-8", got)
		}
		if got := rec.Header().Get("Cache-Control"); got != "public, max-age=31536000, immutable" {
			t.Errorf("Cache-Control = %q, want public, max-age=31536000, immutable", got)
		}
		if !bytes.Equal(rec.Body.Bytes(), licenseText) {
			t.Errorf("body = %q, want license text", rec.Body.String())
		}
	})

	t.Run("missing font is a problem 404", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/assets/missing.woff2")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
		if p := decodeProblem(t, rec); p.Code != "not_found" {
			t.Errorf("problem = %+v, want not_found", p)
		}
	})

	t.Run("source policy and Vite config match the self-hosted fonts", func(t *testing.T) {
		root := repoRoot(t)
		handler := readRepoFile(t, root, "internal/webui/handler.go")
		if !strings.Contains(handler, `case ".woff2":`) || !strings.Contains(handler, `return "font/woff2"`) {
			t.Error("handler.go does not map .woff2 to font/woff2")
		}
		if !strings.Contains(handler, `const ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'"`) {
			t.Error("content policy changed; it must stay default-src 'self' with no data: fonts")
		}
		vite := readRepoFile(t, root, "web/vite.config.ts")
		if !strings.Contains(vite, "assetsInlineLimit: 0") {
			t.Error("vite.config.ts must set assetsInlineLimit: 0 so fonts are not inlined as data: URLs")
		}
		for _, want := range []string{"emitFontLicenses", "assets/licenses/"} {
			if !strings.Contains(vite, want) {
				t.Errorf("vite.config.ts missing %q; license texts must be emitted into the built assets", want)
			}
		}
		css := readRepoFile(t, root, "web/src/styles/fonts.css")
		for _, family := range []string{
			`font-family: "Big Shoulders Stencil Display"`,
			`font-family: "Big Shoulders Display"`,
			`font-family: "Atkinson Hyperlegible"`,
			`font-family: "JetBrains Mono"`,
		} {
			if !strings.Contains(css, family) {
				t.Errorf("fonts.css missing %s", family)
			}
		}
	})
}
