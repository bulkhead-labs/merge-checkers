package webui_test

import (
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

type uiProblem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func request(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeProblem(t *testing.T, rec *httptest.ResponseRecorder) uiProblem {
	t.Helper()
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read problem body: %v", err)
	}
	var p uiProblem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode problem %q: %v", body, err)
	}
	return p
}

func TestS_51_2_NotBuiltWithoutIndex(t *testing.T) {
	placeholder := fstest.MapFS{
		"placeholder.txt": &fstest.MapFile{Data: []byte("placeholder only")},
	}
	if _, err := fs.Stat(webui.EmbeddedFS(), "placeholder.txt"); err != nil {
		t.Fatalf("committed embed placeholder is missing: %v", err)
	}
	h := webui.NewHandler(placeholder)

	for _, target := range []string{"/", "/prs/acme/app/1", "/assets/index-abc.js", "/unknown"} {
		t.Run(target, func(t *testing.T) {
			rec := request(t, h, http.MethodGet, target)
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
				t.Errorf("Content-Type = %q, want application/problem+json", ct)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			body := rec.Body.String()
			if strings.Contains(strings.ToLower(body), "<html") {
				t.Errorf("not-built response contains HTML: %q", body)
			}
			p := decodeProblem(t, rec)
			if p.Type != "about:blank" || p.Status != http.StatusServiceUnavailable || p.Code != "ui_not_built" || p.Title == "" {
				t.Errorf("problem = %+v, want 503 ui_not_built", p)
			}
		})
	}
}

func TestS_51_2_ServesBuiltIndexAndAssets(t *testing.T) {
	index := `<!doctype html><html><body><div id="root">built-shell</div></body></html>`
	fsys := fstest.MapFS{
		"index.html":            &fstest.MapFile{Data: []byte(index)},
		"assets/index-abc12.js": &fstest.MapFile{Data: []byte(`console.log("ok")`)},
		"assets/index-abc12.css": &fstest.MapFile{
			Data: []byte(`body{color:red}`),
		},
		"placeholder.txt": &fstest.MapFile{Data: []byte("placeholder")},
	}
	h := webui.NewHandler(fsys)

	t.Run("index", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("Content-Type = %q, want text/html", ct)
		}
		if !strings.Contains(rec.Body.String(), "built-shell") {
			t.Errorf("index body missing marker: %q", rec.Body.String())
		}
	})
	t.Run("hashed asset", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/assets/index-abc12.js")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
			t.Errorf("Content-Type = %q, want text/javascript", ct)
		}
		if got := rec.Body.String(); got != `console.log("ok")` {
			t.Errorf("body = %q", got)
		}
	})
	t.Run("css asset", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/assets/index-abc12.css")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
			t.Errorf("Content-Type = %q, want text/css", ct)
		}
	})
	t.Run("SPA fallback for client route", func(t *testing.T) {
		for _, target := range []string{"/prs", "/prs/acme/app/1", "/decisions/abc"} {
			rec := request(t, h, http.MethodGet, target)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s status = %d, want 200", target, rec.Code)
			}
			if !strings.Contains(rec.Body.String(), "built-shell") {
				t.Errorf("%s did not serve index.html: %q", target, rec.Body.String())
			}
		}
	})
	t.Run("missing asset is a problem 404", func(t *testing.T) {
		rec := request(t, h, http.MethodGet, "/assets/missing.js")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("Content-Type = %q, want application/problem+json", ct)
		}
		if p := decodeProblem(t, rec); p.Code != "not_found" || p.Status != http.StatusNotFound {
			t.Errorf("problem = %+v, want 404 not_found", p)
		}
	})
	t.Run("no directory listing or traversal", func(t *testing.T) {
		for _, target := range []string{"/assets", "/assets/", "/assets/../placeholder.txt", "/..", `/foo\bar`} {
			rec := request(t, h, http.MethodGet, target)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s status = %d, want 404", target, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "placeholder") || strings.Contains(rec.Body.String(), "built-shell") {
				t.Errorf("%s leaked file content: %q", target, rec.Body.String())
			}
			if p := decodeProblem(t, rec); p.Code != "not_found" {
				t.Errorf("%s problem = %+v, want not_found", target, p)
			}
		}
	})
	t.Run("method not allowed", func(t *testing.T) {
		rec := request(t, h, http.MethodPost, "/")
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status = %d, want 405", rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
			t.Errorf("Allow = %q, want GET, HEAD", got)
		}
		if p := decodeProblem(t, rec); p.Code != "method_not_allowed" {
			t.Errorf("problem = %+v, want method_not_allowed", p)
		}
	})
}
