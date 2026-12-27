package webui

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
)

// ContentSecurityPolicy is served on every UI response. The Vite shell uses
// no inline scripts or styles, so 'self' is enough.
const ContentSecurityPolicy = "default-src 'self'; frame-ancestors 'none'"

type handler struct {
	fsys fs.FS
}

// NewHandler returns an HTTP handler that serves the SPA from fsys. A nil
// filesystem uses the embedded UI.
func NewHandler(fsys fs.FS) http.Handler {
	if fsys == nil {
		fsys = EmbeddedFS()
	}
	return &handler{fsys: fsys}
}

type problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	body, err := json.Marshal(problem{
		Type:   "about:blank",
		Title:  http.StatusText(status),
		Status: status,
		Code:   code,
		Detail: detail,
	})
	if err != nil {
		http.Error(w, `{"type":"about:blank","title":"Internal Server Error","status":500,"code":"internal"}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", ContentSecurityPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
		return
	}

	indexInfo, err := fs.Stat(h.fsys, "index.html")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeProblem(w, http.StatusServiceUnavailable, "ui_not_built", "UI is not built; run make web")
			return
		}
		writeProblem(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	if indexInfo.IsDir() {
		writeProblem(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}

	raw := r.URL.Path
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.ContainsRune(raw, 0) || strings.Contains(raw, "\\") {
		writeProblem(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if raw != "/" && strings.HasSuffix(raw, "/") {
		writeProblem(w, http.StatusNotFound, "not_found", "not found")
		return
	}
	if raw != "/" {
		for _, segment := range strings.Split(strings.TrimPrefix(raw, "/"), "/") {
			if segment == "" || segment == "." || segment == ".." {
				writeProblem(w, http.StatusNotFound, "not_found", "not found")
				return
			}
		}
	}

	name := "index.html"
	if raw != "/" {
		name = strings.TrimPrefix(raw, "/")
	}

	if name != "index.html" {
		info, err := fs.Stat(h.fsys, name)
		switch {
		case err == nil:
			if info.IsDir() {
				writeProblem(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			indexInfo = info
		case errors.Is(err, fs.ErrNotExist):
			// Unknown asset paths stay 404; extension-less paths are SPA
			// client routes and fall back to index.html.
			if path.Ext(name) != "" {
				writeProblem(w, http.StatusNotFound, "not_found", "not found")
				return
			}
			name = "index.html"
			indexInfo, err = fs.Stat(h.fsys, name)
			if err != nil {
				writeProblem(w, http.StatusInternalServerError, "internal", "internal error")
				return
			}
		default:
			writeProblem(w, http.StatusInternalServerError, "internal", "internal error")
			return
		}
	}

	data, err := fs.ReadFile(h.fsys, name)
	if err != nil {
		writeProblem(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	serveFile(w, r, name, indexInfo.ModTime(), data)
}

func serveFile(w http.ResponseWriter, r *http.Request, name string, modTime time.Time, data []byte) {
	if contentType := contentTypeFor(name); contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}
	if name == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
	} else if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	http.ServeContent(w, r, name, modTime, bytes.NewReader(data))
}

func contentTypeFor(name string) string {
	switch strings.ToLower(path.Ext(name)) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".js", ".mjs":
		return "text/javascript; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".woff2":
		return "font/woff2"
	case ".svg":
		return "image/svg+xml"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".ico":
		return "image/x-icon"
	}
	return mime.TypeByExtension(path.Ext(name))
}
