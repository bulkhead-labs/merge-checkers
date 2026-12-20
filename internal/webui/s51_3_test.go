package webui_test

import (
	"net/http"
	"testing"
	"testing/fstest"

	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

func TestS_51_3_SecurityHeaders(t *testing.T) {
	built := webui.NewHandler(fstest.MapFS{
		"index.html":          &fstest.MapFile{Data: []byte("<!doctype html><div id=root></div>")},
		"assets/index-abc.js": &fstest.MapFile{Data: []byte("console.log(1)")},
	})
	notBuilt := webui.NewHandler(fstest.MapFS{
		"placeholder.txt": &fstest.MapFile{Data: []byte("placeholder")},
	})

	cases := []struct {
		name        string
		handler     http.Handler
		method      string
		target      string
		wantStatus  int
		wantNoStore bool
	}{
		{name: "index", handler: built, method: http.MethodGet, target: "/", wantStatus: http.StatusOK},
		{name: "hashed asset", handler: built, method: http.MethodGet, target: "/assets/index-abc.js", wantStatus: http.StatusOK},
		{name: "SPA fallback", handler: built, method: http.MethodGet, target: "/prs/acme/app/1", wantStatus: http.StatusOK},
		{name: "not built", handler: notBuilt, method: http.MethodGet, target: "/", wantStatus: http.StatusServiceUnavailable, wantNoStore: true},
		{name: "UI 404", handler: built, method: http.MethodGet, target: "/assets/missing.js", wantStatus: http.StatusNotFound, wantNoStore: true},
		{name: "UI 405", handler: built, method: http.MethodPost, target: "/", wantStatus: http.StatusMethodNotAllowed, wantNoStore: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := request(t, tc.handler, tc.method, tc.target)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			csp := rec.Header().Get("Content-Security-Policy")
			if csp != webui.ContentSecurityPolicy {
				t.Errorf("Content-Security-Policy = %q, want %q", csp, webui.ContentSecurityPolicy)
			}
			if csp != "default-src 'self'; frame-ancestors 'none'" {
				t.Errorf("Content-Security-Policy = %q, want default-src 'self' and frame-ancestors 'none'", csp)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}
			if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
				t.Errorf("Referrer-Policy = %q, want no-referrer", got)
			}
			if tc.wantNoStore {
				if got := rec.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", got)
				}
			}
		})
	}
}
