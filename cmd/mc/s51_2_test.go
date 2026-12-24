package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestS_51_2_ServeRootKeepsWebhookPrecedence(t *testing.T) {
	apiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Handler", "api")
		w.WriteHeader(http.StatusOK)
	})
	mcpHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Handler", "mcp")
		w.WriteHeader(http.StatusOK)
	})
	webhook := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Handler", "webhook")
		w.WriteHeader(http.StatusAccepted)
	})
	root := serveRootHandler(apiHandler, mcpHandler, webhook)

	cases := []struct {
		path     string
		wantCode int
		want     string
	}{
		{path: "/webhooks/github", wantCode: http.StatusAccepted, want: "webhook"},
		{path: "/mcp", wantCode: http.StatusOK, want: "mcp"},
		{path: "/", wantCode: http.StatusOK, want: "api"},
		{path: "/prs/acme/app/1", wantCode: http.StatusOK, want: "api"},
		{path: "/v1/events", wantCode: http.StatusOK, want: "api"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		root.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.wantCode || rec.Header().Get("X-Test-Handler") != tc.want {
			t.Errorf("%s = status %d handler %q, want status %d handler %q",
				tc.path, rec.Code, rec.Header().Get("X-Test-Handler"), tc.wantCode, tc.want)
		}
	}
}
