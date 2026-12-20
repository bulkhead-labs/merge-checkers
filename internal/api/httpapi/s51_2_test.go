package httpapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/webui"
)

func TestS_51_2_HandlerComposesUIWithV1(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	uiFS := fstest.MapFS{
		"placeholder.txt": &fstest.MapFile{Data: []byte("placeholder only")},
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		UIFS:              uiFS,
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})

	get := func(t *testing.T, path, bearer string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		return resp
	}

	t.Run("root and deep client routes are ui_not_built", func(t *testing.T) {
		for _, path := range []string{"/", "/prs/acme/app/1"} {
			resp := get(t, path, "")
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("%s status = %d, want 503; body=%s", path, resp.StatusCode, body)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
				t.Errorf("%s Content-Type = %q, want problem+json", path, ct)
			}
			if csp := resp.Header.Get("Content-Security-Policy"); csp != webui.ContentSecurityPolicy {
				t.Errorf("%s CSP = %q", path, csp)
			}
			var p struct {
				Status int    `json:"status"`
				Code   string `json:"code"`
			}
			if err := json.Unmarshal(body, &p); err != nil {
				t.Fatalf("%s decode problem %q: %v", path, body, err)
			}
			if p.Status != http.StatusServiceUnavailable || p.Code != "ui_not_built" {
				t.Errorf("%s problem = %+v, want 503 ui_not_built", path, p)
			}
		}
	})

	t.Run("v1 keeps API auth and not-found behavior", func(t *testing.T) {
		resp := get(t, "/v1/events", "")
		if resp.StatusCode != http.StatusUnauthorized {
			resp.Body.Close()
			t.Fatalf("unauthenticated /v1/events status = %d, want 401", resp.StatusCode)
		}
		p := readProblemResponse(t, resp)
		if p.Code != apigen.ProblemCodeUnauthenticated {
			t.Errorf("problem code = %q, want %q", p.Code, apigen.ProblemCodeUnauthenticated)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); csp != "" {
			t.Errorf("/v1 response unexpectedly carries UI CSP %q", csp)
		}

		resp = get(t, "/v1/nope", token)
		if resp.StatusCode != http.StatusNotFound {
			resp.Body.Close()
			t.Fatalf("/v1/nope status = %d, want 404", resp.StatusCode)
		}
		p = readProblemResponse(t, resp)
		if p.Code != apigen.ProblemCodeNotFound {
			t.Errorf("problem code = %q, want %q", p.Code, apigen.ProblemCodeNotFound)
		}
	})
}
