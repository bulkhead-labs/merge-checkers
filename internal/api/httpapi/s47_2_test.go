package httpapi_test

import (
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
)

func TestS_47_2_UnbackedOperationsReturnNotImplemented(t *testing.T) {
	_, app, ctx := testDB(t)
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	revokedToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})

	do := func(method, path, token string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	table := api.OperationScopes()
	unimplemented := 0
	for name, op := range table {
		if !op.Implemented {
			unimplemented++
			t.Errorf("operation %s is still unbacked", name)
		}
	}
	if unimplemented != 0 {
		t.Fatalf("unimplemented operations = %d, want 0", unimplemented)
	}
	if len(table) != 37 {
		t.Fatalf("operation table = %d, want 37", len(table))
	}

	// The former M2 stubs and the add-key steps are session-only operations: no
	// credential is 401 and any bearer token is 403 insufficient_scope.
	requests := map[string]struct{ method, path string }{
		"CreateEnrollInvite":   {http.MethodPost, "/v1/enroll/invites"},
		"RevokeKey":            {http.MethodPost, "/v1/keys/AQID/revoke"},
		"BeginAddKey":          {http.MethodPost, "/v1/keys/add/begin"},
		"ConfirmAddKey":        {http.MethodPost, "/v1/keys/add/confirm"},
		"FinishAddKey":         {http.MethodPost, "/v1/keys/add/finish"},
		"BeginDeny":            {http.MethodPost, "/v1/prs/acme/app/1/deny/begin"},
		"FinishDeny":           {http.MethodPost, "/v1/prs/acme/app/1/deny/finish"},
		"BeginRejectProposal":  {http.MethodPost, "/v1/proposals/prp_00000000000000000000000000000000/reject/begin"},
		"FinishRejectProposal": {http.MethodPost, "/v1/proposals/prp_00000000000000000000000000000000/reject/finish"},
	}
	for name, req := range requests {
		op, ok := table[name]
		if !ok {
			t.Fatalf("table missing %s", name)
		}
		if !op.Implemented || !op.SessionOnly() || op.AllowsBearer() {
			t.Errorf("%s = %+v, want implemented session-only", name, op)
		}
		if found, ok := api.LookupOperation(req.method, req.path); !ok || found.ID != op.ID || op.Method != req.method {
			t.Errorf("%s mapping %s %s does not match table operation %s %s", name, req.method, req.path, op.Method, op.Path)
		}
		t.Run(name, func(t *testing.T) {
			checkProblem(t, do(req.method, req.path, ""), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
			checkProblem(t, do(req.method, req.path, readToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
			checkProblem(t, do(req.method, req.path, proposeToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
			checkProblem(t, do(req.method, req.path, revokedToken), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
		})
	}

	// Invalid bound parameters are 400 invalid_parameter on bearer routes.
	t.Run("invalid bound parameters", func(t *testing.T) {
		cases := []string{
			"/v1/release-requests/not-a-request",
			"/v1/proposals/not-a-proposal",
			"/v1/proposals?limit=0",
			"/v1/proposals?limit=101",
			"/v1/proposals?status=nope",
			"/v1/proposals?limit=abc",
		}
		for _, path := range cases {
			resp := do(http.MethodGet, path, readToken)
			checkProblem(t, resp, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
		}
	})

	// Every declared path has a path-only 405 fallback with an exact Allow
	// header, and unknown /v1 paths are 404.
	t.Run("method not allowed and not found", func(t *testing.T) {
		methodOrder := []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
		methodsByPath := map[string]map[string]bool{}
		for _, op := range table {
			if methodsByPath[op.Path] == nil {
				methodsByPath[op.Path] = map[string]bool{}
			}
			methodsByPath[op.Path][op.Method] = true
		}
		paths := make([]string, 0, len(methodsByPath))
		for path := range methodsByPath {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		requestID := "rrq_" + strings.Repeat("a", 32)
		proposalID := "prp_" + strings.Repeat("b", 32)
		concrete := func(path string) string {
			path = strings.ReplaceAll(path, "{owner}", "acme")
			path = strings.ReplaceAll(path, "{repo}", "app")
			path = strings.ReplaceAll(path, "{number}", "1")
			path = strings.ReplaceAll(path, "{decision_id}", strings.Repeat("0", 64))
			path = strings.ReplaceAll(path, "{credential_id}", "AQID")
			path = strings.ReplaceAll(path, "{request_id}", requestID)
			path = strings.ReplaceAll(path, "{proposal_id}", proposalID)
			return path
		}
		for _, pattern := range paths {
			var allowed []string
			for _, m := range methodOrder {
				if methodsByPath[pattern][m] {
					allowed = append(allowed, m)
				}
			}
			wantAllow := strings.Join(allowed, ", ")
			resp := do(http.MethodPatch, concrete(pattern), readToken)
			if resp.StatusCode != http.StatusMethodNotAllowed {
				resp.Body.Close()
				t.Errorf("PATCH %s status = %d, want 405", pattern, resp.StatusCode)
				continue
			}
			if got := resp.Header.Get("Allow"); got != wantAllow {
				t.Errorf("PATCH %s Allow = %q, want %q", pattern, got, wantAllow)
			}
			checkProblem(t, resp, http.StatusMethodNotAllowed, apigen.ProblemCodeMethodNotAllowed)
		}
		checkProblem(t, do(http.MethodGet, "/v1/nope", readToken), http.StatusNotFound, apigen.ProblemCodeNotFound)
		checkProblem(t, do(http.MethodPost, "/v1/nope", readToken), http.StatusNotFound, apigen.ProblemCodeNotFound)
	})
}
