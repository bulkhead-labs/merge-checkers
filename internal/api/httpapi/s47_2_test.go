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

	requestID := "rrq_" + strings.Repeat("a", 32)
	proposalID := "prp_" + strings.Repeat("b", 32)
	const (
		kindPublic  = "public"
		kindSession = "session"
		kindRead    = "read"
		kindPropose = "propose"
	)
	requests := map[string]struct {
		method, path, kind string
	}{
		"BeginSignIn":            {http.MethodPost, "/v1/auth/sign-in/begin", kindPublic},
		"FinishSignIn":           {http.MethodPost, "/v1/auth/sign-in/finish", kindPublic},
		"GetSession":             {http.MethodGet, "/v1/session", kindSession},
		"EndSession":             {http.MethodDelete, "/v1/session", kindSession},
		"BeginEnrollGitHubLink":  {http.MethodPost, "/v1/enroll/github/start", kindPublic},
		"FinishEnrollGitHubLink": {http.MethodPost, "/v1/enroll/github/finish", kindPublic},
		"CreateEnrollInvite":     {http.MethodPost, "/v1/enroll/invites", kindSession},
		"RedeemEnrollInvite":     {http.MethodPost, "/v1/enroll/redeem", kindPublic},
		"FinishEnroll":           {http.MethodPost, "/v1/enroll/register", kindPublic},
		"ListKeys":               {http.MethodGet, "/v1/keys", kindRead},
		"RevokeKey":              {http.MethodPost, "/v1/keys/AQID/revoke", kindSession},
		"CreateReleaseRequest":   {http.MethodPost, "/v1/release-requests", kindPropose},
		"GetReleaseRequest":      {http.MethodGet, "/v1/release-requests/" + requestID, kindRead},
		"ApproveReleaseRequest":  {http.MethodPost, "/v1/release-requests/" + requestID + "/approve", kindSession},
		"CreateProposal":         {http.MethodPost, "/v1/proposals", kindPropose},
		"ListProposals":          {http.MethodGet, "/v1/proposals", kindRead},
		"GetProposal":            {http.MethodGet, "/v1/proposals/" + proposalID, kindRead},
		"ApproveProposal":        {http.MethodPost, "/v1/proposals/" + proposalID + "/approve", kindSession},
	}

	table := api.OperationScopes()
	unimplemented := 0
	for name, op := range table {
		if !op.Implemented {
			unimplemented++
		}
		req, ok := requests[name]
		if !ok {
			if !op.Implemented {
				t.Errorf("unbacked operation %s has no request mapping", name)
			}
			continue
		}
		if op.Implemented {
			t.Errorf("mapping includes backed operation %s", name)
		}
		if found, ok := api.LookupOperation(req.method, req.path); !ok || found.ID != op.ID || op.Method != req.method {
			t.Errorf("%s mapping %s %s does not match table operation %s %s", name, req.method, req.path, op.Method, op.Path)
		}
		switch req.kind {
		case kindPublic:
			if !op.Public() {
				t.Errorf("%s mapped public but table accepts credentials %+v", name, op)
			}
		case kindSession:
			if !op.AllowsSession() || op.AllowsBearer() {
				t.Errorf("%s mapped session-only but table accepts %+v", name, op)
			}
		case kindRead:
			if op.BearerScope != api.ScopeRead || !op.AllowsSession() {
				t.Errorf("%s mapped read but table accepts %+v", name, op)
			}
		case kindPropose:
			if op.BearerScope != api.ScopePropose || !op.AllowsSession() {
				t.Errorf("%s mapped propose but table accepts %+v", name, op)
			}
		}
	}
	if unimplemented != 18 || len(requests) != 18 {
		t.Fatalf("unimplemented operations = %d, request table = %d, want 18", unimplemented, len(requests))
	}

	expectNotImplemented := func(t *testing.T, resp *http.Response, label string) {
		t.Helper()
		if resp.StatusCode != http.StatusNotImplemented {
			resp.Body.Close()
			t.Fatalf("%s status = %d, want 501", label, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("%s Content-Type = %q, want application/problem+json", label, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q, want no-store", label, cc)
		}
		p := readProblemResponse(t, resp)
		if p.Type != "about:blank" || p.Title != "Not Implemented" || p.Status != http.StatusNotImplemented || p.Code != apigen.ProblemCodeNotImplemented {
			t.Errorf("%s problem = %+v, want 501 not_implemented about:blank", label, p)
		}
	}

	for name, req := range requests {
		req := req
		t.Run(name, func(t *testing.T) {
			switch req.kind {
			case kindPublic:
				expectNotImplemented(t, do(req.method, req.path, ""), "no credential")
				checkProblem(t, do(req.method, req.path, readToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
				checkProblem(t, do(req.method, req.path, proposeToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
				checkProblem(t, do(req.method, req.path, revokedToken), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
			case kindSession:
				checkProblem(t, do(req.method, req.path, ""), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
				checkProblem(t, do(req.method, req.path, readToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
				checkProblem(t, do(req.method, req.path, proposeToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
				checkProblem(t, do(req.method, req.path, revokedToken), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
			case kindRead:
				checkProblem(t, do(req.method, req.path, ""), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
				checkProblem(t, do(req.method, req.path, revokedToken), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
				expectNotImplemented(t, do(req.method, req.path, readToken), "read token")
				expectNotImplemented(t, do(req.method, req.path, proposeToken), "propose token")
			case kindPropose:
				checkProblem(t, do(req.method, req.path, ""), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
				checkProblem(t, do(req.method, req.path, revokedToken), http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
				checkProblem(t, do(req.method, req.path, readToken), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
				expectNotImplemented(t, do(req.method, req.path, proposeToken), "propose token")
			}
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
