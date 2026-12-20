package httpapi_test

import (
	"context"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_47_3_RouteWiringCoversEveryOperation(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	decisionID := seedHTTPDecision(t, ctx, app, signer, httpDecisionOpts{
		Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny, Recorded: true, Settle: true,
	})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})

	do := func(method, path, token, accept string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	requestID := "rrq_" + strings.Repeat("a", 32)
	proposalID := "prp_" + strings.Repeat("b", 32)
	requests := map[string]struct {
		method, path, accept string
	}{
		"StreamEvents":           {http.MethodGet, "/v1/events", "application/json"},
		"ListPRs":                {http.MethodGet, "/v1/prs", ""},
		"GetPR":                  {http.MethodGet, "/v1/prs/acme/app/1", ""},
		"GetDecision":            {http.MethodGet, "/v1/decisions/" + decisionID, ""},
		"BeginSignIn":            {http.MethodPost, "/v1/auth/sign-in/begin", ""},
		"FinishSignIn":           {http.MethodPost, "/v1/auth/sign-in/finish", ""},
		"GetSession":             {http.MethodGet, "/v1/session", ""},
		"EndSession":             {http.MethodDelete, "/v1/session", ""},
		"BeginEnrollGitHubLink":  {http.MethodPost, "/v1/enroll/github/start", ""},
		"FinishEnrollGitHubLink": {http.MethodPost, "/v1/enroll/github/finish", ""},
		"CreateEnrollInvite":     {http.MethodPost, "/v1/enroll/invites", ""},
		"RedeemEnrollInvite":     {http.MethodPost, "/v1/enroll/redeem", ""},
		"FinishEnroll":           {http.MethodPost, "/v1/enroll/register", ""},
		"ListKeys":               {http.MethodGet, "/v1/keys", ""},
		"RevokeKey":              {http.MethodPost, "/v1/keys/AQID/revoke", ""},
		"CreateReleaseRequest":   {http.MethodPost, "/v1/release-requests", ""},
		"GetReleaseRequest":      {http.MethodGet, "/v1/release-requests/" + requestID, ""},
		"ApproveReleaseRequest":  {http.MethodPost, "/v1/release-requests/" + requestID + "/approve", ""},
		"CreateProposal":         {http.MethodPost, "/v1/proposals", ""},
		"ListProposals":          {http.MethodGet, "/v1/proposals", ""},
		"GetProposal":            {http.MethodGet, "/v1/proposals/" + proposalID, ""},
		"ApproveProposal":        {http.MethodPost, "/v1/proposals/" + proposalID + "/approve", ""},
	}

	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if iface.NumMethod() != 22 || len(table) != 22 || len(requests) != 22 {
		t.Fatalf("ServerInterface=%d, credential table=%d, request table=%d; want 22 each", iface.NumMethod(), len(table), len(requests))
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := table[name]
		if !ok {
			t.Errorf("ServerInterface.%s missing from credential table", name)
			continue
		}
		req, ok := requests[name]
		if !ok {
			t.Errorf("ServerInterface.%s has no concrete route request", name)
			continue
		}
		if found, ok := api.LookupOperation(req.method, req.path); !ok || found.ID != op.ID || op.Method != req.method {
			t.Errorf("%s route %s %s does not match table operation %s %s", name, req.method, req.path, op.Method, op.Path)
		}
		t.Run(name, func(t *testing.T) {
			token := ""
			want := http.StatusNotImplemented
			switch {
			case op.Implemented:
				token = readToken
				want = http.StatusOK
			case op.Public():
				want = http.StatusNotImplemented
			case !op.AllowsBearer():
				// Session-only route: over HTTP without a session this stops
				// at the credential gate (401), never 404/405; the in-package
				// seam test proves the route reaches its 501 stub.
				want = http.StatusUnauthorized
			case op.BearerScope == api.ScopePropose:
				token = proposeToken
				want = http.StatusNotImplemented
			default:
				token = readToken
				want = http.StatusNotImplemented
			}
			resp := do(req.method, req.path, token, req.accept)
			if resp.StatusCode != want {
				p := readProblemResponse(t, resp)
				t.Errorf("status = %d, want %d (problem %+v)", p.Status, want, p)
				return
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusUnauthorized {
				// The declared credential for session-only operations is the
				// browser session, not a bearer token.
				check := do(req.method, req.path, readToken, req.accept)
				if check.StatusCode != http.StatusForbidden {
					check.Body.Close()
					t.Errorf("session-only route with bearer status = %d, want 403", check.StatusCode)
				} else if p := readProblemResponse(t, check); p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("session-only route with bearer problem = %+v, want insufficient_scope", p)
				}
			}
		})
	}

	// Every path has a 405/Allow fallback generated from the table.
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
	concrete := func(pattern string) string {
		r := strings.NewReplacer(
			"{owner}", "acme",
			"{repo}", "app",
			"{number}", "1",
			"{decision_id}", decisionID,
			"{credential_id}", "AQID",
			"{request_id}", requestID,
			"{proposal_id}", proposalID,
		)
		return r.Replace(pattern)
	}
	for _, pattern := range paths {
		var allowed []string
		for _, m := range methodOrder {
			if methodsByPath[pattern][m] {
				allowed = append(allowed, m)
			}
		}
		wantAllow := strings.Join(allowed, ", ")
		resp := do(http.MethodPatch, concrete(pattern), readToken, "")
		if resp.StatusCode != http.StatusMethodNotAllowed {
			resp.Body.Close()
			t.Errorf("PATCH %s status = %d, want 405", pattern, resp.StatusCode)
			continue
		}
		if got := resp.Header.Get("Allow"); got != wantAllow {
			t.Errorf("PATCH %s Allow = %q, want %q", pattern, got, wantAllow)
		}
		if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeMethodNotAllowed {
			t.Errorf("PATCH %s problem = %+v", pattern, p)
		}
	}
	// Unknown /v1 path reaches the not-found fallback, not 405 or a stub.
	checkProblem(t, do(http.MethodGet, "/v1/not-an-operation", readToken, ""), http.StatusNotFound, apigen.ProblemCodeNotFound)
}
