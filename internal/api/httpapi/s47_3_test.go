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
	decisionID, _ := seedHTTPPRContent(t, ctx, app, signer, httpContentOpts{
		Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
		Now:               clock.Now,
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
	doSession := func(method, path, accept string) *http.Response {
		t.Helper()
		token, _, _ := httpSignIn(t, ctx, srv.URL, world)
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.AddCookie(&http.Cookie{Name: api.SessionCookieName, Value: token})
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			req.Host = httpRPID
			req.Header.Set("Origin", world.origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("session %s %s: %v", method, path, err)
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
		"GetPRContent":           {http.MethodGet, "/v1/prs/acme/app/1/content", ""},
		"GetDecision":            {http.MethodGet, "/v1/decisions/" + decisionID, ""},
		"GetPolicy":              {http.MethodGet, "/v1/policy", ""},
		"ExplainHold":            {http.MethodGet, "/v1/prs/acme/app/1/explain", ""},
		"RunDoctor":              {http.MethodGet, "/v1/doctor", ""},
		"BeginSignIn":            {http.MethodPost, "/v1/auth/sign-in/begin", ""},
		"FinishSignIn":           {http.MethodPost, "/v1/auth/sign-in/finish", ""},
		"GetSession":             {http.MethodGet, "/v1/session", ""},
		"EndSession":             {http.MethodDelete, "/v1/session", ""},
		"GetSetupStatus":         {http.MethodGet, "/v1/setup", ""},
		"BeginEnrollGitHubLink":  {http.MethodPost, "/v1/enroll/github/start", ""},
		"FinishEnrollGitHubLink": {http.MethodPost, "/v1/enroll/github/finish", ""},
		"InspectEnrollInvite":    {http.MethodPost, "/v1/enroll/inspect", ""},
		"CreateEnrollInvite":     {http.MethodPost, "/v1/enroll/invites", ""},
		"RedeemEnrollInvite":     {http.MethodPost, "/v1/enroll/redeem", ""},
		"FinishEnroll":           {http.MethodPost, "/v1/enroll/register", ""},
		"ListKeys":               {http.MethodGet, "/v1/keys", ""},
		"ListPeople":             {http.MethodGet, "/v1/people", ""},
		"RevokeKey":              {http.MethodPost, "/v1/keys/AQID/revoke", ""},
		"BeginAddKey":            {http.MethodPost, "/v1/keys/add/begin", ""},
		"ConfirmAddKey":          {http.MethodPost, "/v1/keys/add/confirm", ""},
		"FinishAddKey":           {http.MethodPost, "/v1/keys/add/finish", ""},
		"BeginDeny":              {http.MethodPost, "/v1/prs/acme/app/1/deny/begin", ""},
		"FinishDeny":             {http.MethodPost, "/v1/prs/acme/app/1/deny/finish", ""},
		"BeginRejectProposal":    {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/begin", ""},
		"FinishRejectProposal":   {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/finish", ""},
		"CreateReleaseRequest":   {http.MethodPost, "/v1/release-requests", ""},
		"GetReleaseRequest":      {http.MethodGet, "/v1/release-requests/" + requestID, ""},
		"ApproveReleaseRequest":  {http.MethodPost, "/v1/release-requests/" + requestID + "/approve", ""},
		"CreateProposal":         {http.MethodPost, "/v1/proposals", ""},
		"ListProposals":          {http.MethodGet, "/v1/proposals", ""},
		"GetProposal":            {http.MethodGet, "/v1/proposals/" + proposalID, ""},
		"GetProposalPolicy":      {http.MethodGet, "/v1/proposals/" + proposalID + "/policy", ""},
		"ApproveProposal":        {http.MethodPost, "/v1/proposals/" + proposalID + "/approve", ""},
	}

	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if iface.NumMethod() != 37 || len(table) != 37 || len(requests) != 37 {
		t.Fatalf("ServerInterface=%d, credential table=%d, request table=%d; want 37 each", iface.NumMethod(), len(table), len(requests))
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
			switch {
			case op.ID == "beginSignIn":
				resp := do(req.method, req.path, "", "")
				if resp.StatusCode != http.StatusOK {
					p := readProblemResponse(t, resp)
					t.Errorf("beginSignIn status = %d, want 200 (problem %+v)", p.Status, p)
					return
				}
				resp.Body.Close()
				check := do(req.method, req.path, readToken, "")
				if check.StatusCode != http.StatusForbidden {
					check.Body.Close()
					t.Errorf("beginSignIn with bearer status = %d, want 403", check.StatusCode)
				} else if p := readProblemResponse(t, check); p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("beginSignIn with bearer problem = %+v", p)
				}
			case op.ID == "getSetupStatus":
				resp := do(req.method, req.path, "", "")
				if resp.StatusCode != http.StatusOK {
					p := readProblemResponse(t, resp)
					t.Errorf("getSetupStatus status = %d, want 200 (problem %+v)", p.Status, p)
					return
				}
				resp.Body.Close()
				check := do(req.method, req.path, readToken, "")
				if check.StatusCode != http.StatusForbidden {
					check.Body.Close()
					t.Errorf("getSetupStatus with bearer status = %d, want 403", check.StatusCode)
				} else if p := readProblemResponse(t, check); p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("getSetupStatus with bearer problem = %+v", p)
				}
			case op.ID == "finishSignIn":
				resp := do(req.method, req.path, "", "")
				if resp.StatusCode != http.StatusBadRequest {
					p := readProblemResponse(t, resp)
					t.Errorf("finishSignIn without body status = %d, want 400 (problem %+v)", p.Status, p)
					return
				}
				if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeInvalidParameter {
					t.Errorf("finishSignIn without body problem = %+v", p)
				}
				check := do(req.method, req.path, readToken, "")
				if check.StatusCode != http.StatusForbidden {
					check.Body.Close()
					t.Errorf("finishSignIn with bearer status = %d, want 403", check.StatusCode)
				}
			case op.Implemented && !op.AllowsBearer() && !op.Public():
				// Session-only implemented operations: no credential is 401,
				// a bearer is 403, a real session reaches the handler.
				resp := do(req.method, req.path, "", "")
				if resp.StatusCode != http.StatusUnauthorized {
					resp.Body.Close()
					t.Fatalf("no credential status = %d, want 401", resp.StatusCode)
				}
				resp.Body.Close()
				check := do(req.method, req.path, readToken, "")
				if check.StatusCode != http.StatusForbidden {
					check.Body.Close()
					t.Fatalf("bearer status = %d, want 403", check.StatusCode)
				} else if p := readProblemResponse(t, check); p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("bearer problem = %+v, want insufficient_scope", p)
				}
				sresp := doSession(req.method, req.path, req.accept)
				want := http.StatusOK
				switch op.ID {
				case "endSession":
					want = http.StatusNoContent
				case "approveReleaseRequest", "approveProposal", "createEnrollInvite", "confirmAddKey", "finishAddKey", "beginDeny", "finishDeny", "finishRejectProposal":
					want = http.StatusBadRequest
				case "revokeKey", "beginRejectProposal":
					want = http.StatusNotFound
				}
				if sresp.StatusCode != want {
					p := readProblemResponse(t, sresp)
					t.Errorf("session status = %d, want %d (problem %+v)", p.Status, want, p)
					return
				}
				sresp.Body.Close()
			case op.Implemented && op.Public():
				resp := do(req.method, req.path, "", req.accept)
				if resp.StatusCode != http.StatusBadRequest {
					p := readProblemResponse(t, resp)
					t.Errorf("public implemented without body status = %d, want 400 (problem %+v)", p.Status, p)
				}
				resp.Body.Close()
				check := do(req.method, req.path, readToken, req.accept)
				if check.StatusCode != http.StatusForbidden {
					check.Body.Close()
					t.Errorf("public implemented with bearer status = %d, want 403", check.StatusCode)
				} else if p := readProblemResponse(t, check); p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("public implemented with bearer problem = %+v", p)
				}
			case op.ID == "createReleaseRequest" || op.ID == "createProposal":
				checkProblem(t, do(req.method, req.path, readToken, ""), http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
				resp := do(req.method, req.path, proposeToken, req.accept)
				if resp.StatusCode != http.StatusBadRequest {
					p := readProblemResponse(t, resp)
					t.Errorf("propose status = %d, want 400 (problem %+v)", p.Status, p)
					return
				}
				if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeInvalidParameter {
					t.Errorf("propose problem = %+v, want invalid_parameter", p)
				}
				sresp := doSession(req.method, req.path, req.accept)
				if sresp.StatusCode != http.StatusBadRequest {
					p := readProblemResponse(t, sresp)
					t.Errorf("session status = %d, want 400 (problem %+v)", p.Status, p)
					return
				}
				sresp.Body.Close()
			case op.ID == "getReleaseRequest" || op.ID == "getProposal" || op.ID == "getProposalPolicy":
				checkProblem(t, do(req.method, req.path, readToken, ""), http.StatusNotFound, apigen.ProblemCodeNotFound)
				checkProblem(t, do(req.method, req.path, proposeToken, ""), http.StatusNotFound, apigen.ProblemCodeNotFound)
				sresp := doSession(req.method, req.path, req.accept)
				if sresp.StatusCode != http.StatusNotFound {
					p := readProblemResponse(t, sresp)
					t.Errorf("session status = %d, want 404 (problem %+v)", p.Status, p)
					return
				}
				sresp.Body.Close()
			case op.Implemented:
				resp := do(req.method, req.path, readToken, req.accept)
				if op.ID == "runDoctor" {
					if resp.StatusCode != http.StatusInternalServerError {
						p := readProblemResponse(t, resp)
						t.Errorf("status = %d, want 500 without doctor deps (problem %+v)", p.Status, p)
					} else if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeInternal {
						t.Errorf("problem = %+v, want internal", p)
					}
				} else if resp.StatusCode != http.StatusOK {
					p := readProblemResponse(t, resp)
					t.Errorf("status = %d, want 200 (problem %+v)", p.Status, p)
				}
				resp.Body.Close()
			case op.Public():
				resp := do(req.method, req.path, "", req.accept)
				if resp.StatusCode != http.StatusNotImplemented {
					resp.Body.Close()
					t.Errorf("public stub status = %d, want 501", resp.StatusCode)
					return
				}
				if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeNotImplemented {
					t.Errorf("public stub problem = %+v, want not_implemented", p)
				}
			default:
				// Unbacked M2 stubs: real credential/CSRF gate then 501.
				if op.SessionOnly() {
					resp := do(req.method, req.path, "", req.accept)
					if resp.StatusCode != http.StatusUnauthorized {
						p := readProblemResponse(t, resp)
						t.Errorf("session-only stub without credential = %d, want 401 (problem %+v)", p.Status, p)
					}
					resp.Body.Close()
					check := do(req.method, req.path, readToken, req.accept)
					if check.StatusCode != http.StatusForbidden {
						check.Body.Close()
						t.Errorf("session-only stub with bearer = %d, want 403", check.StatusCode)
					} else if p := readProblemResponse(t, check); p.Code != apigen.ProblemCodeInsufficientScope {
						t.Errorf("session-only stub with bearer problem = %+v", p)
					}
					sresp := doSession(req.method, req.path, req.accept)
					if sresp.StatusCode != http.StatusNotImplemented {
						p := readProblemResponse(t, sresp)
						t.Errorf("session-only stub with session status = %d, want 501 (problem %+v)", p.Status, p)
						return
					}
					sresp.Body.Close()
					return
				}
				token := readToken
				if op.BearerScope == api.ScopePropose {
					token = proposeToken
				}
				resp := do(req.method, req.path, token, req.accept)
				if resp.StatusCode != http.StatusNotImplemented {
					p := readProblemResponse(t, resp)
					t.Errorf("bearer stub status = %d, want 501 (problem %+v)", p.Status, p)
					return
				}
				resp.Body.Close()
				if op.AllowsSession() {
					sresp := doSession(req.method, req.path, req.accept)
					if sresp.StatusCode != http.StatusNotImplemented {
						p := readProblemResponse(t, sresp)
						t.Errorf("session stub status = %d, want 501 (problem %+v)", p.Status, p)
						return
					}
					sresp.Body.Close()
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
