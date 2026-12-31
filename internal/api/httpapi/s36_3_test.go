package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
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

func TestS_36_3_EveryOperationRequiresDeclaredCredential(t *testing.T) {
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
	seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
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
		Now:               clock.Now,
	})

	do := func(method, path, token string, accept string) *http.Response {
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

	proposalID := "prp_" + strings.Repeat("a", 32)
	requestID := "rrq_" + strings.Repeat("b", 32)
	// One concrete request per generated ServerInterface operation.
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
	if len(requests) != iface.NumMethod() || len(table) != iface.NumMethod() {
		t.Fatalf("request table=%d, credential table=%d, ServerInterface=%d", len(requests), len(table), iface.NumMethod())
	}
	expectedStatus := func(op api.Operation, tokenScope string) int {
		switch tokenScope {
		case "":
			if op.Public() {
				if op.Implemented {
					if op.ID == "beginSignIn" || op.ID == "getSetupStatus" {
						return http.StatusOK
					}
					return http.StatusBadRequest
				}
				return http.StatusNotImplemented
			}
			return http.StatusUnauthorized
		case "revoked":
			return http.StatusUnauthorized
		}
		if !op.AllowsBearer() {
			return http.StatusForbidden
		}
		scope := api.Scope(tokenScope)
		if !scope.Allows(op.BearerScope) {
			return http.StatusForbidden
		}
		if op.Implemented {
			switch op.ID {
			case "createReleaseRequest", "createProposal":
				return http.StatusBadRequest
			case "getReleaseRequest", "getProposal", "getProposalPolicy":
				return http.StatusNotFound
			case "runDoctor":
				return http.StatusInternalServerError
			default:
				return http.StatusOK
			}
		}
		return http.StatusNotImplemented
	}

	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := table[name]
		if !ok {
			t.Errorf("ServerInterface.%s has no credential entry", name)
			continue
		}
		req, ok := requests[name]
		if !ok {
			t.Errorf("ServerInterface.%s has no request mapping", name)
			continue
		}
		if found, ok := api.LookupOperation(req.method, req.path); !ok || found.ID != op.ID || op.Method != req.method {
			t.Errorf("%s request %s %s does not match table operation %s %s", name, req.method, req.path, op.Method, op.Path)
		}
		t.Run(name, func(t *testing.T) {
			cases := []struct {
				label string
				token string
				scope string
			}{
				{"no credential", "", ""},
				{"revoked", revokedToken, "revoked"},
				{"read", readToken, string(api.ScopeRead)},
				{"propose", proposeToken, string(api.ScopePropose)},
			}
			for _, tc := range cases {
				resp := do(req.method, req.path, tc.token, req.accept)
				want := expectedStatus(op, tc.scope)
				if resp.StatusCode != want {
					p := readProblemResponse(t, resp)
					t.Errorf("%s: status = %d, want %d (problem %+v)", tc.label, p.Status, want, p)
					continue
				}
				switch resp.StatusCode {
				case http.StatusOK:
					if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
						t.Errorf("%s: Content-Type = %q, want application/json", tc.label, ct)
					}
					if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
						t.Errorf("%s: Cache-Control = %q, want no-store", tc.label, cc)
					}
					if req.method == http.MethodGet && !strings.HasPrefix(req.path, "/v1/events") {
						var body map[string]any
						if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
							t.Errorf("%s: decode body: %v", tc.label, err)
						}
					}
					resp.Body.Close()
				case http.StatusNotImplemented:
					p := readProblemResponse(t, resp)
					if p.Code != apigen.ProblemCodeNotImplemented || p.Status != http.StatusNotImplemented {
						t.Errorf("%s: problem = %+v, want 501 not_implemented", tc.label, p)
					}
				case http.StatusForbidden:
					p := readProblemResponse(t, resp)
					if p.Code != apigen.ProblemCodeInsufficientScope {
						t.Errorf("%s: problem = %+v, want insufficient_scope", tc.label, p)
					}
				case http.StatusUnauthorized:
					if tc.label == "no credential" && !op.Public() && resp.Header.Get("WWW-Authenticate") != "Bearer" {
						t.Errorf("%s: WWW-Authenticate = %q", tc.label, resp.Header.Get("WWW-Authenticate"))
					}
					p := readProblemResponse(t, resp)
					if p.Code != apigen.ProblemCodeUnauthenticated {
						t.Errorf("%s: problem = %+v, want unauthenticated", tc.label, p)
					}
				case http.StatusBadRequest:
					p := readProblemResponse(t, resp)
					if p.Code != apigen.ProblemCodeInvalidParameter {
						t.Errorf("%s: problem = %+v, want invalid_parameter", tc.label, p)
					}
				case http.StatusNotFound:
					p := readProblemResponse(t, resp)
					if p.Code != apigen.ProblemCodeNotFound {
						t.Errorf("%s: problem = %+v, want not_found", tc.label, p)
					}
				case http.StatusInternalServerError:
					p := readProblemResponse(t, resp)
					if p.Code != apigen.ProblemCodeInternal {
						t.Errorf("%s: problem = %+v, want internal", tc.label, p)
					}
				}
			}
		})
	}

	// No write method succeeds on any of the four backed read paths.
	for _, path := range []string{"/v1/events", "/v1/prs", "/v1/prs/acme/app/1", "/v1/decisions/" + decisionID} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			resp := do(method, path, proposeToken, "application/json")
			if resp.StatusCode != http.StatusMethodNotAllowed {
				resp.Body.Close()
				t.Errorf("%s %s status = %d, want 405", method, path, resp.StatusCode)
				continue
			}
			if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
				t.Errorf("%s %s Allow = %q, want GET", method, path, allow)
			}
			if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeMethodNotAllowed {
				t.Errorf("%s %s code = %s", method, path, p.Code)
			}
		}
	}
}
