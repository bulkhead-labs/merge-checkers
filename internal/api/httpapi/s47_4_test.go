package httpapi_test

import (
	"context"
	"net/http"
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

func TestS_47_4_NoScopedTokenCanReleaseApproveEnrollOrChangeSettings(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	decisionID, _ := seedHTTPPRContent(t, ctx, app, signer, httpContentOpts{
		Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})

	countEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatalf("count events: %v", err)
		}
		return n
	}
	beforeEvents := countEvents()

	do := func(method, path, token string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if strings.HasSuffix(path, "/events") || path == "/v1/events" {
			req.Header.Set("Accept", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	requestID := "rrq_" + strings.Repeat("a", 32)
	proposalID := "prp_" + strings.Repeat("b", 32)
	requests := map[string]struct{ method, path string }{
		"StreamEvents":           {http.MethodGet, "/v1/events"},
		"ListPRs":                {http.MethodGet, "/v1/prs"},
		"GetPR":                  {http.MethodGet, "/v1/prs/acme/app/1"},
		"GetPRContent":           {http.MethodGet, "/v1/prs/acme/app/1/content"},
		"GetDecision":            {http.MethodGet, "/v1/decisions/" + decisionID},
		"GetPolicy":              {http.MethodGet, "/v1/policy"},
		"ExplainHold":            {http.MethodGet, "/v1/prs/acme/app/1/explain"},
		"RunDoctor":              {http.MethodGet, "/v1/doctor"},
		"BeginSignIn":            {http.MethodPost, "/v1/auth/sign-in/begin"},
		"FinishSignIn":           {http.MethodPost, "/v1/auth/sign-in/finish"},
		"GetSession":             {http.MethodGet, "/v1/session"},
		"EndSession":             {http.MethodDelete, "/v1/session"},
		"GetSetupStatus":         {http.MethodGet, "/v1/setup"},
		"BeginEnrollGitHubLink":  {http.MethodPost, "/v1/enroll/github/start"},
		"FinishEnrollGitHubLink": {http.MethodPost, "/v1/enroll/github/finish"},
		"InspectEnrollInvite":    {http.MethodPost, "/v1/enroll/inspect"},
		"CreateEnrollInvite":     {http.MethodPost, "/v1/enroll/invites"},
		"RedeemEnrollInvite":     {http.MethodPost, "/v1/enroll/redeem"},
		"FinishEnroll":           {http.MethodPost, "/v1/enroll/register"},
		"ListKeys":               {http.MethodGet, "/v1/keys"},
		"ListPeople":             {http.MethodGet, "/v1/people"},
		"RevokeKey":              {http.MethodPost, "/v1/keys/AQID/revoke"},
		"BeginAddKey":            {http.MethodPost, "/v1/keys/add/begin"},
		"ConfirmAddKey":          {http.MethodPost, "/v1/keys/add/confirm"},
		"FinishAddKey":           {http.MethodPost, "/v1/keys/add/finish"},
		"BeginDeny":              {http.MethodPost, "/v1/prs/acme/app/1/deny/begin"},
		"FinishDeny":             {http.MethodPost, "/v1/prs/acme/app/1/deny/finish"},
		"BeginRejectProposal":    {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/begin"},
		"FinishRejectProposal":   {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/finish"},
		"CreateReleaseRequest":   {http.MethodPost, "/v1/release-requests"},
		"GetReleaseRequest":      {http.MethodGet, "/v1/release-requests/" + requestID},
		"ApproveReleaseRequest":  {http.MethodPost, "/v1/release-requests/" + requestID + "/approve"},
		"CreateProposal":         {http.MethodPost, "/v1/proposals"},
		"ListProposals":          {http.MethodGet, "/v1/proposals"},
		"GetProposal":            {http.MethodGet, "/v1/proposals/" + proposalID},
		"GetProposalPolicy":      {http.MethodGet, "/v1/proposals/" + proposalID + "/policy"},
		"ApproveProposal":        {http.MethodPost, "/v1/proposals/" + proposalID + "/approve"},
	}

	table := api.OperationScopes()
	if len(table) != 37 || len(requests) != 37 {
		t.Fatalf("credential table=%d, request table=%d, want 37", len(table), len(requests))
	}
	for name, op := range table {
		req, ok := requests[name]
		if !ok {
			t.Errorf("operation %s has no concrete request", name)
			continue
		}
		if found, ok := api.LookupOperation(req.method, req.path); !ok || found.ID != op.ID || op.Method != req.method {
			t.Errorf("%s route %s %s does not match table operation %s %s", name, req.method, req.path, op.Method, op.Path)
		}
		t.Run(name, func(t *testing.T) {
			expected := func(scope api.Scope) int {
				if !op.AllowsBearer() {
					return http.StatusForbidden
				}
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
			for _, tc := range []struct {
				label, token string
				scope        api.Scope
			}{
				{"read", readToken, api.ScopeRead},
				{"propose", proposeToken, api.ScopePropose},
			} {
				resp := do(req.method, req.path, tc.token)
				want := expected(tc.scope)
				if resp.StatusCode != want {
					p := readProblemResponse(t, resp)
					t.Errorf("%s token: status = %d, want %d (problem %+v)", tc.label, p.Status, want, p)
					continue
				}
				switch want {
				case http.StatusForbidden:
					if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeInsufficientScope {
						t.Errorf("%s token: problem = %+v, want insufficient_scope", tc.label, p)
					}
				case http.StatusNotImplemented:
					if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
						t.Errorf("%s token: Cache-Control = %q, want no-store", tc.label, cc)
					}
					if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeNotImplemented {
						t.Errorf("%s token: problem = %+v, want not_implemented", tc.label, p)
					}
				case http.StatusBadRequest:
					if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeInvalidParameter {
						t.Errorf("%s token: problem = %+v, want invalid_parameter", tc.label, p)
					}
				case http.StatusNotFound:
					if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeNotFound {
						t.Errorf("%s token: problem = %+v, want not_found", tc.label, p)
					}
				case http.StatusInternalServerError:
					if p := readProblemResponse(t, resp); p.Code != apigen.ProblemCodeInternal {
						t.Errorf("%s token: problem = %+v, want internal", tc.label, p)
					}
				default:
					resp.Body.Close()
				}
			}
		})
	}

	// Public operations reach their 501 stub with no bearer and are never
	// approved, enrolled or mutated by a scoped bearer.
	publicStubs := 0
	for name, op := range table {
		if !op.Public() || op.Implemented {
			continue
		}
		publicStubs++
		req := requests[name]
		resp := do(req.method, req.path, "")
		if resp.StatusCode != http.StatusNotImplemented {
			resp.Body.Close()
			t.Errorf("public %s without bearer status = %d, want 501", name, resp.StatusCode)
			continue
		}
		p := readProblemResponse(t, resp)
		if p.Code != apigen.ProblemCodeNotImplemented {
			t.Errorf("public %s without bearer problem = %+v, want not_implemented", name, p)
		}
	}
	if publicStubs != 0 {
		t.Errorf("public stub operations = %d, want 0 (all public operations are backed)", publicStubs)
	}

	// The propose token cannot reach any operation outside bearer-allowed
	// reads and the two propose starts; read/propose never change state.
	if afterEvents := countEvents(); afterEvents != beforeEvents {
		t.Errorf("events appended during scoped-token requests: before=%d after=%d", beforeEvents, afterEvents)
	}
}
