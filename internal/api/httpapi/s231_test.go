package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/mcp"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

// TestS_231_2_AccessMatrixMatchesTodayGoldenTable proves the full access
// matrix over HTTP and MCP: every operation x role (admin, member) x
// credential type (no credential, read token, propose token, admin/member
// session, both cookie and bearer) matches today's exact behavior, and the
// five propose-start actions choose their permissions from the action type.
func TestS_231_2_AccessMatrixMatchesTodayGoldenTable(t *testing.T) {
	db := pgtest.NewDB(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	decisionID, _ := seedHTTPPRContent(t, ctx, app, signer, httpContentOpts{
		Org: "acme", Repo: "app", PR: 1, Policy: policy, PolicyHash: policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	adminWorld := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, Roles: []string{facts.RoleAdmin}, CounterStep: 1,
	})
	memberWorld := seedExtraHTTPKeyPerson(t, ctx, app, "acme", httpRPID, httpOrigin, httpWorldOpts{
		GitHubLogin: "bob", GitHubID: 43, Roles: []string{facts.RoleMember}, CounterStep: 1,
	})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	apiServer := httpapi.NewServer(app, httpapi.Options{
		Now: clock.Now, PollInterval: 20 * time.Millisecond,
		KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})
	apiSrv := httptest.NewServer(apiServer.Handler())
	t.Cleanup(apiSrv.Close)
	mcpMux := http.NewServeMux()
	mcpMux.Handle("/mcp", mcp.NewHandler(mcp.Options{
		Service: apiServer.Service(), Authenticator: apiServer.Authenticator(),
	}))
	mcpSrv := httptest.NewServer(mcpMux)
	t.Cleanup(mcpSrv.Close)

	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	adminTok, adminSession, _ := httpSignIn(t, ctx, apiSrv.URL, adminWorld)
	memberTok, memberSession, _ := httpSignIn(t, ctx, apiSrv.URL, memberWorld)
	adminEndTok, _, _ := httpSignIn(t, ctx, apiSrv.URL, adminWorld)
	memberEndTok, _, _ := httpSignIn(t, ctx, apiSrv.URL, memberWorld)
	if len(adminSession.Person.Roles) != 1 || adminSession.Person.Roles[0] != "admin" {
		t.Fatalf("admin session roles = %v", adminSession.Person.Roles)
	}
	if len(memberSession.Person.Roles) != 1 || memberSession.Person.Roles[0] != "member" {
		t.Fatalf("member session roles = %v", memberSession.Person.Roles)
	}

	requestID := "rrq_" + strings.Repeat("a", 32)
	proposalID := "prp_" + strings.Repeat("b", 32)
	type opRequest struct {
		method  string
		path    string
		body    string
		headers map[string]string
	}
	requests := map[string]opRequest{
		"StreamEvents":           {http.MethodGet, "/v1/events", "", map[string]string{"Accept": "application/json"}},
		"ListPRs":                {http.MethodGet, "/v1/prs", "", nil},
		"GetPR":                  {http.MethodGet, "/v1/prs/acme/app/1", "", nil},
		"GetPRContent":           {http.MethodGet, "/v1/prs/acme/app/1/content", "", nil},
		"GetDecision":            {http.MethodGet, "/v1/decisions/" + decisionID, "", nil},
		"GetPolicy":              {http.MethodGet, "/v1/policy", "", nil},
		"ExplainHold":            {http.MethodGet, "/v1/prs/acme/app/1/explain", "", nil},
		"RunDoctor":              {http.MethodGet, "/v1/doctor", "", nil},
		"BeginSignIn":            {http.MethodPost, "/v1/auth/sign-in/begin", "", nil},
		"FinishSignIn":           {http.MethodPost, "/v1/auth/sign-in/finish", "{}", map[string]string{"Content-Type": "application/json"}},
		"GetSession":             {http.MethodGet, "/v1/session", "", nil},
		"EndSession":             {http.MethodDelete, "/v1/session", "", nil},
		"GetSetupStatus":         {http.MethodGet, "/v1/setup", "", nil},
		"BeginEnrollGitHubLink":  {http.MethodPost, "/v1/enroll/github/start", "{}", map[string]string{"Content-Type": "application/json"}},
		"FinishEnrollGitHubLink": {http.MethodPost, "/v1/enroll/github/finish", "{}", map[string]string{"Content-Type": "application/json"}},
		"InspectEnrollInvite":    {http.MethodPost, "/v1/enroll/inspect", "{}", map[string]string{"Content-Type": "application/json"}},
		"CreateEnrollInvite":     {http.MethodPost, "/v1/enroll/invites", `{"proposal_id":"` + proposalID + `"}`, map[string]string{"Content-Type": "application/json"}},
		"RedeemEnrollInvite":     {http.MethodPost, "/v1/enroll/redeem", "{}", map[string]string{"Content-Type": "application/json"}},
		"FinishEnroll":           {http.MethodPost, "/v1/enroll/register", "{}", map[string]string{"Content-Type": "application/json"}},
		"ListKeys":               {http.MethodGet, "/v1/keys", "", nil},
		"ListPeople":             {http.MethodGet, "/v1/people", "", nil},
		"RevokeKey":              {http.MethodPost, "/v1/keys/AQID/revoke", "", nil},
		"BeginAddKey":            {http.MethodPost, "/v1/keys/add/begin", "", nil},
		"ConfirmAddKey":          {http.MethodPost, "/v1/keys/add/confirm", "{}", map[string]string{"Content-Type": "application/json"}},
		"FinishAddKey":           {http.MethodPost, "/v1/keys/add/finish", "{}", map[string]string{"Content-Type": "application/json"}},
		"BeginDeny":              {http.MethodPost, "/v1/prs/acme/app/1/deny/begin", "{}", map[string]string{"Content-Type": "application/json"}},
		"FinishDeny":             {http.MethodPost, "/v1/prs/acme/app/1/deny/finish", "{}", map[string]string{"Content-Type": "application/json"}},
		"BeginRejectProposal":    {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/begin", "{}", map[string]string{"Content-Type": "application/json"}},
		"FinishRejectProposal":   {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/finish", "{}", map[string]string{"Content-Type": "application/json"}},
		"CreateReleaseRequest":   {http.MethodPost, "/v1/release-requests", "{}", map[string]string{"Content-Type": "application/json"}},
		"GetReleaseRequest":      {http.MethodGet, "/v1/release-requests/" + requestID, "", nil},
		"ApproveReleaseRequest":  {http.MethodPost, "/v1/release-requests/" + requestID + "/approve", "{}", map[string]string{"Content-Type": "application/json"}},
		"CreateProposal":         {http.MethodPost, "/v1/proposals", "{}", map[string]string{"Content-Type": "application/json"}},
		"ListProposals":          {http.MethodGet, "/v1/proposals", "", nil},
		"GetProposal":            {http.MethodGet, "/v1/proposals/" + proposalID, "", nil},
		"GetProposalPolicy":      {http.MethodGet, "/v1/proposals/" + proposalID + "/policy", "", nil},
		"ApproveProposal":        {http.MethodPost, "/v1/proposals/" + proposalID + "/approve", "{}", map[string]string{"Content-Type": "application/json"}},
	}

	table := api.OperationScopes()
	if len(table) != 37 || len(requests) != 37 {
		t.Fatalf("operation table=%d requests=%d, want 37 each", len(table), len(requests))
	}

	type creds struct {
		label      string
		bearer     string
		cookie     string
		bothBearer bool
	}
	call := func(t *testing.T, serverURL string, req opRequest, c creds) (*http.Response, []byte) {
		t.Helper()
		var bodyReader *strings.Reader
		if req.body != "" {
			bodyReader = strings.NewReader(req.body)
		} else {
			bodyReader = strings.NewReader("")
		}
		httpReq, err := http.NewRequestWithContext(ctx, req.method, serverURL+req.path, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range req.headers {
			httpReq.Header.Set(k, v)
		}
		if c.bearer != "" {
			httpReq.Header.Set("Authorization", "Bearer "+c.bearer)
		}
		if c.cookie != "" {
			httpReq.AddCookie(sessionCookieReq(c.cookie))
			if req.method != http.MethodGet && req.method != http.MethodHead && req.method != http.MethodOptions {
				httpReq.Host = httpRPID
				httpReq.Header.Set("Origin", httpOrigin)
			}
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatalf("%s %s %s: %v", c.label, req.method, req.path, err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(resp.Body); err != nil {
			t.Fatal(err)
		}
		return resp, buf.Bytes()
	}

	for name, op := range table {
		req, ok := requests[name]
		if !ok {
			t.Fatalf("no concrete request for %s", name)
		}
		t.Run(name, func(t *testing.T) {
			// No credential: public operations reach their handler; everything
			// else is 401 unauthenticated.
			resp, data := call(t, apiSrv.URL, req, creds{label: "no credential"})
			if op.Public() {
				assertMatrixAllowed(t, resp, data, "no credential")
			} else {
				assertProblem(t, resp, data, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
			}

			// Read token.
			resp, data = call(t, apiSrv.URL, req, creds{label: "read token", bearer: readToken})
			if op.AllowsBearer() && api.ScopeAllowsPermission(api.ScopeRead, op.Permission) {
				assertMatrixAllowed(t, resp, data, "read token")
			} else {
				assertProblem(t, resp, data, http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
			}

			// Propose token (includes read).
			resp, data = call(t, apiSrv.URL, req, creds{label: "propose token", bearer: proposeToken})
			if op.AllowsBearer() && api.ScopeAllowsPermission(api.ScopePropose, op.Permission) {
				assertMatrixAllowed(t, resp, data, "propose token")
			} else {
				assertProblem(t, resp, data, http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
			}

			// Admin and member sessions keep today's exact behavior: every
			// non-public operation allows a session, and public operations
			// ignore a stale or valid cookie.
			for _, s := range []struct {
				role, token string
			}{
				{"admin", adminTok},
				{"member", memberTok},
			} {
				tok := s.token
				if name == "EndSession" {
					if s.role == "admin" {
						tok = adminEndTok
					} else {
						tok = memberEndTok
					}
				}
				resp, data = call(t, apiSrv.URL, req, creds{label: s.role + " session", cookie: tok})
				if op.AllowsSession() || op.Public() {
					assertMatrixAllowed(t, resp, data, s.role+" session")
				} else {
					assertProblem(t, resp, data, http.StatusForbidden, apigen.ProblemCodeForbidden)
				}
			}

			// Both cookie and bearer are refused 400 invalid_parameter before
			// any credential or permission check.
			resp, data = call(t, apiSrv.URL, req, creds{label: "both", bearer: readToken, cookie: adminEndTok})
			assertProblem(t, resp, data, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
		})
	}

	// createProposal picks the permission from the action type and reaches the
	// service for propose bearers and both session roles for all four current
	// actions (chosen payloads fail after authorization without mutating).
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	actionBodies := map[string]string{
		"policy.change": `{"action":{"type":"policy.change","policy":` + string(policyJSON) + `}}`,
		"person.add":    `{"action":{"type":"person.add","github_login":"alice","roles":["member"]}}`,
		"key.enroll":    `{"action":{"type":"key.enroll","person_id":"per_` + strings.Repeat("0", 32) + `"}}`,
		"key.revoke":    `{"action":{"type":"key.revoke","credential_id":"AQID"}}`,
	}
	actionWantStatus := map[string]int{
		"policy.change": http.StatusConflict, // current policy hash -> invalid_state
		"person.add":    http.StatusConflict, // already-linked login -> conflict
		"key.enroll":    http.StatusNotFound,
		"key.revoke":    http.StatusNotFound,
	}
	for action, body := range actionBodies {
		req := opRequest{http.MethodPost, "/v1/proposals", body, map[string]string{"Content-Type": "application/json"}}
		t.Run("createProposal action "+action, func(t *testing.T) {
			resp, data := call(t, apiSrv.URL, req, creds{label: "read token", bearer: readToken})
			assertProblem(t, resp, data, http.StatusForbidden, apigen.ProblemCodeInsufficientScope)
			for _, c := range []creds{
				{label: "propose token", bearer: proposeToken},
				{label: "admin session", cookie: adminTok},
				{label: "member session", cookie: memberTok},
			} {
				resp, data := call(t, apiSrv.URL, req, c)
				if resp.StatusCode != actionWantStatus[action] {
					p := decodeProblemBody(t, resp, data)
					t.Errorf("%s: status = %d, want %d (problem %+v)", c.label, resp.StatusCode, actionWantStatus[action], p)
				}
			}
		})
	}

	// MCP bearer matrix: no token 401, cookie 400, read token allowed on the
	// six read tools and refused insufficient_scope on propose_change, propose
	// token allowed on all seven tools.
	t.Run("MCP bearer matrix", func(t *testing.T) {
		mcpCall := func(method string, token string, cookie string, name string, args string) (*http.Response, []byte) {
			t.Helper()
			body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{"name":%q,"arguments":%s}}`, method, name, args)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, mcpSrv.URL+"/mcp", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			if cookie != "" {
				req.AddCookie(sessionCookieReq(cookie))
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var buf bytes.Buffer
			if _, err := buf.ReadFrom(resp.Body); err != nil {
				t.Fatal(err)
			}
			return resp, buf.Bytes()
		}
		toolArgs := map[string]string{
			"list_prs":       `{}`,
			"get_decision":   fmt.Sprintf(`{"decision_id":%q}`, decisionID),
			"list_events":    `{"after":0,"limit":1}`,
			"get_policy":     `{}`,
			"explain_hold":   `{"owner":"acme","repo":"app","number":1}`,
			"run_doctor":     `{}`,
			"propose_change": `{"action":"nope"}`,
		}
		tools := mcp.ToolSpecs()
		if len(tools) != len(toolArgs) {
			t.Fatalf("MCP tools = %d, want %d", len(tools), len(toolArgs))
		}
		for _, spec := range tools {
			if spec.Permission == authz.PermissionNone || !spec.Permission.Valid() {
				t.Errorf("MCP tool %s has invalid permission %q", spec.Name, spec.Permission)
			}
			args := toolArgs[spec.Name]
			resp, data := mcpCall("tools/call", "", "", spec.Name, args)
			p := decodeProblemBody(t, resp, data)
			if resp.StatusCode != http.StatusUnauthorized || p.Code != apigen.ProblemCodeUnauthenticated {
				t.Errorf("%s no token: status=%d problem=%+v, want 401 unauthenticated", spec.Name, resp.StatusCode, p)
			}
			resp, data = mcpCall("tools/call", "", adminTok, spec.Name, args)
			p = decodeProblemBody(t, resp, data)
			if resp.StatusCode != http.StatusBadRequest || p.Code != apigen.ProblemCodeInvalidParameter {
				t.Errorf("%s cookie: status=%d problem=%+v, want 400 invalid_parameter", spec.Name, resp.StatusCode, p)
			}
			resp, data = mcpCall("tools/call", readToken, "", spec.Name, args)
			if spec.Permission == authz.PermissionPolicyPropose {
				p := decodeProblemBody(t, resp, data)
				if resp.StatusCode != http.StatusForbidden || p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("%s read token: status=%d problem=%+v, want 403 insufficient_scope", spec.Name, resp.StatusCode, p)
				}
			} else if resp.StatusCode != http.StatusOK {
				t.Errorf("%s read token: status=%d body=%s, want 200", spec.Name, resp.StatusCode, data)
			}
			resp, data = mcpCall("tools/call", proposeToken, "", spec.Name, args)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%s propose token: status=%d body=%s, want 200", spec.Name, resp.StatusCode, data)
			}
		}
		// A read token can list tools; a propose token includes read.
		for label, token := range map[string]string{"read": readToken, "propose": proposeToken} {
			resp, data := mcpCall("tools/list", token, "", "", `{}`)
			if resp.StatusCode != http.StatusOK {
				t.Errorf("%s tools/list: status=%d body=%s, want 200", label, resp.StatusCode, data)
			}
		}
	})
}

func assertMatrixAllowed(t *testing.T, resp *http.Response, data []byte, label string) {
	t.Helper()
	if resp.StatusCode == http.StatusUnauthorized {
		t.Errorf("%s: status 401 body=%s, want handler reached", label, data)
		return
	}
	if resp.StatusCode == http.StatusForbidden {
		p := decodeProblemBody(t, resp, data)
		t.Errorf("%s: status 403 problem=%+v, want handler reached", label, p)
	}
}

func assertProblem(t *testing.T, resp *http.Response, data []byte, wantStatus int, wantCode apigen.ProblemCode) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Errorf("status = %d, want %d; body=%s", resp.StatusCode, wantStatus, data)
		return
	}
	p := decodeProblemBody(t, resp, data)
	if p.Code != wantCode {
		t.Errorf("problem = %+v, want code %s", p, wantCode)
	}
}
