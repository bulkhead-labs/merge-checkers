package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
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
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_55_2_SessionReadsStartsPrivilegedRefusalAndBothCredentials(t *testing.T) {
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
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	countEvents := func() int {
		t.Helper()
		var n int
		if err := db.Pool(t).QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	token, _, _ := httpSignIn(t, ctx, srv.URL, world)
	cookie := []*http.Cookie{sessionCookieReq(token)}

	// Session reads return 200.
	for _, tc := range []struct {
		name, path, accept string
	}{
		{"streamEvents", "/v1/events", "application/json"},
		{"listPRs", "/v1/prs", ""},
		{"getPR", "/v1/prs/acme/app/1", ""},
		{"getDecision", "/v1/decisions/" + decisionID, ""},
	} {
		t.Run("session read "+tc.name, func(t *testing.T) {
			resp, data := doReq(t, ctx, srv.URL, reqOpts{
				method: http.MethodGet, path: tc.path, cookies: cookie,
				headers: map[string]string{"Accept": tc.accept},
			})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d body=%s, want 200", resp.StatusCode, data)
			}
		})
	}

	// Session endpoints work.
	resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/session", cookies: cookie})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/session status = %d body=%s", resp.StatusCode, data)
	}

	// Session writes reach handlers after CSRF: released request routes parse
	// a missing body as 400, the remaining stubs reach 501, all mutate nothing.
	beforeStubs := countEvents()
	for _, tc := range []struct {
		path   string
		status int
		code   apigen.ProblemCode
	}{
		{"/v1/release-requests", http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"/v1/proposals", http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
	} {
		resp, data := doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: tc.path, cookies: cookie,
			host:    httpRPID,
			headers: map[string]string{"Origin": httpOrigin},
		})
		if resp.StatusCode != tc.status {
			t.Fatalf("session POST %s status = %d body=%s, want %d", tc.path, resp.StatusCode, data, tc.status)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != tc.code {
			t.Errorf("session POST %s problem = %+v, want %s", tc.path, p, tc.code)
		}
	}
	// Session-only privileged writes also reach their handler after CSRF but
	// mutate nothing.
	requestID := "rrq_" + strings.Repeat("a", 32)
	proposalID := "prp_" + strings.Repeat("b", 32)
	for _, tc := range []struct {
		path   string
		status int
		code   apigen.ProblemCode
	}{
		{"/v1/enroll/invites", http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"/v1/keys/AQID/revoke", http.StatusNotFound, apigen.ProblemCodeNotFound},
		{"/v1/release-requests/" + requestID + "/approve", http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"/v1/proposals/" + proposalID + "/approve", http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
	} {
		resp, data := doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: tc.path, cookies: cookie,
			host:    httpRPID,
			headers: map[string]string{"Origin": httpOrigin},
		})
		if resp.StatusCode != tc.status {
			t.Fatalf("session POST %s status = %d body=%s, want %d", tc.path, resp.StatusCode, data, tc.status)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != tc.code {
			t.Errorf("session POST %s problem = %+v, want %s", tc.path, p, tc.code)
		}
	}
	if got := countEvents(); got != beforeStubs {
		t.Errorf("session write handler calls mutated events: %d -> %d", beforeStubs, got)
	}

	// Fresh-assertion operations are session-only in the table.
	table := api.OperationScopes()
	for _, name := range []string{"ApproveReleaseRequest", "ApproveProposal", "ConfirmAddKey"} {
		op := table[name]
		if !op.FreshAssertion || !op.SessionOnly() || op.AllowsBearer() {
			t.Errorf("%s must be session-only with fresh assertion: %+v", name, op)
		}
	}

	// Bearer tokens remain refused on session/key/enroll/approve operations
	// with 403 insufficient_scope.
	sessionOnly := map[string]struct{ method, path string }{
		"GetSession":            {http.MethodGet, "/v1/session"},
		"EndSession":            {http.MethodDelete, "/v1/session"},
		"CreateEnrollInvite":    {http.MethodPost, "/v1/enroll/invites"},
		"RevokeKey":             {http.MethodPost, "/v1/keys/AQID/revoke"},
		"BeginAddKey":           {http.MethodPost, "/v1/keys/add/begin"},
		"ConfirmAddKey":         {http.MethodPost, "/v1/keys/add/confirm"},
		"FinishAddKey":          {http.MethodPost, "/v1/keys/add/finish"},
		"BeginDeny":             {http.MethodPost, "/v1/prs/acme/app/1/deny/begin"},
		"FinishDeny":            {http.MethodPost, "/v1/prs/acme/app/1/deny/finish"},
		"BeginRejectProposal":   {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/begin"},
		"FinishRejectProposal":  {http.MethodPost, "/v1/proposals/" + proposalID + "/reject/finish"},
		"ApproveReleaseRequest": {http.MethodPost, "/v1/release-requests/" + requestID + "/approve"},
		"ApproveProposal":       {http.MethodPost, "/v1/proposals/" + proposalID + "/approve"},
	}
	for name, req := range sessionOnly {
		t.Run("bearer refused "+name, func(t *testing.T) {
			for label, tok := range map[string]string{"read": readToken, "propose": proposeToken} {
				resp, data := doReq(t, ctx, srv.URL, reqOpts{
					method: req.method, path: req.path,
					headers: map[string]string{"Authorization": "Bearer " + tok},
				})
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("%s bearer status = %d body=%s, want 403", label, resp.StatusCode, data)
				}
				if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
					t.Errorf("%s bearer problem = %+v", label, p)
				}
			}
		})
	}

	// Both cookie and bearer are 400 invalid_parameter on every operation.
	t.Run("both credentials rejected everywhere", func(t *testing.T) {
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
		if len(requests) != len(table) {
			t.Fatalf("requests = %d, table = %d", len(requests), len(table))
		}
		for name, req := range requests {
			t.Run(name, func(t *testing.T) {
				resp, data := doReq(t, ctx, srv.URL, reqOpts{
					method: req.method, path: req.path,
					cookies: cookie,
					headers: map[string]string{
						"Authorization": "Bearer " + readToken,
						"Accept":        "application/json",
					},
				})
				if resp.StatusCode != http.StatusBadRequest {
					t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, data)
				}
				if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
					t.Errorf("problem = %+v", p)
				}
			})
		}
	})

	// Public operations ignore a stale session cookie so sign-in is never
	// blocked by one.
	t.Run("public operations ignore stale session cookie", func(t *testing.T) {
		stale, _, err := api.GenerateSessionToken()
		if err != nil {
			t.Fatal(err)
		}
		staleCookie := []*http.Cookie{sessionCookieReq(stale)}
		resp, data := doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: "/v1/auth/sign-in/begin", cookies: staleCookie,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("begin with stale cookie status = %d body=%s, want 200", resp.StatusCode, data)
		}
		var begin apigen.SignInBeginResponse
		if err := json.Unmarshal(data, &begin); err != nil {
			t.Fatal(err)
		}
		body := finishSignInBody(t, world.auth, world.rpID, world.origin, begin, webauthntest.Mutate{})
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		resp, data = doReq(t, ctx, srv.URL, reqOpts{
			method:  http.MethodPost,
			path:    "/v1/auth/sign-in/finish",
			body:    raw,
			headers: map[string]string{"Content-Type": "application/json", "Cookie": api.SessionCookieName + "=" + stale},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("finish with stale cookie status = %d body=%s, want 200", resp.StatusCode, data)
		}
	})
}

func TestS_55_2_CSRFAndBearerWrites(t *testing.T) {
	admin, app, ctx := testDB(t)
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	countEvents := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	token, _, _ := httpSignIn(t, ctx, srv.URL, world)
	cookie := []*http.Cookie{sessionCookieReq(token)}
	before := countEvents()

	type csrfCase struct {
		name     string
		origin   []string
		fetch    string
		host     string
		method   string
		path     string
		wantCode int
	}
	failCases := []csrfCase{
		{name: "missing origin delete", method: http.MethodDelete, path: "/v1/session"},
		{name: "missing origin stub", method: http.MethodPost, path: "/v1/enroll/invites"},
		{name: "multi origin", origin: []string{httpOrigin, httpOrigin}, method: http.MethodDelete, path: "/v1/session"},
		{name: "wrong origin host", origin: []string{"https://evil.example.com"}, host: httpRPID, method: http.MethodDelete, path: "/v1/session"},
		{name: "host only origin", origin: []string{httpRPID}, host: httpRPID, method: http.MethodDelete, path: "/v1/session"},
		{name: "different scheme origin", origin: []string{"http://gate.example.com"}, host: httpRPID, method: http.MethodDelete, path: "/v1/session"},
		{name: "cross site matching origin", origin: []string{httpOrigin}, fetch: "cross-site", host: httpRPID, method: http.MethodDelete, path: "/v1/session"},
		{name: "cross site stub matching origin", origin: []string{httpOrigin}, fetch: "cross-site", host: httpRPID, method: http.MethodPost, path: "/v1/enroll/invites"},
		{name: "same origin header wrong origin", origin: []string{"https://evil.example.com"}, fetch: "same-origin", host: httpRPID, method: http.MethodDelete, path: "/v1/session"},
		{name: "same origin header wrong stub origin", origin: []string{"https://evil.example.com"}, fetch: "same-origin", host: httpRPID, method: http.MethodPost, path: "/v1/enroll/invites"},
	}
	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(ctx, tc.method, srv.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			req.AddCookie(sessionCookieReq(token))
			for _, o := range tc.origin {
				req.Header.Add("Origin", o)
			}
			if tc.fetch != "" {
				req.Header.Set("Sec-Fetch-Site", tc.fetch)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("%s %s: %v", tc.method, tc.path, err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d body=%s, want 403", resp.StatusCode, body)
			}
			if p := decodeProblemBody(t, resp, body); p.Code != apigen.ProblemCodeForbidden || p.Status != 403 {
				t.Errorf("problem = %+v, want 403 forbidden", p)
			}
		})
	}
	if got := countEvents(); got != before {
		t.Errorf("CSRF refusals mutated events: %d -> %d", before, got)
	}

	// Exact gate Origin passes the CSRF gate: a session write without a body
	// reaches 400 invalid_parameter (and mutates nothing), and DELETE
	// /v1/session signs out with 204.
	resp, data := doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/invites", cookies: cookie,
		host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("exact origin session write status = %d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("exact origin session write problem = %+v", p)
	}
	if got := countEvents(); got != before {
		t.Errorf("session write mutated events: %d -> %d", before, got)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodDelete, path: "/v1/session", cookies: cookie,
		host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("exact origin DELETE session status = %d body=%s, want 204", resp.StatusCode, data)
	}
	if got := countEvents(); got != before+1 {
		t.Errorf("sign-out events = %d, want %d", got, before+1)
	}

	// Bearer writes need no Origin header.
	for _, tc := range []struct {
		name, path, token string
		wantStatus        int
		wantCode          apigen.ProblemCode
	}{
		{"propose createReleaseRequest", "/v1/release-requests", proposeToken, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"propose createProposal", "/v1/proposals", proposeToken, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"read cannot start release", "/v1/release-requests", readToken, http.StatusForbidden, apigen.ProblemCodeInsufficientScope},
	} {
		t.Run("bearer write "+tc.name, func(t *testing.T) {
			resp, data := doReq(t, ctx, srv.URL, reqOpts{
				method: http.MethodPost, path: tc.path,
				headers: map[string]string{"Authorization": "Bearer " + tc.token},
			})
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, data, tc.wantStatus)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != tc.wantCode {
				t.Errorf("problem = %+v, want %s", p, tc.wantCode)
			}
		})
	}
}

func TestS_55_2_SessionSSERevalidationEndsStream(t *testing.T) {
	admin, app, ctx := testDB(t)
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})

	openSessionStream := func(t *testing.T, token string) *http.Response {
		t.Helper()
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		t.Cleanup(cancel)
		req, err := http.NewRequestWithContext(sctx, http.MethodGet, srv.URL+"/v1/events", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/event-stream")
		req.AddCookie(sessionCookieReq(token))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("open session stream: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			t.Fatalf("session stream status = %d, want 200", resp.StatusCode)
		}
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	waitUnauthenticated := func(t *testing.T, resp *http.Response) {
		t.Helper()
		p := readUntilError(t, bufio.NewReader(resp.Body))
		if p.Code != apigen.ProblemCodeUnauthenticated || p.Status != http.StatusUnauthorized {
			t.Errorf("terminal stream error = %+v, want 401 unauthenticated", p)
		}
	}

	t.Run("sign out ends stream", func(t *testing.T) {
		token, _, _ := httpSignIn(t, ctx, srv.URL, world)
		stream := openSessionStream(t, token)
		resp, data := doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodDelete, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token)},
			host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
		})
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("DELETE session status = %d body=%s", resp.StatusCode, data)
		}
		waitUnauthenticated(t, stream)
	})

	t.Run("expiry ends stream", func(t *testing.T) {
		token, _, _ := httpSignIn(t, ctx, srv.URL, world)
		stream := openSessionStream(t, token)
		clock.Advance(api.DefaultSessionTTL + time.Second)
		waitUnauthenticated(t, stream)
	})

	t.Run("credential revocation ends stream", func(t *testing.T) {
		// Fresh DB world so revocation does not affect other subtests.
		db2 := pgtest.NewDB(t)
		app2 := db2.PoolAs(t, store.RoleApp)
		ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel2()
		world2 := seedHTTPKeyWorld(t, ctx2, app2, "acme", httpWorldOpts{CounterStep: 1})
		srv2 := apitest.NewServer(t, app2, httpapi.Options{
			PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
		})
		token, _, _ := httpSignIn(t, ctx2, srv2.URL, world2)
		sctx, cancel := context.WithTimeout(ctx2, 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(sctx, http.MethodGet, srv2.URL+"/v1/events", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/event-stream")
		req.AddCookie(sessionCookieReq(token))
		stream, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		defer stream.Body.Close()
		if stream.StatusCode != http.StatusOK {
			t.Fatalf("stream status = %d", stream.StatusCode)
		}
		revokeHTTPCredential(t, ctx2, app2, "acme", world2.credentialID)
		waitUnauthenticated(t, stream)
		_ = admin
	})
}
