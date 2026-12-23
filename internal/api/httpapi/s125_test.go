package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_125_1_HTTPGetPolicyAccessErrorsAndNoStore(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	policy, policyHash := seedHTTPPolicy(t, ctx, app, "acme")
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{
		GitHubLogin: "alice", GitHubID: 42, CounterStep: 1, UsableAfter: 4102444800,
	})
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	revokedToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	otherToken := issueToken(t, ctx, app, "other", api.ScopeRead, time.Hour)
	sessionToken, _, _ := httpSignIn(t, ctx, srv.URL, world)
	cookie := sessionCookieReq(sessionToken)

	for _, tc := range []struct {
		name string
		opts reqOpts
	}{
		{"read bearer", reqOpts{method: http.MethodGet, path: "/v1/policy", headers: map[string]string{"Authorization": "Bearer " + readToken}}},
		{"propose bearer", reqOpts{method: http.MethodGet, path: "/v1/policy", headers: map[string]string{"Authorization": "Bearer " + proposeToken}}},
		{"session", reqOpts{method: http.MethodGet, path: "/v1/policy", cookies: []*http.Cookie{cookie}}},
		// GET is a safe method: a session GET needs no Origin header and ignores it.
		{"session with origin", reqOpts{method: http.MethodGet, path: "/v1/policy", cookies: []*http.Cookie{cookie}, headers: map[string]string{"Origin": "https://evil.example"}}},
	} {
		resp, data := doReq(t, ctx, srv.URL, tc.opts)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d body=%s, want 200", tc.name, resp.StatusCode, data)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s Content-Type = %q", tc.name, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q, want no-store", tc.name, cc)
		}
		var view apigen.PolicyView
		if err := json.Unmarshal(data, &view); err != nil {
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		if view.PolicyHash != policyHash || view.PolicySeq != 1 {
			t.Errorf("%s hash/seq = %q/%d, want %q/1", tc.name, view.PolicyHash, view.PolicySeq, policyHash)
		}
		if len(view.Policy.Checks) != len(policy.Checks) || view.Policy.Checks[0].Id != policy.Checks[0].ID ||
			view.Policy.Release.Required != policy.Release.Required ||
			view.Policy.Release.Aaguids != nil {
			t.Errorf("%s policy = %+v", tc.name, view.Policy)
		}
		if !strings.Contains(string(data), `"aaguids":null`) {
			t.Errorf("%s JSON missing nullable aaguids: %s", tc.name, data)
		}
	}

	// Missing, revoked and both credentials.
	resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/policy"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no credential status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no credential problem = %+v", p)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("no credential WWW-Authenticate = %q, want Bearer", got)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/policy", headers: map[string]string{"Authorization": "Bearer " + revokedToken}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("revoked token problem = %+v", p)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/policy",
		cookies: []*http.Cookie{cookie}, headers: map[string]string{"Authorization": "Bearer " + readToken},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("both credentials status = %d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("both credentials problem = %+v", p)
	}

	// Missing policy is 404 not_found, with no-store.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/policy", headers: map[string]string{"Authorization": "Bearer " + otherToken}})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other org status = %d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("other org problem = %+v", p)
	}

	// Method and CSRF rules: /policy only allows GET. A bearer PATCH is 405
	// with Allow: GET; a session POST without Origin is refused 403 forbidden
	// by the CSRF/Origin gate before routing, and with the exact Origin reaches
	// the 405 fallback.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodPatch, path: "/v1/policy", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH status = %d body=%s, want 405", resp.StatusCode, data)
	}
	if got := resp.Header.Get("Allow"); got != http.MethodGet {
		t.Errorf("PATCH Allow = %q, want GET", got)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeMethodNotAllowed {
		t.Errorf("PATCH problem = %+v", p)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/policy",
		cookies: []*http.Cookie{cookie}, host: httpRPID,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("session POST without Origin status = %d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
		t.Errorf("session POST without Origin problem = %+v", p)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/policy",
		cookies: []*http.Cookie{cookie}, host: httpRPID,
		headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("session POST with Origin status = %d body=%s, want 405", resp.StatusCode, data)
	}
	if got := resp.Header.Get("Allow"); got != http.MethodGet {
		t.Errorf("session POST Allow = %q, want GET", got)
	}

	// Tampered policy row fails closed with 500 chain_invalid and no-store.
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id='acme' AND type='policy.version' ORDER BY seq DESC LIMIT 1`).Scan(&body); err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), body...)
	tampered[0] = ' '
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body=$1 WHERE org_id='acme' AND type='policy.version'`, tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/policy", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered status = %d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered problem = %+v", p)
	}
}
