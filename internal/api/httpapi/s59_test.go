package httpapi_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
)

func TestS_59_1_HTTPListKeysAndRemainingStubs(t *testing.T) {
	admin, app, ctx := testDB(t)
	seedHTTPPolicy(t, ctx, app, "acme")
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

	// Bearer read, bearer propose and browser session all reach listKeys.
	sessionToken, _, _ := httpSignIn(t, ctx, srv.URL, world)
	other := seedHTTPKeyWorld(t, ctx, app, "other", httpWorldOpts{
		GitHubLogin: "bob", GitHubID: 57, UsableAfter: 4102444800,
	})
	otherToken := issueToken(t, ctx, app, "other", api.ScopeRead, time.Hour)
	for _, tc := range []struct {
		name   string
		opts   reqOpts
		status int
	}{
		{"read bearer", reqOpts{method: http.MethodGet, path: "/v1/keys", headers: map[string]string{"Authorization": "Bearer " + readToken}}, http.StatusOK},
		{"propose bearer", reqOpts{method: http.MethodGet, path: "/v1/keys", headers: map[string]string{"Authorization": "Bearer " + proposeToken}}, http.StatusOK},
		{"session", reqOpts{method: http.MethodGet, path: "/v1/keys", cookies: []*http.Cookie{sessionCookieReq(sessionToken)}}, http.StatusOK},
	} {
		resp, data := doReq(t, ctx, srv.URL, tc.opts)
		if resp.StatusCode != tc.status {
			t.Fatalf("%s status = %d body=%s, want %d", tc.name, resp.StatusCode, data, tc.status)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("%s Content-Type = %q", tc.name, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("%s Cache-Control = %q", tc.name, cc)
		}
		var list apigen.KeyList
		if err := json.Unmarshal(data, &list); err != nil {
			t.Fatalf("%s decode: %v", tc.name, err)
		}
		if len(list.Items) != 1 {
			t.Fatalf("%s items = %d, want 1", tc.name, len(list.Items))
		}
		item := list.Items[0]
		if item.CredentialId != world.credentialID || item.Person.PersonId != world.personID ||
			item.Person.GithubLogin != "alice" || item.Algorithm != apigen.ES256 ||
			item.Status != apigen.Active || item.RevokedAt != nil || item.SignCount != 1 ||
			!item.UsableAfter.Equal(time.Unix(4102444800, 0).UTC()) {
			t.Errorf("%s item = %+v", tc.name, item)
		}
	}

	// Missing, revoked and cross-org credentials behave per the contract.
	resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/keys"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no credential status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no credential problem = %+v", p)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/keys", headers: map[string]string{"Authorization": "Bearer " + revokedToken}})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d body=%s, want 401", resp.StatusCode, data)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/keys", headers: map[string]string{"Authorization": "Bearer " + otherToken}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("other org status = %d body=%s", resp.StatusCode, data)
	}
	var otherList apigen.KeyList
	if err := json.Unmarshal(data, &otherList); err != nil {
		t.Fatal(err)
	}
	if len(otherList.Items) != 1 || otherList.Items[0].CredentialId != other.credentialID ||
		otherList.Items[0].Person.GithubLogin != "bob" {
		t.Errorf("other org keys = %+v", otherList)
	}

	// Former key/enrollment stubs are backed: after the session/Origin gate
	// they validate their input (missing invite body is 400, unknown revoke
	// credential is 404) and mutate nothing.
	for _, tc := range []struct {
		path   string
		status int
		code   apigen.ProblemCode
	}{
		{"/v1/enroll/invites", http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		{"/v1/keys/AQID/revoke", http.StatusNotFound, apigen.ProblemCodeNotFound},
	} {
		resp, data := doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: tc.path, cookies: []*http.Cookie{sessionCookieReq(sessionToken)},
			host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
		})
		if resp.StatusCode != tc.status {
			t.Fatalf("%s status = %d body=%s, want %d", tc.path, resp.StatusCode, data, tc.status)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != tc.code {
			t.Errorf("%s problem = %+v, want %s", tc.path, p, tc.code)
		}
	}

	// A tampered credential projection fails closed with 500 chain_invalid.
	if _, err := admin.Exec(ctx, `UPDATE public.credentials SET aaguid = repeat('f', 32) WHERE org_id = 'acme' AND credential_id = $1`, world.credentialID); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/keys", headers: map[string]string{"Authorization": "Bearer " + readToken}})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered status = %d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered problem = %+v", p)
	}
}
