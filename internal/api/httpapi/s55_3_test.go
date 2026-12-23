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

func TestS_55_3_ErrorResponsesAreProblemJSON(t *testing.T) {
	_, app, ctx := testDB(t)
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	srv := apitest.NewServer(t, app, httpapi.Options{Now: clock.Now})

	// No relying party configured yet: beginSignIn fails closed 500 internal.
	resp, data := doReq(t, ctx, srv.URL, reqOpts{method: http.MethodPost, path: "/v1/auth/sign-in/begin"})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("begin without RP status = %d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInternal || p.Status != 500 {
		t.Errorf("begin without RP problem = %+v", p)
	}

	// Missing session on getSession is 401 unauthenticated problem+json.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{method: http.MethodGet, path: "/v1/session"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("getSession without session status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("getSession 401 WWW-Authenticate = %q", got)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated || p.Status != 401 {
		t.Errorf("getSession 401 problem = %+v", p)
	}

	// Malformed finish body is 400 invalid_parameter.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/auth/sign-in/finish", body: []byte("{"),
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed finish status = %d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("malformed finish problem = %+v", p)
	}

	// Well-formed assertion with an unknown challenge is 401 unauthenticated.
	unknownBody, err := json.Marshal(apigen.SignInFinishRequest{Assertion: apigen.WebAuthnAssertion{
		CredentialId: "AQID", AuthenticatorData: "AQID", ClientDataJson: "AQID", Signature: "AQID",
	}})
	if err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/auth/sign-in/finish", body: unknownBody,
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown challenge status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("unknown challenge problem = %+v", p)
	}

	// Seed a relying party and credential for the session errors.
	world := seedHTTPKeyWorld(t, ctx, app, "acme", httpWorldOpts{GitHubLogin: "alice", GitHubID: 42})
	token, _, _ := httpSignIn(t, ctx, srv.URL, world)
	readToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)

	// Bearer on session-only getSession is 403 insufficient_scope.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/session",
		headers: map[string]string{"Authorization": "Bearer " + readToken},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer getSession status = %d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("bearer getSession problem = %+v", p)
	}

	// Session write without exact Origin is 403 forbidden.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodDelete, path: "/v1/session", cookies: []*http.Cookie{sessionCookieReq(token)},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF delete status = %d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
		t.Errorf("CSRF delete problem = %+v", p)
	}

	// Session write with exact Origin and no body is 400 invalid_parameter.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/invites", cookies: []*http.Cookie{sessionCookieReq(token)},
		host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("session write status = %d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("session write problem = %+v", p)
	}

	// Unknown path with a session is 404 not_found problem+json.
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/not-an-operation", cookies: []*http.Cookie{sessionCookieReq(token)},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status = %d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("unknown path problem = %+v", p)
	}
}
