package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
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

func TestS_36_3_EveryOperationRequiresScopedBearerAndGET(t *testing.T) {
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
	revokedToken := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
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

	// One request per generated ServerInterface operation. The JSON form of
	// /events returns immediately so every operation has a plain 200 path.
	ops := map[string]struct{ path, accept string }{
		"StreamEvents": {"/v1/events", "application/json"},
		"ListPRs":      {"/v1/prs", ""},
		"GetPR":        {"/v1/prs/acme/app/1", ""},
		"GetDecision":  {"/v1/decisions/" + decisionID, ""},
	}
	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	if len(ops) != iface.NumMethod() {
		t.Fatalf("operation request table has %d entries, ServerInterface has %d methods", len(ops), iface.NumMethod())
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := ops[name]
		if !ok {
			t.Errorf("ServerInterface.%s has no request mapping", name)
			continue
		}
		t.Run(name, func(t *testing.T) {
			resp := do(http.MethodGet, op.path, "", op.accept)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("no token status = %d, want 401", resp.StatusCode)
			}
			if resp.Header.Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("WWW-Authenticate = %q", resp.Header.Get("WWW-Authenticate"))
			}
			if p := readProblemResponse(t, resp); p.Code != apigen.Unauthenticated {
				t.Errorf("no token code = %s", p.Code)
			}

			resp = do(http.MethodGet, op.path, revokedToken, op.accept)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("revoked status = %d, want 401", resp.StatusCode)
			}
			if p := readProblemResponse(t, resp); p.Code != apigen.Unauthenticated {
				t.Errorf("revoked code = %s", p.Code)
			}

			for label, token := range map[string]string{"read": readToken, "propose": proposeToken} {
				resp = do(http.MethodGet, op.path, token, op.accept)
				if resp.StatusCode != http.StatusOK {
					t.Errorf("%s status = %d, want 200", label, resp.StatusCode)
					resp.Body.Close()
					continue
				}
				if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
					t.Errorf("%s Content-Type = %q, want application/json", label, ct)
				}
				if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
					t.Errorf("%s Cache-Control = %q, want no-store", label, cc)
				}
				var body map[string]any
				if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
					t.Errorf("%s decode body: %v", label, err)
				}
				resp.Body.Close()
			}
		})
	}

	// No write method succeeds on any path with a propose token.
	paths := []string{"/v1/events", "/v1/prs", "/v1/prs/acme/app/1", "/v1/decisions/" + decisionID}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, path := range paths {
			resp := do(method, path, proposeToken, "application/json")
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s status = %d, want 405", method, path, resp.StatusCode)
				resp.Body.Close()
				continue
			}
			if allow := resp.Header.Get("Allow"); allow != http.MethodGet {
				t.Errorf("%s %s Allow = %q, want GET", method, path, allow)
			}
			if p := readProblemResponse(t, resp); p.Code != apigen.MethodNotAllowed {
				t.Errorf("%s %s code = %s", method, path, p.Code)
			}
		}
	}
}
