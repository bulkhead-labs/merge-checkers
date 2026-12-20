package api_test

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_36_3_EveryServiceMethodChecksPrincipalAndScope(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	decisionID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 1, Head: "0123456789abcdef0123456789abcdef01234567",
		Policy: policy, PolicyHash: policyHash, Outcome: engine.OutcomeHeld,
		VerdictKind: engine.VerdictDeny, Settle: true,
	})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	revokedToken, err := apitest.IssueToken(ctx, app, "acme", api.ScopeRead, "revoked", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	revokedP, err := api.NewAuthenticator(app).Authenticate(ctx, revokedToken)
	if err != nil {
		t.Fatal(err)
	}
	if err := apitest.RevokeToken(ctx, app, "acme", revokedToken); err != nil {
		t.Fatal(err)
	}

	svc := api.NewService(app)
	entries := map[string]struct {
		call func(context.Context, api.Principal) error
	}{
		"CheckScope": {
			call: func(ctx context.Context, p api.Principal) error {
				return svc.CheckScope(ctx, p, api.ScopeRead)
			},
		},
		"ListEvents": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListEvents(ctx, p, 0, 100)
				return err
			},
		},
		"ListPRs": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50})
				return err
			},
		},
		"GetPR": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
				return err
			},
		},
		"GetDecision": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetDecision(ctx, p, decisionID)
				return err
			},
		},
	}

	rt := reflect.TypeOf(svc)
	if rt.NumMethod() != len(entries) {
		t.Errorf("Service has %d exported methods, serviceScopes has %d", rt.NumMethod(), len(entries))
	}
	for i := 0; i < rt.NumMethod(); i++ {
		name := rt.Method(i).Name
		entry, ok := entries[name]
		if !ok {
			t.Errorf("Service.%s has no serviceScopes entry", name)
			continue
		}
		if err := entry.call(ctx, api.Principal{}); !errors.Is(err, api.ErrUnauthenticated) {
			t.Errorf("%s zero principal = %v, want ErrUnauthenticated", name, err)
		}
		if err := entry.call(ctx, revokedP); !errors.Is(err, api.ErrUnauthenticated) {
			t.Errorf("%s revoked principal = %v, want ErrUnauthenticated", name, err)
		}
		if err := entry.call(ctx, readP); err != nil {
			t.Errorf("%s read principal = %v, want nil", name, err)
		}
		if err := entry.call(ctx, proposeP); err != nil {
			t.Errorf("%s propose principal = %v, want nil", name, err)
		}
	}
	if len(entries) != rt.NumMethod() {
		t.Errorf("serviceScopes has entries for unknown methods")
	}
}

func TestS_36_3_StaticReadOnlySurface(t *testing.T) {
	// Only read and propose exist; any other scope is refused everywhere.
	if api.Scope("admin").Valid() {
		t.Error("Scope(admin).Valid = true")
	}
	if _, err := api.ParseScope("write"); err == nil {
		t.Error("ParseScope accepted write")
	}
	for _, s := range []api.Scope{api.ScopeRead, api.ScopePropose} {
		if s.Allows(api.Scope("admin")) || s.Allows(api.Scope("write")) || s.Allows(api.Scope("release")) {
			t.Errorf("scope %q allows an undefined scope", s)
		}
	}
	if api.Scope("admin").Allows(api.ScopeRead) || api.Scope("admin").Allows(api.ScopePropose) {
		t.Error("undefined scope allows read/propose")
	}
	if api.ScopeRead.Allows(api.ScopePropose) {
		t.Error("read allows propose")
	}

	forbidden := regexp.MustCompile(`(?i)(release|approve|enroll|setting|key|token)`)
	rt := reflect.TypeOf(&api.Service{})
	for i := 0; i < rt.NumMethod(); i++ {
		if forbidden.MatchString(rt.Method(i).Name) {
			t.Errorf("Service method %s matches a forbidden write/token name", rt.Method(i).Name)
		}
	}
	doc := loadSpec(t)
	opCount := 0
	for path, item := range doc.Paths {
		for method, op := range item {
			if method != "get" && method != "post" && method != "put" && method != "patch" && method != "delete" {
				continue
			}
			opCount++
			if method != "get" {
				t.Errorf("operation %s %s method = %s, want get only", op.OperationID, path, method)
			}
			if forbidden.MatchString(op.OperationID) || forbidden.MatchString(path) {
				t.Errorf("forbidden operation %s %s", op.OperationID, path)
			}
		}
	}
	if opCount == 0 {
		t.Fatal("no operations")
	}
	// The scope table matches the generated ServerInterface and every entry
	// requires read.
	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if len(table) != iface.NumMethod() {
		t.Errorf("scope table has %d entries, ServerInterface has %d methods", len(table), iface.NumMethod())
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		op, ok := table[name]
		if !ok {
			t.Errorf("ServerInterface.%s has no scope entry", name)
			continue
		}
		if op.Scope != api.ScopeRead || op.Method != "GET" {
			t.Errorf("%s scope/method = %s/%s, want read/GET", name, op.Scope, op.Method)
		}
	}
}

func TestS_36_3_RequiredScopeMatchesTemplates(t *testing.T) {
	decisionID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		method, path string
		wantOK       bool
	}{
		{"GET", "/v1/events", true},
		{"GET", "/v1/prs", true},
		{"GET", "/v1/prs/acme/app/12", true},
		{"GET", "/v1/prs/acme/app", false},
		{"GET", "/v1/prs//app/12", false},
		{"GET", "/v1/prs/acme/app/12/extra", false},
		{"GET", "/v1/decisions/" + decisionID, true},
		{"GET", "/v1/decisions/", false},
		{"GET", "/v1/decisions/a/b", false},
		{"POST", "/v1/events", false},
		{"POST", "/v1/prs", false},
		{"DELETE", "/v1/prs/acme/app/12", false},
		{"POST", "/v1/decisions/" + decisionID, false},
		{"GET", "/v1/nope", false},
	}
	for _, tc := range cases {
		got, ok := api.RequiredScope(tc.method, tc.path)
		if ok != tc.wantOK {
			t.Errorf("RequiredScope(%s %s) ok = %v, want %v", tc.method, tc.path, ok, tc.wantOK)
			continue
		}
		if ok && got != api.ScopeRead {
			t.Errorf("RequiredScope(%s %s) scope = %q, want read", tc.method, tc.path, got)
		}
	}
}
