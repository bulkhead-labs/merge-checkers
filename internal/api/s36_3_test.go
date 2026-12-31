package api_test

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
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
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42})
	clock := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	signIn := api.NewSignInService(app, api.SignInOptions{Now: func() time.Time { return clock }})
	res := beginAndSignIn(t, ctx, app, signIn, world)
	sessionP, err := api.NewAuthenticatorWithClock(app, func() time.Time { return clock }).AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatalf("AuthenticateSession: %v", err)
	}

	freshSessionP := func() api.Principal {
		t.Helper()
		res := beginAndSignIn(t, ctx, app, signIn, world)
		p, err := api.NewAuthenticatorWithClock(app, func() time.Time { return clock }).AuthenticateSession(ctx, res.Token)
		if err != nil {
			t.Fatalf("AuthenticateSession fresh: %v", err)
		}
		return p
	}

	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatalf("pgblob.New: %v", err)
	}
	doctorClient, doctorTokens := newTestDoctorDeps(t)
	svc := api.NewServiceWithOptions(app, api.Options{
		Blobs: blobStore, DoctorClient: doctorClient, DoctorTokens: doctorTokens,
		Enroll: enroll.NewService(app, enroll.Options{}),
	})
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 2,
	})
	releaseReq, _, err := svc.CreateReleaseRequest(ctx, proposeP, decisionID, "")
	if err != nil {
		t.Fatalf("CreateReleaseRequest seed: %v", err)
	}
	requestID := releaseReq.ReleaseRequestId
	prop, _, err := svc.CreateProposal(ctx, proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: world.personID}, "")
	if err != nil {
		t.Fatalf("CreateProposal seed: %v", err)
	}
	proposalID := prop.ProposalId
	policyChange := s195ClonePolicy(t, policy)
	policyChange.Release.AllowInitiators = !policyChange.Release.AllowInitiators
	policyProp, _, err := svc.CreateProposal(ctx, proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &policyChange}, "")
	if err != nil {
		t.Fatalf("CreateProposal policy.change seed: %v", err)
	}
	policyProposalID := policyProp.ProposalId
	entries := map[string]struct {
		call        func(context.Context, api.Principal) error
		sessionOnly bool
		proposeOnly bool
		sessionErr  error
	}{
		"RequirePermission": {
			call: func(ctx context.Context, p api.Principal) error {
				return svc.RequirePermission(ctx, p, authz.PermissionGateRead)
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
		"GetPRContent": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetPRContent(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 2})
				return err
			},
		},
		"GetDecision": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetDecision(ctx, p, decisionID)
				return err
			},
		},
		"GetPolicy": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetPolicy(ctx, p)
				return err
			},
		},
		"ExplainHold": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ExplainHold(ctx, p, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1})
				return err
			},
		},
		"RunDoctor": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.RunDoctor(ctx, p, api.RunDoctorParams{})
				return err
			},
		},
		"GetSession": {
			sessionOnly: true,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetSession(ctx, p)
				return err
			},
		},
		"EndSession": {
			sessionOnly: true,
			call: func(ctx context.Context, p api.Principal) error {
				return svc.EndSession(ctx, p)
			},
		},
		"ListKeys": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListKeys(ctx, p)
				return err
			},
		},
		"ListPeople": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListPeople(ctx, p)
				return err
			},
		},
		"CreateReleaseRequest": {
			proposeOnly: true,
			call: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.CreateReleaseRequest(ctx, p, decisionID, "")
				return err
			},
		},
		"GetReleaseRequest": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetReleaseRequest(ctx, p, requestID)
				return err
			},
		},
		"ApproveReleaseRequest": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ApproveReleaseRequest(ctx, p, requestID, facts.ReleaseAssertion{}, "")
				return err
			},
		},
		"CreateProposal": {
			proposeOnly: true,
			call: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.CreateProposal(ctx, p, proposals.ActionRequest{Type: "key.enroll", PersonID: world.personID}, "")
				return err
			},
		},
		"ListProposals": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListProposals(ctx, p, api.ListProposalsParams{Limit: 50})
				return err
			},
		},
		"GetProposal": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetProposal(ctx, p, proposalID)
				return err
			},
		},
		"GetProposalPolicy": {
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetProposalPolicy(ctx, p, policyProposalID)
				return err
			},
		},
		"ApproveProposal": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ApproveProposal(ctx, p, proposalID, facts.ReleaseAssertion{}, "")
				return err
			},
		},
		"CreateEnrollInvite": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidState,
			call: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.CreateEnrollInvite(ctx, p, proposalID, "")
				return err
			},
		},
		"RevokeKey": {
			sessionOnly: true,
			sessionErr:  api.ErrNotFound,
			call: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.RevokeKey(ctx, p, "AQID", "")
				return err
			},
		},
		"BeginAddKey": {
			sessionOnly: true,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.BeginAddKey(ctx, p, "")
				return err
			},
		},
		"ConfirmAddKey": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ConfirmAddKey(ctx, p, facts.ReleaseAssertion{}, "")
				return err
			},
		},
		"BeginDeny": {
			sessionOnly: true,
			sessionErr:  api.ErrForbidden, // not on the release list
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.BeginDeny(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}, "not safe")
				return err
			},
		},
		"FinishDeny": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.FinishDeny(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}, facts.ReleaseAssertion{})
				return err
			},
		},
		"BeginRejectProposal": {
			sessionOnly: true,
			sessionErr:  api.ErrNotFound,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.BeginRejectProposal(ctx, p, "prp_"+strings.Repeat("0", 32))
				return err
			},
		},
		"FinishRejectProposal": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.FinishRejectProposal(ctx, p, "prp_"+strings.Repeat("0", 32), facts.ReleaseAssertion{})
				return err
			},
		},
		"FinishAddKey": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidState,
			call: func(ctx context.Context, p api.Principal) error {
				_, err := svc.FinishAddKey(ctx, p, enroll.RegisterInput{}, "")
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
		if entry.sessionOnly {
			for label, p := range map[string]api.Principal{
				"revoked": revokedP, "read": readP, "propose": proposeP,
			} {
				if err := entry.call(ctx, p); !errors.Is(err, api.ErrInsufficientScope) {
					t.Errorf("%s %s bearer principal = %v, want ErrInsufficientScope", name, label, err)
				}
			}
			sp := sessionP
			if name == "EndSession" {
				sp = freshSessionP()
			}
			if err := entry.call(ctx, sp); (entry.sessionErr == nil && err != nil) || (entry.sessionErr != nil && !errors.Is(err, entry.sessionErr)) {
				t.Errorf("%s session principal = %v, want %v", name, err, entry.sessionErr)
			}
			continue
		}
		wantRevoked := api.ErrUnauthenticated
		if entry.proposeOnly {
			wantRevoked = api.ErrInsufficientScope
		}
		if err := entry.call(ctx, revokedP); !errors.Is(err, wantRevoked) {
			t.Errorf("%s revoked principal = %v, want %v", name, err, wantRevoked)
		}
		if entry.proposeOnly {
			if err := entry.call(ctx, readP); !errors.Is(err, api.ErrInsufficientScope) {
				t.Errorf("%s read principal = %v, want ErrInsufficientScope", name, err)
			}
		} else if err := entry.call(ctx, readP); err != nil {
			t.Errorf("%s read principal = %v, want nil", name, err)
		}
		if err := entry.call(ctx, proposeP); err != nil {
			t.Errorf("%s propose principal = %v, want nil", name, err)
		}
		if err := entry.call(ctx, sessionP); err != nil {
			t.Errorf("%s session principal = %v, want nil", name, err)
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

	forbidden := regexp.MustCompile(`(?i)(token|setting)`)
	rt := reflect.TypeOf(&api.Service{})
	if rt.NumMethod() != 30 {
		t.Errorf("Service has %d exported methods, want reads/sessions/keys/policy plus release requests, proposals, enrollment invites, adding a key, denying a PR, rejecting a proposal, explain_hold and run_doctor", rt.NumMethod())
	}
	for i := 0; i < rt.NumMethod(); i++ {
		if forbidden.MatchString(rt.Method(i).Name) {
			t.Errorf("Service method %s matches a forbidden write/token name", rt.Method(i).Name)
		}
	}

	// The credential table matches the generated ServerInterface. Bearer
	// tokens reach only read operations and the two propose starts; no
	// approve, revoke, enroll or session operation accepts bearer.
	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if len(table) != iface.NumMethod() {
		t.Errorf("credential table has %d entries, ServerInterface has %d methods", len(table), iface.NumMethod())
	}
	wantBearer := map[string]api.Scope{
		"StreamEvents":         api.ScopeRead,
		"ListPRs":              api.ScopeRead,
		"GetPR":                api.ScopeRead,
		"GetPRContent":         api.ScopeRead,
		"GetDecision":          api.ScopeRead,
		"GetPolicy":            api.ScopeRead,
		"ExplainHold":          api.ScopeRead,
		"RunDoctor":            api.ScopeRead,
		"ListKeys":             api.ScopeRead,
		"ListPeople":           api.ScopeRead,
		"GetReleaseRequest":    api.ScopeRead,
		"ListProposals":        api.ScopeRead,
		"GetProposal":          api.ScopeRead,
		"GetProposalPolicy":    api.ScopeRead,
		"CreateReleaseRequest": api.ScopePropose,
		"CreateProposal":       api.ScopePropose,
	}
	gotBearer := map[string]api.Scope{}
	for name, op := range table {
		if op.AllowsBearer() {
			gotBearer[name] = op.BearerScope
		}
		if op.FreshAssertion && (!op.Session || op.AllowsBearer()) {
			t.Errorf("%s with fresh assertion must be session-only, got %+v", name, op)
		}
	}
	if len(gotBearer) != len(wantBearer) {
		t.Errorf("bearer operations = %v, want %v", gotBearer, wantBearer)
	}
	for name, want := range wantBearer {
		if got, ok := gotBearer[name]; !ok || got != want {
			t.Errorf("bearer operation %s = %q (present %v), want %q", name, got, ok, want)
		}
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		if _, ok := table[name]; !ok {
			t.Errorf("ServerInterface.%s has no credential entry", name)
		}
	}
}

func TestS_36_3_RequiredScopeMatchesTemplates(t *testing.T) {
	decisionID := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	proposalID := "prp_" + strings.Repeat("a", 32)
	requestID := "rrq_" + strings.Repeat("b", 32)
	cases := []struct {
		method, path string
		wantScope    api.Scope
		wantOK       bool
	}{
		{"GET", "/v1/events", api.ScopeRead, true},
		{"GET", "/v1/prs", api.ScopeRead, true},
		{"GET", "/v1/prs/acme/app/12", api.ScopeRead, true},
		{"GET", "/v1/prs/acme/app/12/content", api.ScopeRead, true},
		{"GET", "/v1/prs/acme/app/12/content/extra", "", false},
		{"GET", "/v1/prs/acme/app", "", false},
		{"GET", "/v1/prs//app/12", "", false},
		{"GET", "/v1/prs/acme/app/12/extra", "", false},
		{"GET", "/v1/decisions/" + decisionID, api.ScopeRead, true},
		{"GET", "/v1/policy", api.ScopeRead, true},
		{"POST", "/v1/policy", "", false},
		{"GET", "/v1/decisions/", "", false},
		{"GET", "/v1/decisions/a/b", "", false},
		{"GET", "/v1/keys", api.ScopeRead, true},
		{"GET", "/v1/people", api.ScopeRead, true},
		{"GET", "/v1/release-requests/" + requestID, api.ScopeRead, true},
		{"GET", "/v1/proposals", api.ScopeRead, true},
		{"GET", "/v1/proposals/" + proposalID, api.ScopeRead, true},
		{"POST", "/v1/release-requests", api.ScopePropose, true},
		{"POST", "/v1/proposals", api.ScopePropose, true},
		{"POST", "/v1/events", "", false},
		{"POST", "/v1/prs", "", false},
		{"DELETE", "/v1/prs/acme/app/12", "", false},
		{"POST", "/v1/decisions/" + decisionID, "", false},
		{"GET", "/v1/session", "", false},
		{"DELETE", "/v1/session", "", false},
		{"POST", "/v1/auth/sign-in/begin", "", false},
		{"POST", "/v1/enroll/redeem", "", false},
		{"POST", "/v1/keys/cred/revoke", "", false},
		{"POST", "/v1/proposals/" + proposalID + "/approve", "", false},
		{"GET", "/v1/nope", "", false},
	}
	for _, tc := range cases {
		got, ok := api.RequiredScope(tc.method, tc.path)
		if ok != tc.wantOK {
			t.Errorf("RequiredScope(%s %s) ok = %v, want %v", tc.method, tc.path, ok, tc.wantOK)
			continue
		}
		if ok && got != tc.wantScope {
			t.Errorf("RequiredScope(%s %s) scope = %q, want %q", tc.method, tc.path, got, tc.wantScope)
		}
	}
	// LookupOperation covers session-only and public routes too.
	for _, tc := range []struct {
		method, path string
		wantID       string
	}{
		{"POST", "/v1/auth/sign-in/begin", "beginSignIn"},
		{"GET", "/v1/session", "getSession"},
		{"DELETE", "/v1/session", "endSession"},
		{"POST", "/v1/enroll/redeem", "redeemEnrollInvite"},
		{"GET", "/v1/prs/acme/app/12/content", "getPRContent"},
		{"GET", "/v1/policy", "getPolicy"},
		{"POST", "/v1/keys/cred/revoke", "revokeKey"},
		{"GET", "/v1/keys", "listKeys"},
		{"GET", "/v1/people", "listPeople"},
		{"POST", "/v1/proposals/" + proposalID + "/approve", "approveProposal"},
	} {
		op, ok := api.LookupOperation(tc.method, tc.path)
		if !ok || op.ID != tc.wantID {
			t.Errorf("LookupOperation(%s %s) = %q, %v; want %q", tc.method, tc.path, op.ID, ok, tc.wantID)
		}
	}
}
