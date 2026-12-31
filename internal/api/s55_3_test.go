package api_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/blob/pgblob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_55_3_CredentialTableAndOperationKinds(t *testing.T) {
	iface := reflect.TypeOf((*apigen.ServerInterface)(nil)).Elem()
	table := api.OperationScopes()
	if iface.NumMethod() != 37 || len(table) != 37 {
		t.Fatalf("ServerInterface=%d table=%d, want 37", iface.NumMethod(), len(table))
	}
	for i := 0; i < iface.NumMethod(); i++ {
		name := iface.Method(i).Name
		if _, ok := table[name]; !ok {
			t.Errorf("ServerInterface.%s has no credential table entry", name)
		}
	}
	wantImplemented := map[string]bool{
		"StreamEvents": true, "ListPRs": true, "GetPR": true, "GetPRContent": true, "GetDecision": true, "GetPolicy": true,
		"ExplainHold": true, "RunDoctor": true,
		"BeginSignIn": true, "FinishSignIn": true, "GetSetupStatus": true, "GetSession": true, "EndSession": true,
		"BeginEnrollGitHubLink": true, "FinishEnrollGitHubLink": true, "InspectEnrollInvite": true,
		"CreateEnrollInvite": true, "RedeemEnrollInvite": true, "FinishEnroll": true, "ListKeys": true,
		"ListPeople":  true,
		"RevokeKey":   true,
		"BeginAddKey": true, "ConfirmAddKey": true, "FinishAddKey": true, "BeginDeny": true, "FinishDeny": true,
		"BeginRejectProposal": true, "FinishRejectProposal": true,
		"CreateReleaseRequest": true, "GetReleaseRequest": true, "ApproveReleaseRequest": true,
		"CreateProposal": true, "ListProposals": true, "GetProposal": true, "GetProposalPolicy": true, "ApproveProposal": true,
	}
	implemented, stubs := 0, 0
	wantBearer := map[string]api.Scope{
		"StreamEvents": api.ScopeRead, "ListPRs": api.ScopeRead, "GetPR": api.ScopeRead, "GetPRContent": api.ScopeRead,
		"GetDecision": api.ScopeRead, "GetPolicy": api.ScopeRead, "ExplainHold": api.ScopeRead, "RunDoctor": api.ScopeRead,
		"ListKeys": api.ScopeRead, "ListPeople": api.ScopeRead, "GetReleaseRequest": api.ScopeRead,
		"ListProposals": api.ScopeRead, "GetProposal": api.ScopeRead, "GetProposalPolicy": api.ScopeRead,
		"CreateReleaseRequest": api.ScopePropose, "CreateProposal": api.ScopePropose,
	}
	fresh := map[string]bool{"ApproveReleaseRequest": true, "ApproveProposal": true, "ConfirmAddKey": true, "FinishDeny": true, "FinishRejectProposal": true}
	publicOps, sessionOnly, readOrPropose := 0, 0, 0
	for name, op := range table {
		if op.ID == "" || op.Method == "" || op.Path == "" {
			t.Errorf("%s has incomplete Operation: %+v", name, op)
		}
		if op.Implemented {
			implemented++
		} else {
			stubs++
		}
		if op.Implemented != wantImplemented[name] {
			t.Errorf("%s Implemented = %v, want %v", name, op.Implemented, wantImplemented[name])
		}
		if want, ok := wantBearer[name]; ok {
			if !op.AllowsBearer() || op.BearerScope != want || !op.AllowsSession() {
				t.Errorf("%s bearer/session = %+v, want bearer %q and session", name, op, want)
			}
		} else if op.AllowsBearer() {
			t.Errorf("privileged/other operation %s accepts bearer %q", name, op.BearerScope)
		}
		if op.FreshAssertion != fresh[name] {
			t.Errorf("%s FreshAssertion = %v, want %v", name, op.FreshAssertion, fresh[name])
		}
		if op.FreshAssertion && !op.SessionOnly() {
			t.Errorf("%s fresh assertion must be session-only: %+v", name, op)
		}
		if op.SessionOnly() != (op.Session && !op.AllowsBearer()) {
			t.Errorf("%s SessionOnly helper disagrees: %+v", name, op)
		}
		if op.PrivilegedAction() != op.SessionOnly() {
			t.Errorf("%s PrivilegedAction helper disagrees: %+v", name, op)
		}
		if op.ReadOrProposeStart() != (op.Session && op.AllowsBearer()) {
			t.Errorf("%s ReadOrProposeStart helper disagrees: %+v", name, op)
		}
		if op.Public() {
			publicOps++
			if op.Session || op.AllowsBearer() {
				t.Errorf("%s public but accepts a credential: %+v", name, op)
			}
		}
		if op.SessionOnly() {
			sessionOnly++
		}
		if op.ReadOrProposeStart() {
			readOrPropose++
		}
		if !op.Public() && !op.AllowsSession() {
			t.Errorf("%s must be public or accept session: %+v", name, op)
		}
	}
	if implemented != 37 || stubs != 0 {
		t.Errorf("implemented=%d stubs=%d, want 37 and 0", implemented, stubs)
	}
	if len(wantBearer) != 16 || len(fresh) != 5 || publicOps != 8 || sessionOnly != 13 || readOrPropose != 16 {
		t.Errorf("bearer=%d fresh=%d public=%d sessionOnly=%d readOrPropose=%d, want 16/5/8/13/16",
			len(wantBearer), len(fresh), publicOps, sessionOnly, readOrPropose)
	}

	// The OpenAPI spec agrees on which operations are backed and which still
	// declare not_implemented.
	doc := loadSpec(t)
	specByID := map[string]specOperation{}
	for _, item := range doc.Paths {
		for method, op := range item {
			if method != "get" && method != "post" && method != "put" && method != "patch" && method != "delete" {
				continue
			}
			specByID[op.OperationID] = op
		}
	}
	if len(specByID) != 37 {
		t.Fatalf("spec operations = %d, want 37", len(specByID))
	}
	for _, op := range table {
		spec, ok := specByID[op.ID]
		if !ok {
			t.Errorf("spec missing operation %s", op.ID)
			continue
		}
		hasNotImplemented := false
		for _, code := range spec.ErrorCodes {
			if code == "not_implemented" {
				hasNotImplemented = true
			}
		}
		if op.Implemented && hasNotImplemented {
			t.Errorf("backed operation %s still declares not_implemented", op.ID)
		}
		if !op.Implemented && !hasNotImplemented {
			t.Errorf("stub operation %s does not declare not_implemented", op.ID)
		}
		hasSession := false
		for _, sec := range spec.Security {
			if _, ok := sec["session"]; ok {
				hasSession = true
			}
		}
		if hasSession != op.Session {
			t.Errorf("%s spec session = %v, table = %v", op.ID, hasSession, op.Session)
		}
		hasForbidden := false
		for _, code := range spec.ErrorCodes {
			if code == "forbidden" {
				hasForbidden = true
			}
		}
		if op.Session && !op.Public() && op.Method != "GET" && !hasForbidden {
			t.Errorf("session-capable write %s lacks forbidden error code", op.ID)
		}
	}
}

func TestS_55_3_ServiceAndSignInServiceOneDoor(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	policy, policyHash := seedAPIPolicy(t, ctx, app, "acme")
	decisionID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 1, Head: "0123456789abcdef0123456789abcdef01234567",
		Policy: policy, PolicyHash: policyHash, Outcome: engine.OutcomeHeld,
		VerdictKind: engine.VerdictDeny, Settle: true,
	})
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	clock := newTestClock(time.Now().UTC().Truncate(time.Second))
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	blobStore, err := pgblob.New(app)
	if err != nil {
		t.Fatalf("pgblob.New: %v", err)
	}
	doctorClient, doctorTokens := newTestDoctorDeps(t)
	svc := api.NewServiceWithOptions(app, api.Options{
		Now: clock.Now, Blobs: blobStore, DoctorClient: doctorClient, DoctorTokens: doctorTokens,
		Enroll: enroll.NewService(app, enroll.Options{Now: clock.Now}),
	})
	seedPRContentFixture(t, ctx, app, signer, policy, policyHash, contentSeedOpts{
		Org: "acme", Repo: "app", PR: 2,
	})
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	newSessionP := func() api.Principal {
		t.Helper()
		res := beginAndSignIn(t, ctx, app, signIn, world)
		p, err := auth.AuthenticateSession(ctx, res.Token)
		if err != nil {
			t.Fatalf("AuthenticateSession: %v", err)
		}
		return p
	}
	sessionP := newSessionP()

	badPrincipals := map[string]api.Principal{
		"zero":                 {},
		"unknown":              {Kind: "bogus", Org: "acme"},
		"bearer missing token": {Kind: api.KindBearer, Org: "acme", Scope: api.ScopeRead},
		"bearer missing org":   {Kind: api.KindBearer, TokenID: readP.TokenID, Scope: api.ScopeRead},
		"bearer bad scope":     {Kind: api.KindBearer, Org: "acme", TokenID: readP.TokenID, Scope: "admin"},
		"bearer mixed":         {Kind: api.KindBearer, Org: "acme", TokenID: readP.TokenID, Scope: api.ScopeRead, SessionID: sessionP.SessionID},
		"session incomplete":   {Kind: api.KindSession, Org: "acme", SessionID: sessionP.SessionID, PersonID: sessionP.PersonID},
		"session mixed":        {Kind: api.KindSession, Org: "acme", SessionID: sessionP.SessionID, PersonID: sessionP.PersonID, CredentialID: sessionP.CredentialID, ExpiresAt: sessionP.ExpiresAt, TokenID: readP.TokenID},
	}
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
	policyChange := policy
	policyChange.Release.AllowInitiators = !policyChange.Release.AllowInitiators
	policyProp, _, err := svc.CreateProposal(ctx, proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &policyChange}, "")
	if err != nil {
		t.Fatalf("CreateProposal policy.change seed: %v", err)
	}
	policyProposalID := policyProp.ProposalId
	entries := map[string]struct {
		read        func(context.Context, api.Principal) error
		sessionOnly bool
		proposeOnly bool
		sessionErr  error
	}{
		"RequirePermission": {
			read: func(ctx context.Context, p api.Principal) error {
				return svc.RequirePermission(ctx, p, authz.PermissionGateRead)
			},
		},
		"ListEvents": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListEvents(ctx, p, 0, 100)
				return err
			},
		},
		"ListPRs": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 50})
				return err
			},
		},
		"GetPR": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
				return err
			},
		},
		"GetPRContent": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetPRContent(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 2})
				return err
			},
		},
		"GetDecision": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetDecision(ctx, p, decisionID)
				return err
			},
		},
		"GetPolicy": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetPolicy(ctx, p)
				return err
			},
		},
		"ExplainHold": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ExplainHold(ctx, p, api.ExplainHoldParams{Owner: "acme", Repo: "app", Number: 1})
				return err
			},
		},
		"RunDoctor": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.RunDoctor(ctx, p, api.RunDoctorParams{})
				return err
			},
		},
		"GetSession": {
			sessionOnly: true,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetSession(ctx, p)
				return err
			},
		},
		"EndSession": {
			sessionOnly: true,
			read: func(ctx context.Context, p api.Principal) error {
				return svc.EndSession(ctx, p)
			},
		},
		"ListKeys": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListKeys(ctx, p)
				return err
			},
		},
		"ListPeople": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListPeople(ctx, p)
				return err
			},
		},
		"CreateReleaseRequest": {
			proposeOnly: true,
			read: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.CreateReleaseRequest(ctx, p, decisionID, "")
				return err
			},
		},
		"GetReleaseRequest": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetReleaseRequest(ctx, p, requestID)
				return err
			},
		},
		"ApproveReleaseRequest": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ApproveReleaseRequest(ctx, p, requestID, facts.ReleaseAssertion{}, "")
				return err
			},
		},
		"CreateProposal": {
			proposeOnly: true,
			read: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.CreateProposal(ctx, p, proposals.ActionRequest{Type: "key.enroll", PersonID: world.personID}, "")
				return err
			},
		},
		"ListProposals": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ListProposals(ctx, p, api.ListProposalsParams{Limit: 10})
				return err
			},
		},
		"GetProposal": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetProposal(ctx, p, proposalID)
				return err
			},
		},
		"GetProposalPolicy": {
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.GetProposalPolicy(ctx, p, policyProposalID)
				return err
			},
		},
		"ApproveProposal": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ApproveProposal(ctx, p, proposalID, facts.ReleaseAssertion{}, "")
				return err
			},
		},
		"CreateEnrollInvite": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidState,
			read: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.CreateEnrollInvite(ctx, p, proposalID, "")
				return err
			},
		},
		"RevokeKey": {
			sessionOnly: true,
			sessionErr:  api.ErrNotFound,
			read: func(ctx context.Context, p api.Principal) error {
				_, _, err := svc.RevokeKey(ctx, p, "AQID", "")
				return err
			},
		},
		"BeginAddKey": {
			sessionOnly: true,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.BeginAddKey(ctx, p, "")
				return err
			},
		},
		"ConfirmAddKey": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.ConfirmAddKey(ctx, p, facts.ReleaseAssertion{}, "")
				return err
			},
		},
		"BeginDeny": {
			sessionOnly: true,
			sessionErr:  api.ErrForbidden, // not on the release list
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.BeginDeny(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}, "not safe")
				return err
			},
		},
		"FinishDeny": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.FinishDeny(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1}, facts.ReleaseAssertion{})
				return err
			},
		},
		"BeginRejectProposal": {
			sessionOnly: true,
			sessionErr:  api.ErrNotFound,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.BeginRejectProposal(ctx, p, "prp_"+strings.Repeat("0", 32))
				return err
			},
		},
		"FinishRejectProposal": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidParameter,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.FinishRejectProposal(ctx, p, "prp_"+strings.Repeat("0", 32), facts.ReleaseAssertion{})
				return err
			},
		},
		"FinishAddKey": {
			sessionOnly: true,
			sessionErr:  api.ErrInvalidState,
			read: func(ctx context.Context, p api.Principal) error {
				_, err := svc.FinishAddKey(ctx, p, enroll.RegisterInput{}, "")
				return err
			},
		},
	}
	rt := reflect.TypeOf(svc)
	if rt.NumMethod() != len(entries) {
		t.Fatalf("Service has %d exported methods, table has %d", rt.NumMethod(), len(entries))
	}
	principalType := reflect.TypeOf(api.Principal{})
	for i := 0; i < rt.NumMethod(); i++ {
		if !strings.Contains(rt.Method(i).Type.String(), "api.Principal") {
			t.Errorf("Service.%s does not take a Principal: %s", rt.Method(i).Name, rt.Method(i).Type)
		}
		_ = principalType
	}
	for name, entry := range entries {
		t.Run(name, func(t *testing.T) {
			for label, p := range badPrincipals {
				if err := entry.read(ctx, p); !errors.Is(err, api.ErrUnauthenticated) {
					t.Errorf("%s principal = %v, want ErrUnauthenticated", label, err)
				}
			}
			if entry.sessionOnly {
				for label, p := range map[string]api.Principal{"read": readP, "propose": proposeP} {
					if err := entry.read(ctx, p); !errors.Is(err, api.ErrInsufficientScope) {
						t.Errorf("%s bearer = %v, want ErrInsufficientScope", label, err)
					}
				}
				p := sessionP
				if name == "EndSession" {
					p = newSessionP()
				}
				if err := entry.read(ctx, p); (entry.sessionErr == nil && err != nil) || (entry.sessionErr != nil && !errors.Is(err, entry.sessionErr)) {
					t.Errorf("session principal = %v, want %v", err, entry.sessionErr)
				}
				return
			}
			if entry.proposeOnly {
				if err := entry.read(ctx, readP); !errors.Is(err, api.ErrInsufficientScope) {
					t.Errorf("read bearer = %v, want ErrInsufficientScope", err)
				}
			} else if err := entry.read(ctx, readP); err != nil {
				t.Errorf("read bearer = %v, want nil", err)
			}
			if err := entry.read(ctx, proposeP); err != nil {
				t.Errorf("propose bearer = %v, want nil", err)
			}
			if err := entry.read(ctx, sessionP); err != nil {
				t.Errorf("session principal = %v, want nil", err)
			}
		})
	}
	// RequirePermission obeys the bearer scope matrix and accepts sessions for both.
	if err := svc.RequirePermission(ctx, readP, authz.PermissionPolicyPropose); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("read bearer on propose = %v, want ErrInsufficientScope", err)
	}
	if err := svc.RequirePermission(ctx, proposeP, authz.PermissionPolicyPropose); err != nil {
		t.Errorf("propose bearer on propose = %v", err)
	}
	if err := svc.RequirePermission(ctx, sessionP, authz.PermissionPolicyPropose); err != nil {
		t.Errorf("session on propose = %v", err)
	}

	// Session principals are revalidated on every service method: after
	// sign-out the read methods refuse the old principal.
	if err := svc.EndSession(ctx, newSessionP()); err != nil {
		t.Fatalf("EndSession fresh: %v", err)
	}
	ended := newSessionP()
	if err := svc.EndSession(ctx, ended); err != nil {
		t.Fatalf("EndSession: %v", err)
	}
	for label, call := range map[string]func(context.Context, api.Principal) error{
		"RequirePermission": func(ctx context.Context, p api.Principal) error {
			return svc.RequirePermission(ctx, p, authz.PermissionGateRead)
		},
		"ListEvents": func(ctx context.Context, p api.Principal) error { _, err := svc.ListEvents(ctx, p, 0, 10); return err },
		"ListPRs": func(ctx context.Context, p api.Principal) error {
			_, err := svc.ListPRs(ctx, p, api.ListPRsParams{Limit: 10})
			return err
		},
		"GetPR": func(ctx context.Context, p api.Principal) error {
			_, err := svc.GetPR(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 1})
			return err
		},
		"GetPRContent": func(ctx context.Context, p api.Principal) error {
			_, err := svc.GetPRContent(ctx, p, api.GetPRParams{Owner: "acme", Repo: "app", Number: 2})
			return err
		},
		"GetDecision": func(ctx context.Context, p api.Principal) error {
			_, err := svc.GetDecision(ctx, p, decisionID)
			return err
		},
		"GetPolicy":  func(ctx context.Context, p api.Principal) error { _, err := svc.GetPolicy(ctx, p); return err },
		"GetSession": func(ctx context.Context, p api.Principal) error { _, err := svc.GetSession(ctx, p); return err },
		"GetReleaseRequest": func(ctx context.Context, p api.Principal) error {
			_, err := svc.GetReleaseRequest(ctx, p, requestID)
			return err
		},
		"ListProposals": func(ctx context.Context, p api.Principal) error {
			_, err := svc.ListProposals(ctx, p, api.ListProposalsParams{Limit: 10})
			return err
		},
		"GetProposal": func(ctx context.Context, p api.Principal) error {
			_, err := svc.GetProposal(ctx, p, proposalID)
			return err
		},
		"GetProposalPolicy": func(ctx context.Context, p api.Principal) error {
			_, err := svc.GetProposalPolicy(ctx, p, policyProposalID)
			return err
		},
	} {
		if err := call(ctx, ended); !errors.Is(err, api.ErrUnauthenticated) {
			t.Errorf("%s with ended session = %v, want ErrUnauthenticated", label, err)
		}
	}

	// SignInService is the separate public service; nothing on it takes a
	// Principal and every exported method is covered.
	siType := reflect.TypeOf(&api.SignInService{})
	if siType.NumMethod() != 2 {
		t.Fatalf("SignInService has %d exported methods, want 2", siType.NumMethod())
	}
	siEntries := map[string]func() error{
		"BeginSignIn": func() error {
			_, err := signIn.BeginSignIn(ctx)
			return err
		},
		"FinishSignIn": func() error {
			_, err := signIn.FinishSignIn(ctx, api.SignInAssertion{})
			return err
		},
	}
	for i := 0; i < siType.NumMethod(); i++ {
		m := siType.Method(i)
		if _, ok := siEntries[m.Name]; !ok {
			t.Errorf("SignInService.%s has no one-door entry", m.Name)
		}
		if strings.Contains(m.Type.String(), "api.Principal") {
			t.Errorf("SignInService.%s must not take a Principal: %s", m.Name, m.Type)
		}
		if m.Type.NumOut() == 0 || m.Type.Out(m.Type.NumOut()-1).String() != "error" {
			t.Errorf("SignInService.%s does not return an error", m.Name)
		}
	}
	if err := siEntries["BeginSignIn"](); err != nil {
		t.Errorf("BeginSignIn = %v", err)
	}
	if err := siEntries["FinishSignIn"](); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("FinishSignIn with empty assertion = %v, want ErrInvalidParameter", err)
	}
}
