package api_test

import (
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS_56_1_ServiceReleaseRequestAuthorization(t *testing.T) {
	db, _, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	p := checks.M1Policy([]string{world.personID}, []string{"acme/app", "acme/other"})
	p.Release.AllowInitiators = true
	hash := engine.HashPolicy(p)
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: hash, Payload: facts.PolicyVersion{Policy: p},
	})
	decisionID, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 1, Head: "0123456789abcdef0123456789abcdef01234567",
		Policy: p, PolicyHash: hash, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	clock := newTestClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	svc := api.NewServiceWithClock(app, clock.Now)
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	res := beginAndSignIn(t, ctx, app, signIn, world)
	sessionP, err := auth.AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := svc.CreateReleaseRequest(ctx, api.Principal{}, decisionID, ""); !errors.Is(err, api.ErrUnauthenticated) {
		t.Errorf("zero CreateReleaseRequest = %v, want ErrUnauthenticated", err)
	}
	if _, _, err := svc.CreateReleaseRequest(ctx, readP, decisionID, ""); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("read bearer CreateReleaseRequest = %v, want ErrInsufficientScope", err)
	}
	if _, created, err := svc.CreateReleaseRequest(ctx, sessionP, "not-hex", ""); !errors.Is(err, api.ErrInvalidParameter) || created {
		t.Errorf("CreateReleaseRequest bad id = %v created=%v, want ErrInvalidParameter", err, created)
	}
	view, created, err := svc.CreateReleaseRequest(ctx, proposeP, decisionID, "")
	if err != nil || !created {
		t.Fatalf("CreateReleaseRequest = %+v created=%v err=%v", view, created, err)
	}
	if view.Action.Decision != decisionID || view.Status != "open" || view.Quorum.RequiredPeople != 1 {
		t.Errorf("created release request = %+v", view)
	}
	dup, created, err := svc.CreateReleaseRequest(ctx, sessionP, decisionID, "")
	if err != nil || created || dup.ReleaseRequestId != view.ReleaseRequestId {
		t.Errorf("duplicate CreateReleaseRequest = %+v created=%v err=%v", dup, created, err)
	}
	got, err := svc.GetReleaseRequest(ctx, readP, view.ReleaseRequestId)
	if err != nil || got.ReleaseRequestId != view.ReleaseRequestId {
		t.Errorf("GetReleaseRequest = %+v err=%v", got, err)
	}
	if _, err := svc.GetReleaseRequest(ctx, readP, "rrq_00000000000000000000000000000000"); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("GetReleaseRequest unknown = %v, want ErrNotFound", err)
	}
	if _, err := svc.GetReleaseRequest(ctx, proposeP, "rrq_00000000000000000000000000000000"); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("GetReleaseRequest propose unknown = %v, want ErrNotFound", err)
	}
	if _, err := svc.ApproveReleaseRequest(ctx, readP, view.ReleaseRequestId, facts.ReleaseAssertion{}, ""); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("ApproveReleaseRequest bearer = %v, want ErrInsufficientScope", err)
	}
	if _, err := svc.ApproveReleaseRequest(ctx, sessionP, view.ReleaseRequestId, facts.ReleaseAssertion{}, ""); !errors.Is(err, api.ErrInvalidParameter) {
		t.Errorf("ApproveReleaseRequest empty assertion = %v, want ErrInvalidParameter", err)
	}
}
