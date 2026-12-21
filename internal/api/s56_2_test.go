package api_test

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_56_2_ServiceApprovalAndProducer(t *testing.T) {
	db, admin, app, ctx := testDB(t)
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
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Now: clock.Now, Producer: producer})
	svcNoProducer := api.NewServiceWithClock(app, clock.Now)
	_, readP := issueAndAuth(t, ctx, app, "acme", api.ScopeRead)
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	auth := api.NewAuthenticatorWithClock(app, clock.Now)
	signIn := api.NewSignInService(app, api.SignInOptions{Now: clock.Now})
	res := beginAndSignIn(t, ctx, app, signIn, world)
	sessionP, err := auth.AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	view, created, err := svc.CreateReleaseRequest(ctx, proposeP, decisionID, "")
	if err != nil || !created {
		t.Fatalf("CreateReleaseRequest = %+v created=%v err=%v", view, created, err)
	}
	digest, err := base64.RawURLEncoding.DecodeString(view.Digest)
	if err != nil {
		t.Fatal(err)
	}
	a, err := world.auth.GetAssertion(world.rpID, world.origin, digest, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire := facts.ReleaseAssertion{
		CredentialID:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		wire.UserHandle = b64(a.UserHandle)
	}
	if _, err := svc.ApproveReleaseRequest(ctx, readP, view.ReleaseRequestId, wire, ""); !errors.Is(err, api.ErrInsufficientScope) {
		t.Errorf("bearer ApproveReleaseRequest = %v, want ErrInsufficientScope", err)
	}
	if _, err := svcNoProducer.ApproveReleaseRequest(ctx, sessionP, view.ReleaseRequestId, wire, ""); !errors.Is(err, api.ErrInternal) {
		t.Errorf("no-producer ApproveReleaseRequest = %v, want ErrInternal", err)
	}
	var eventsBefore int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&eventsBefore); err != nil {
		t.Fatal(err)
	}
	// Re-sign because the no-producer attempt rolled back and the auth counter
	// advanced.
	a, err = world.auth.GetAssertion(world.rpID, world.origin, digest, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	wire = facts.ReleaseAssertion{
		CredentialID:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		wire.UserHandle = b64(a.UserHandle)
	}
	approved, err := svc.ApproveReleaseRequest(ctx, sessionP, view.ReleaseRequestId, wire, "approve-svc-key")
	if err != nil {
		t.Fatalf("ApproveReleaseRequest: %v", err)
	}
	if approved.Status != "released" || len(approved.Approvals) != 1 || !approved.Quorum.Satisfied {
		t.Errorf("approved = %+v", approved)
	}
	var eventsAfter int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&eventsAfter); err != nil {
		t.Fatal(err)
	}
	if eventsAfter != eventsBefore+2 {
		t.Errorf("approval appended %d events, want 2", eventsAfter-eventsBefore)
	}
	var combineJobs int
	if err := admin.QueryRow(ctx, `
		SELECT count(*) FROM public.river_job
		WHERE kind='decision.combine' AND args->>'decision_id'=$1 AND args->>'trigger' LIKE 'release:%'`, decisionID).Scan(&combineJobs); err != nil {
		t.Fatal(err)
	}
	if combineJobs != 1 {
		t.Errorf("combine jobs = %d, want 1", combineJobs)
	}
	replay, err := svc.ApproveReleaseRequest(ctx, sessionP, view.ReleaseRequestId, wire, "approve-svc-key")
	if err != nil || replay.ReleaseRequestId != approved.ReleaseRequestId || replay.Status != approved.Status {
		t.Errorf("idempotent replay = %+v err=%v", replay, err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&eventsAfter); err != nil {
		t.Fatal(err)
	}
	if eventsAfter != eventsBefore+2 {
		t.Errorf("idempotent replay appended events")
	}
	if _, err := svcNoProducer.ApproveReleaseRequest(ctx, sessionP, "rrq_00000000000000000000000000000000", wire, ""); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("unknown approve request = %v, want ErrNotFound", err)
	}
}
