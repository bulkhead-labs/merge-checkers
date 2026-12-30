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
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// Requests can't list denies yet, so while one stops the commit a request made
// before it can't be signed and a new one can't be made.
func TestS356_11_NoReleaseRequestWhileDenied(t *testing.T) {
	db, admin, app, ctx := testDB(t)
	signer := db.PoolAs(t, store.RoleSigner)
	world := seedKeyWorld(t, ctx, app, "acme", keyWorldOpts{GitHubLogin: "alice", GitHubID: 42, CounterStep: 1})
	p := checks.M1Policy([]string{world.personID}, []string{"acme/app"})
	p.Release.AllowInitiators = true
	hash := engine.HashPolicy(p)
	appendAPIApp(t, ctx, app, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: hash, Payload: facts.PolicyVersion{Policy: p},
	})
	id, _, _, _ := seedDecision(t, ctx, app, signer, decisionSeed{
		Org: "acme", Repo: "app", PR: 1, Head: "0123456789abcdef0123456789abcdef01234567",
		Policy: p, PolicyHash: hash, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	clock := newTestClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(app, api.Options{Now: clock.Now, Producer: producer})
	_, proposeP := issueAndAuth(t, ctx, app, "acme", api.ScopePropose)
	res := beginAndSignIn(t, ctx, app, api.NewSignInService(app, api.SignInOptions{Now: clock.Now}), world)
	sessionP, err := api.NewAuthenticatorWithClock(app, clock.Now).AuthenticateSession(ctx, res.Token)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(digest []byte) (facts.ReleaseAssertion, int64) {
		t.Helper()
		a, err := world.auth.GetAssertion(world.rpID, world.origin, digest, webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		count, err := webauthn.SignCountFromAuthenticatorData(a.AuthenticatorData)
		if err != nil {
			t.Fatal(err)
		}
		b64 := base64.RawURLEncoding.EncodeToString
		wire := facts.ReleaseAssertion{
			CredentialID: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
			ClientDataJSON: b64(a.ClientDataJSON), Signature: b64(a.Signature),
		}
		if len(a.UserHandle) > 0 {
			wire.UserHandle = b64(a.UserHandle)
		}
		return wire, int64(count)
	}

	view, created, err := svc.CreateReleaseRequest(ctx, proposeP, id, "")
	if err != nil || !created {
		t.Fatalf("request before the deny: created=%v err=%v", created, err)
	}

	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	now := clock.Now().UTC()
	action := engine.DenyAction{
		Action: engine.ActionDeny, Org: "acme", Repo: view.Action.Repo, PR: 1, Head: view.Action.Head, Base: view.Action.Base,
		BaseRef: view.Action.BaseRef, Decision: id, PolicyHash: hash, Reason: "not safe", Nonce: nonce, Expires: now.Unix() + 60,
	}
	digest, err := action.Digest()
	if err != nil {
		t.Fatal(err)
	}
	denyID, _ := action.ID()
	wire, count := sign(digest[:])
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	log := events.NewLog(append(keys.Projectors(), release.Projectors()...)...)
	if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, "acme", "app", facts.CredentialAsserted{
		CredentialID: wire.CredentialID, PersonID: world.personID, Nonce: nonce, SignCount: count, Purpose: facts.PurposeDeny, Action: denyID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := release.NewWriter(log).AppendDenyRecorded(ctx, tx, "acme", "app", action, wire, now); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	countEvents := func() (n int) {
		t.Helper()
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := countEvents()
	if _, _, err := svc.CreateReleaseRequest(ctx, proposeP, id, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("CreateReleaseRequest while denied = %v, want ErrInvalidState", err)
	}
	requestDigest, err := base64.RawURLEncoding.DecodeString(view.Digest)
	if err != nil {
		t.Fatal(err)
	}
	approval, _ := sign(requestDigest)
	if _, err := svc.ApproveReleaseRequest(ctx, sessionP, view.ReleaseRequestId, approval, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("ApproveReleaseRequest while denied = %v, want ErrInvalidState", err)
	}
	if after := countEvents(); after != before {
		t.Errorf("refusals appended %d events", after-before)
	}
}
