package api_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// setPolicy puts the env's policy, changed by mod, in force.
func (e *s256Env) setPolicy(mod func(r *engine.ReleaseRule)) {
	e.t.Helper()
	p := e.policy
	mod(&p.Release)
	appendAPIApp(e.t, e.ctx, e.app, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: engine.HashPolicy(p), Payload: facts.PolicyVersion{Policy: p},
	})
}

// wantViewerDeny checks that getPR's hint is want and that beginDeny answers the
// same. A read token gets no hint.
func (e *s256Env) wantViewerDeny(when string, p api.Principal, pr int64, want apigen.ViewerDenyState) *time.Time {
	e.t.Helper()
	refusals := map[apigen.ViewerDenyState]error{
		apigen.ViewerDenyCanDeny:          nil,
		apigen.ViewerDenyNotOnReleaseList: api.ErrDenyNotListed,
		apigen.ViewerDenyKeyRefused:       api.ErrDenyKeyRefused,
		apigen.ViewerDenyKeyWaiting:       api.ErrDenyKeyWaiting,
		apigen.ViewerDenyAlreadyDenied:    api.ErrDenyRepeated,
		apigen.ViewerDenyDenyLimit:        api.ErrDenyLimit,
		apigen.ViewerDenyNoBaseBranch:     api.ErrDenyNotReady,
	}
	out, err := e.svc.GetPR(e.ctx, p, s386PR(pr))
	if err != nil || out.ViewerDeny == nil {
		e.t.Fatalf("%s: getPR = %v, hint %v", when, err, out.ViewerDeny)
	}
	hint := out.ViewerDeny
	if hint.State != want || (hint.KeyUsableAt != nil) != (want == apigen.ViewerDenyKeyWaiting) {
		e.t.Errorf("%s: viewer_deny = %s, key_usable_at %v; want %s", when, hint.State, hint.KeyUsableAt, want)
	}
	refusal, known := refusals[want]
	if _, err := e.svc.BeginDeny(e.ctx, p, s386PR(pr), "x"); !known || !errors.Is(err, refusal) {
		e.t.Errorf("%s: beginDeny = %v, want %v", when, err, refusal)
	}
	if got := e.detail(pr).ViewerDeny; got != nil {
		e.t.Errorf("%s: a read token's viewer_deny = %+v, want null", when, got)
	}
	return hint.KeyUsableAt
}

func TestS480_1_HintAgreesOnListAndKeys(t *testing.T) {
	// Alice's only key is synced, and the env's rules accept that.
	e := newS256Env(t, s256Opts{alice: keyWorldOpts{BackupEligible: true}, policy: func(p *engine.Policy, _, _ string) {
		p.Release.AllowSyncedPasskeys = true
	}})
	e.snapshot(1, func(*facts.PRSnapshot) {})
	e.snapshot(2, func(s *facts.PRSnapshot) { s.BaseRef = "" })
	e.wantViewerDeny("no decision yet", e.aliceP, 1, apigen.ViewerDenyCanDeny)
	e.wantViewerDeny("no base branch", e.aliceP, 2, apigen.ViewerDenyNoBaseBranch)

	e.setPolicy(func(r *engine.ReleaseRule) { r.Approvers = []string{e.bob.personID} })
	e.wantViewerDeny("an admin off the list", e.aliceP, 1, apigen.ViewerDenyNotOnReleaseList)
	e.wantViewerDeny("bob, on the list", e.session(e.bob), 1, apigen.ViewerDenyCanDeny)
	e.setPolicy(func(r *engine.ReleaseRule) { r.AAGUIDs = []string{strings.Repeat("61", 16)} })
	e.wantViewerDeny("refused model", e.aliceP, 1, apigen.ViewerDenyKeyRefused)
	noSynced := func(r *engine.ReleaseRule) { r.AllowSyncedPasskeys = false }
	e.setPolicy(noSynced)
	e.wantViewerDeny("synced key", e.aliceP, 1, apigen.ViewerDenyKeyRefused)

	now := e.clock.Now()
	e.secondKey(e.alice, now.Add(time.Hour).Unix(), true)
	e.wantViewerDeny("a refused key that also waits", e.aliceP, 1, apigen.ViewerDenyKeyRefused)
	e.secondKey(e.alice, now.Add(3*time.Hour).Unix(), false)
	accepted := e.secondKey(e.alice, now.Add(2*time.Hour).Unix(), false)
	at := e.wantViewerDeny("refused and waiting keys", e.aliceP, 1, apigen.ViewerDenyKeyWaiting)
	if want := now.Add(2 * time.Hour); at == nil || !at.Equal(want) {
		t.Fatalf("key_usable_at = %v, want the earliest accepted key's %s", at, want)
	}
	e.wantViewerDeny("waiting before no base branch", e.aliceP, 2, apigen.ViewerDenyKeyWaiting)
	e.clock.Advance(at.Sub(now) - time.Second)
	e.wantViewerDeny("a second early", e.aliceP, 1, apigen.ViewerDenyKeyWaiting)
	e.clock.Advance(time.Second)
	e.wantViewerDeny("at key_usable_at", e.aliceP, 1, apigen.ViewerDenyCanDeny)

	// A key that can't be verified fails the read, as it fails beginDeny.
	e.tamper("events", `UPDATE public.events SET hash = sha256('x') WHERE type = $1 AND subject = $2`, facts.TypeCredentialEnrolled, accepted.credentialID)
	if _, err := e.svc.GetPR(e.ctx, e.aliceP, s386PR(1)); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("getPR with a damaged key = %v, want ErrChainInvalid", err)
	}
	if _, err := e.svc.BeginDeny(e.ctx, e.aliceP, s386PR(1), "x"); !errors.Is(err, api.ErrChainInvalid) {
		t.Errorf("beginDeny with a damaged key = %v, want ErrChainInvalid", err)
	}
}

func TestS480_1_HintAgreesOnOwnDenies(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.passed(1)
	// PR 2 is on the same commit.
	e.snapshot(2, func(s *facts.PRSnapshot) { s.Head = e.head(id) })
	bobP := e.session(e.bob)
	e.denyByKey(e.aliceP, e.alice, 1)
	e.wantViewerDeny("own deny", e.aliceP, 1, apigen.ViewerDenyAlreadyDenied)
	e.wantViewerDeny("own deny from another PR", e.aliceP, 2, apigen.ViewerDenyCanDeny)
	e.wantViewerDeny("someone else's deny", bobP, 1, apigen.ViewerDenyCanDeny)

	e.combine(id)
	if _, err := e.approve(bobP, e.bob, e.request(id)); err != nil {
		t.Fatal(err)
	}
	e.wantViewerDeny("own deny overruled", e.aliceP, 1, apigen.ViewerDenyCanDeny)
	// The release was for the old base, so there the deny stands again although a
	// release once overruled it on this very commit.
	e.snapshot(1, func(s *facts.PRSnapshot) { s.Base = strings.Repeat("c", 40) })
	e.wantViewerDeny("overruled on another base", e.aliceP, 1, apigen.ViewerDenyAlreadyDenied)
	e.snapshot(1, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("a", 40) })
	e.wantViewerDeny("own deny from an earlier commit", e.aliceP, 1, apigen.ViewerDenyAlreadyDenied)
}

func TestS480_3_Needed(t *testing.T) {
	e := newS386Env(t, 2, nil)
	id := e.passed(1)
	e.passed(2)
	bobP := e.session(e.bob)
	want := func(when string, pr int64, want int) apigen.DenyBeginResponse {
		t.Helper()
		begin := e.beginDeny(bobP, pr)
		if begin.Needed != want {
			t.Errorf("%s: PR %d needed = %d, want %d", when, pr, begin.Needed, want)
		}
		return begin
	}
	want("two in the rules", 1, 2)
	e.denyByKey(e.aliceP, e.alice, 1)
	want("one of two denied", 1, 2)
	e.setPolicy(func(r *engine.ReleaseRule) { r.DeniesRequired = 0 })
	want("one in the rules", 2, 1)
	// Alice's deny keeps the lowest number since it was signed.
	e.setPolicy(func(*engine.ReleaseRule) {})
	want("lowered and raised again", 1, 1)
	want("lowered and raised again", 2, 2)

	// Once a release overrules her deny, its lower number is no use to the next one.
	e.combine(id)
	req := e.request(id)
	if len(overruleIDs(req)) != 1 {
		t.Fatalf("overrules = %v, want alice's deny", overruleIDs(req))
	}
	if _, err := e.approve(bobP, e.bob, req); err != nil {
		t.Fatal(err)
	}
	begin := want("overruled", 1, 2)
	a := begin.Action
	signed, err := engine.DenyAction{
		Action: string(a.Action), Org: a.Org, Repo: a.Repo, PR: a.Pr, Head: a.Head, Base: a.Base, BaseRef: a.BaseRef,
		Decision: a.Decision, PolicyHash: a.PolicyHash, Reason: a.Reason, Nonce: a.Nonce, Expires: a.Expires,
	}.ID()
	if err != nil || signed != begin.DenyId || strings.Contains(begin.Display, "needed") {
		t.Errorf("signed id = %s, %v, want %s without needed; display %q", signed, err, begin.DenyId, begin.Display)
	}
	if _, err := e.finishDeny(bobP, 1, e.signDeny(e.bob, begin)); err != nil {
		t.Fatal(err)
	}
	if d := e.detail(1).Denies; d.State != apigen.DenyStateOverruled || !slices.ContainsFunc(d.Items, func(i apigen.DenyItem) bool { return !i.Overruled }) {
		t.Errorf("after one of the two needed = %+v, want still overruled", d)
	}
}
