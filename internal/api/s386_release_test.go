package api_test

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
)

func TestS386_5_RequestListsEveryDeny(t *testing.T) {
	t.Run("denied after it passed", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.passed(1)
		if _, _, err := e.svc.CreateReleaseRequest(e.ctx, e.proposeP, id, ""); !errors.Is(err, api.ErrInvalidState) {
			t.Fatalf("request for a passed PR = %v, want ErrInvalidState", err)
		}
		deny := e.deny(e.alice, id, s386Deny{reason: "<b>not safe</b>"})
		// The record still says that it passed.
		if d := e.decision(id); d.Passes == nil || !*d.Passes {
			t.Fatalf("recorded passes = %s, want the old true", boolText(d.Passes))
		}
		req := e.request(id)
		if req.Action.Overrules != deny || req.Status != apigen.ReleaseRequestStatusOpen ||
			!strings.Contains(req.Display, "This overrules 1 deny.\n") || !strings.Contains(req.Display, "overrules: \""+deny+"\"\n") {
			t.Fatalf("request = %+v, want it to overrule %s", req, deny)
		}
		if len(req.Overrules) != 1 {
			t.Fatalf("overrules = %+v, want one", req.Overrules)
		}
		if o := req.Overrules[0]; o.DenyId != deny || o.Pr != 1 || o.PersonId != e.alice.personID || o.Reason != "<b>not safe</b>" || !o.At.Equal(testBaseTime) {
			t.Errorf("overrules = %+v", o)
		}
		if again := e.request(id); again.ReleaseRequestId != req.ReleaseRequestId {
			t.Error("asking again made a second request")
		}
		done, err := e.approve(e.session(e.bob), e.bob, req)
		if err != nil || done.Status != apigen.ReleaseRequestStatusReleased {
			t.Fatalf("approve = %+v, %v", done.Status, err)
		}
		for _, when := range []string{"before combine", "after combine"} {
			e.wantState(when, 1, id, apigen.DenyStateOverruled)
			if out := e.explain(e.readP, 1); !out.Passes || out.RequiresPerson || out.Release.Allowed {
				t.Errorf("%s: explain = %+v, want released", when, out)
			}
			if items := e.detail(1).Denies.Items; len(items) != 1 || !items[0].Overruled {
				t.Errorf("%s: items = %+v, want the deny overruled", when, items)
			}
			if _, _, err := e.svc.CreateReleaseRequest(e.ctx, e.proposeP, id, ""); !errors.Is(err, api.ErrInvalidState) {
				t.Errorf("%s: a second request = %v, want ErrInvalidState", when, err)
			}
			e.combine(id)
		}
		// Its success outlives the request and the key, as decision.combine has it.
		e.clock.Advance(2 * time.Hour)
		e.revoke(e.bob.credentialID)
		e.wantState("expired and revoked", 1, id, apigen.DenyStateOverruled)
		if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
			t.Errorf("status after the key was revoked = %s, want released", got)
		}
	})

	t.Run("below the number", func(t *testing.T) {
		e := newS386Env(t, 2, nil)
		held, passed := e.seed(1, decisionSeed{InitiatorsComplete: true}), e.passed(2)
		deny := e.deny(e.alice, held, s386Deny{})
		e.deny(e.alice, passed, s386Deny{})
		req := e.request(held)
		if req.Action.Overrules != deny || !slices.Equal(overruleIDs(req), []string{deny}) {
			t.Errorf("request lists %q and %v, want %s", req.Action.Overrules, overruleIDs(req), deny)
		}
		if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
			t.Fatal(err)
		}
		e.wantState("released", 1, held, apigen.DenyStateBelow)
		if items := e.detail(1).Denies.Items; !items[0].Overruled {
			t.Error("the release lists the deny, but it isn't shown as overruled")
		}
		if _, _, err := e.svc.CreateReleaseRequest(e.ctx, e.proposeP, passed, ""); !errors.Is(err, api.ErrInvalidState) {
			t.Errorf("request for a PR that still passes = %v, want ErrInvalidState", err)
		}
	})

	t.Run("more than 64, from two pull requests", func(t *testing.T) {
		e := newS386VolumeEnv(t, 0)
		id := e.passed(1)
		e.snapshot(2, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("0", 39) + "1" })
		e.deny(e.alice, id, s386Deny{raw: true, times: 40})
		e.deny(e.bob, id, s386Deny{raw: true, times: 30, pr: 2})
		req := e.request(id)
		ids := overruleIDs(req)
		if len(ids) != 70 || req.Action.Overrules != sortedJoin(ids...) || req.Overrules[0].Pr != 1 || req.Overrules[69].Pr != 2 {
			t.Fatalf("request lists %d denies", len(ids))
		}
		if done, err := e.approve(e.aliceP, e.alice, req); err != nil || done.Status != apigen.ReleaseRequestStatusReleased {
			t.Fatalf("approve = %s, %v", done.Status, err)
		}
		e.combine(id)
		e.wantState("released", 1, id, apigen.DenyStateOverruled)
	})

	t.Run("an ordinary release signs the same bytes", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		req := e.request(id)
		a := req.Action
		raw, err := jcs.Marshal(map[string]any{
			"action": "release", "org": a.Org, "repo": a.Repo, "pr": a.Pr, "head": a.Head, "base": a.Base, "base_ref": a.BaseRef,
			"decision": a.Decision, "policy_hash": a.PolicyHash, "nonce": a.Nonce, "expires": a.Expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if want := base64.RawURLEncoding.EncodeToString(sum[:]); req.Digest != want {
			t.Errorf("digest = %s, want %s without overrules", req.Digest, want)
		}
		if a.Overrules != "" || req.Overrules == nil || len(req.Overrules) != 0 || strings.Contains(req.Display, "overrule") ||
			!strings.HasPrefix(req.Display, "Release held decision for one commit only.\n") {
			t.Errorf("an ordinary request speaks of denies: %+v", req)
		}
	})
}

func TestS386_5_MissingADenyIsSuperseded(t *testing.T) {
	t.Run("open", func(t *testing.T) {
		for _, needed := range []int{1, 2} {
			e := newS386Env(t, needed, nil)
			id := e.seed(1, decisionSeed{InitiatorsComplete: true})
			old := e.request(id)
			first := e.deny(e.alice, id, s386Deny{})
			if got := e.get(old.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
				t.Errorf("%d needed: status = %s, want superseded", needed, got)
			}
			e.refused("a request without the deny", e.session(e.bob), e.bob, old)
			out := e.explain(e.aliceP, 1)
			if !out.Release.Allowed || out.Release.ApproveUrl != nil || out.Viewer == nil || *out.Viewer != apigen.CanSign {
				t.Errorf("%d needed: explain = %+v, want a new request to be possible and no link to the old one", needed, out)
			}
			next := e.request(id)
			if next.ReleaseRequestId == old.ReleaseRequestId || next.Action.Overrules != first {
				t.Errorf("%d needed: the new request is %s and overrules %q", needed, next.ReleaseRequestId, next.Action.Overrules)
			}
			if out := e.explain(e.aliceP, 1); out.Release.ApproveUrl == nil || *out.Release.ApproveUrl != next.ApproveUrl {
				t.Errorf("%d needed: approve_url = %v, want the new request", needed, out.Release.ApproveUrl)
			}
			second := e.deny(e.bob, id, s386Deny{})
			e.refused("a request with one of two denies", e.session(e.bob), e.bob, next)
			if got := e.request(id).Action.Overrules; got != sortedJoin(first, second) {
				t.Errorf("%d needed: overrules = %q, want both denies", needed, got)
			}
		}
	})

	// One of two people signed before the deny came. Their signature doesn't carry
	// over to the new request.
	t.Run("half signed", func(t *testing.T) {
		e := newS386Env(t, 0, func(p *engine.Policy) { p.Release.Required = 2 })
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		old := e.request(id)
		if _, err := e.approve(e.aliceP, e.alice, old); err != nil {
			t.Fatal(err)
		}
		e.deny(e.bob, id, s386Deny{})
		e.refused("half signed", e.session(e.bob), e.bob, old)
		if got := e.request(id).Quorum.ApprovedPeople; got != 0 {
			t.Errorf("the new request has %d signatures, want 0", got)
		}
	})

	t.Run("released", func(t *testing.T) {
		e := newS386Env(t, 2, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		req := e.request(id)
		if _, err := e.approve(e.session(e.bob), e.bob, req); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
		e.deny(e.alice, id, s386Deny{})
		if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
			t.Errorf("after a deny below the number: %s, want released", got)
		}
		e.wantState("below", 1, id, apigen.DenyStateBelow)
		e.deny(e.bob, id, s386Deny{})
		for _, when := range []string{"before combine", "after combine"} {
			if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
				t.Errorf("%s, stopped: %s, want superseded", when, got)
			}
			e.wantState(when, 1, id, apigen.DenyStateStops)
			e.combine(id)
		}
		if next := e.request(id); len(next.Overrules) != 2 {
			t.Errorf("the next request lists %d denies, want 2", len(next.Overrules))
		}
	})

	// The releaser's key is revoked and then someone denies: nothing can count that
	// release any more. The PR reads as denied and the list still works.
	t.Run("released, key revoked, denied", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		if _, err := e.approve(e.session(e.bob), e.bob, e.request(id)); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
		e.passed(2)
		e.revoke(e.bob.credentialID)
		e.deny(e.alice, id, s386Deny{})
		e.record(id, engine.OutcomeHeld, false)
		if d := e.detail(1); d.Denies.State != apigen.DenyStateStops || d.Decision.Denies.State != apigen.DenyStateStops || d.Denies.Items[0].Overruled {
			t.Errorf("getPR = %+v", d.Denies)
		}
		if got := e.listState(1); got != apigen.DenyStateStops {
			t.Errorf("listPRs = %s", got)
		}
		// A read that would have to say who may release it can't.
		e.checkTampered("explainHold", 1)
	})

	t.Run("ids that aren't denies on the commit", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		deny := e.deny(e.alice, id, s386Deny{})
		req := e.request(id)
		for name, overrules := range map[string]string{
			"made up": strings.Repeat("a", 64), "one too many": sortedJoin(deny, strings.Repeat("a", 64)),
		} {
			forged := e.forgeRequest(req, overrules)
			if _, err := e.svc.GetReleaseRequest(e.ctx, e.readP, forged.ReleaseRequestId); !errors.Is(err, api.ErrChainInvalid) {
				t.Errorf("%s: get = %v, want ErrChainInvalid", name, err)
			}
			e.refused(name, e.aliceP, e.alice, forged)
			if next := e.request(id); next.Action.Overrules != deny {
				t.Errorf("%s: the next request overrules %q", name, next.Action.Overrules)
			}
		}
		last := e.request(id)
		e.tamper("events", `UPDATE public.events SET body = replace(convert_from(body,'UTF8'), $1, $2)::bytea WHERE seq = (SELECT created_seq FROM public.release_requests WHERE release_request_id=$3)`,
			deny, strings.Repeat("b", 64), last.ReleaseRequestId)
		if _, err := e.approve(e.aliceP, e.alice, last); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("approve a changed request = %v, want ErrChainInvalid", err)
		}
	})
}

func TestS386_6_IncompleteAuthorsCantRelease(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.seed(1, decisionSeed{Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass})
	e.deny(e.alice, id, s386Deny{})
	req := e.request(id)
	if out := e.explain(e.aliceP, 1); out.Viewer == nil || *out.Viewer != apigen.AuthorsUnknown {
		t.Errorf("viewer = %v, want authors_unknown", out.Viewer)
	}
	before := e.countEvents()
	if _, err := e.approve(e.aliceP, e.alice, req); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("approve = %v, want ErrForbidden", err)
	}
	if after := e.countEvents(); after != before {
		t.Errorf("the refusal recorded %d events", after-before)
	}
	e.wantState("refused", 1, id, apigen.DenyStateStops)
}

// forgeRequest records a request like req that says it overrules something else, as
// an app with a bug would.
func (e *s256Env) forgeRequest(req apigen.ReleaseRequest, overrules string) apigen.ReleaseRequest {
	e.t.Helper()
	id, err := release.NewReleaseRequestID()
	if err != nil {
		e.t.Fatal(err)
	}
	nonce, err := release.NewNonce()
	if err != nil {
		e.t.Fatal(err)
	}
	a := engine.ReleaseAction{
		Action: "release", Org: req.Action.Org, Repo: req.Action.Repo, PR: req.Action.Pr, Head: req.Action.Head, Base: req.Action.Base,
		BaseRef: req.Action.BaseRef, Decision: req.Action.Decision, PolicyHash: req.Action.PolicyHash, Nonce: nonce, Expires: req.Action.Expires, Overrules: overrules,
	}
	tx, err := e.app.Begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer tx.Rollback(e.ctx)
	if _, err := release.NewWriter(release.NewLog()).AppendReleaseRequested(e.ctx, tx, "acme", "app", facts.ReleaseRequested{ReleaseRequestID: id, Action: a}, e.clock.Now()); err != nil {
		e.t.Fatal(err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	digest, err := release.Digest(a)
	if err != nil {
		e.t.Fatal(err)
	}
	return apigen.ReleaseRequest{ReleaseRequestId: id, Digest: digest}
}
