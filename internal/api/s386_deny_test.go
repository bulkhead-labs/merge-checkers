package api_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s386PR(pr int64) api.GetPRParams { return api.GetPRParams{Owner: "acme", Repo: "app", Number: pr} }

func (e *s256Env) beginDeny(p api.Principal, pr int64) apigen.DenyBeginResponse {
	e.t.Helper()
	out, err := e.svc.BeginDeny(e.ctx, p, s386PR(pr), "not safe")
	if err != nil {
		e.t.Fatalf("BeginDeny PR %d: %v", pr, err)
	}
	return out
}

func (e *s256Env) finishDeny(p api.Principal, pr int64, wire facts.ReleaseAssertion) (apigen.DenyFinishResponse, error) {
	return e.svc.FinishDeny(e.ctx, p, s386PR(pr), wire)
}

func (e *s256Env) signDeny(w keyWorld, begin apigen.DenyBeginResponse) facts.ReleaseAssertion {
	e.t.Helper()
	return s58SignWire(e.t, w, begin.Options.Challenge, webauthntest.Mutate{})
}

// denyByKey denies pr through the two calls, as a person does.
func (e *s256Env) denyByKey(p api.Principal, w keyWorld, pr int64) apigen.DenyFinishResponse {
	e.t.Helper()
	out, err := e.finishDeny(p, pr, e.signDeny(w, e.beginDeny(p, pr)))
	if err != nil {
		e.t.Fatalf("FinishDeny PR %d: %v", pr, err)
	}
	return out
}

func (e *s256Env) restart() {
	e.t.Helper()
	producer, err := queue.NewProducer(e.app)
	if err != nil {
		e.t.Fatal(err)
	}
	e.svc = api.NewServiceWithOptions(e.app, api.Options{Now: e.clock.Now, Producer: producer, Blobs: testBlobs(e.t, e.app)})
}

// s386State is everything the two calls can leave behind.
type s386State struct{ Events, Denies, Asserted, Regressions, Nonces, Jobs int }

func (e *s256Env) denyTrace() s386State {
	e.t.Helper()
	var st s386State
	if err := e.admin.QueryRow(e.ctx, `
		SELECT (SELECT count(*) FROM public.events),
		       (SELECT count(*) FROM public.events WHERE type = 'deny.recorded'),
		       (SELECT count(*) FROM public.events WHERE type = 'credential.asserted'),
		       (SELECT count(*) FROM public.events WHERE type = 'credential.counter_regression'),
		       (SELECT count(*) FROM public.nonce_uses),
		       (SELECT count(*) FROM public.river_job)`).
		Scan(&st.Events, &st.Denies, &st.Asserted, &st.Regressions, &st.Nonces, &st.Jobs); err != nil {
		e.t.Fatal(err)
	}
	return st
}

// denyRefused checks that call answers want and leaves nothing behind.
func (e *s256Env) denyRefused(label string, want error, call func() error) {
	e.t.Helper()
	before := e.denyTrace()
	if err := call(); !errors.Is(err, want) {
		e.t.Errorf("%s = %v, want %v", label, err, want)
	}
	if after := e.denyTrace(); after != before {
		e.t.Errorf("%s left %+v, want %+v", label, after, before)
	}
}

func (e *s256Env) keyEvents(fn func(tx pgx.Tx, w *keys.Writer) error) {
	e.t.Helper()
	tx, err := e.app.Begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if err := fn(tx, keys.NewWriter(nil)); err != nil {
		e.t.Fatal(err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		e.t.Fatal(err)
	}
}

// secondKey enrolls another key for w's person.
func (e *s256Env) secondKey(w keyWorld, usableAfter int64, synced bool) keyWorld {
	e.t.Helper()
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1, BackupEligible: synced})
	if err != nil {
		e.t.Fatal(err)
	}
	reg, err := auth.MakeCredential(w.rpID, w.origin, []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		e.t.Fatal(err)
	}
	out := w
	out.auth, out.credentialID = auth, base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	e.keyEvents(func(tx pgx.Tx, kw *keys.Writer) error {
		_, err := kw.EnrollCredential(e.ctx, tx, "acme", "init", facts.CredentialEnrolled{
			CredentialID: out.credentialID, PersonID: w.personID, Alg: facts.AlgES256,
			PublicKey: base64.RawURLEncoding.EncodeToString(reg.SPKI), AAGUID: hex.EncodeToString(reg.AAGUID[:]),
			BackupEligible: synced, UsableAfter: usableAfter,
		})
		return err
	})
	return out
}

func TestS386_1_DenyHeldPassedReleasedCheckingAndSecondPR(t *testing.T) {
	const onCommit2 = 2
	for name, tc := range map[string]struct {
		pr    int64
		setup func(e *s256Env)
	}{
		"held":     {1, func(e *s256Env) { e.seed(1, decisionSeed{InitiatorsComplete: true}) }},
		"passed":   {1, func(e *s256Env) { e.passed(1) }},
		"released": {1, func(e *s256Env) { e.combine(e.seedSigned(1)) }},
		"checking": {1, func(e *s256Env) {
			e.seed(1, decisionSeed{InitiatorsComplete: true, SkipRecorded: true, SkipVerdict: true})
		}},
		"no decision": {1, func(e *s256Env) { e.snapshot(1, func(*facts.PRSnapshot) {}) }},
		"second PR without a decision": {3, func(e *s256Env) {
			e.passed(onCommit2)
			e.snapshot(3, func(s *facts.PRSnapshot) { s.Head = fmt.Sprintf("%040x", onCommit2) })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS386Env(t, 0, nil)
			tc.setup(e)
			before := e.denyTrace()
			begin := e.beginDeny(e.aliceP, tc.pr)
			if after := e.denyTrace(); after != before {
				t.Errorf("begin left %+v, want %+v", after, before)
			}
			if got := e.detail(tc.pr).Denies.State; got != apigen.DenyStateNone {
				t.Errorf("begun deny reads as %s, want none", got)
			}
			if a := begin.Action; a.Action != "deny" || a.Pr != tc.pr || a.Reason != "not safe" || a.PolicyHash != e.policyHash ||
				a.Head != e.detail(tc.pr).Snapshot.HeadSha || begin.ExpiresAt.Unix() != a.Expires || a.Expires != e.clock.Now().Unix()+300 {
				t.Errorf("action = %+v", a)
			}
			if raw, err := hex.DecodeString(begin.DenyId); err != nil || base64.RawURLEncoding.EncodeToString(raw) != begin.Options.Challenge {
				t.Errorf("challenge %s is not the digest %s", begin.Options.Challenge, begin.DenyId)
			}
			if ids := begin.Options.AllowCredentialIds; ids == nil || !slices.Equal(*ids, []string{e.alice.credentialID}) {
				t.Errorf("allowed keys = %v, want alice's", ids)
			}

			done, err := e.finishDeny(e.aliceP, tc.pr, e.signDeny(e.alice, begin))
			if err != nil {
				t.Fatal(err)
			}
			want := before
			want.Events, want.Denies, want.Asserted, want.Nonces, want.Jobs = want.Events+2, want.Denies+1, want.Asserted+1, want.Nonces+1, want.Jobs+1
			if after := e.denyTrace(); after != want {
				t.Errorf("finish left %+v, want %+v", after, want)
			}
			var purpose, action, kind string
			if err := e.admin.QueryRow(e.ctx, `SELECT purpose, action FROM public.nonce_uses WHERE nonce = $1`, begin.Action.Nonce).Scan(&purpose, &action); err != nil {
				t.Fatal(err)
			}
			if err := e.admin.QueryRow(e.ctx, `SELECT kind FROM public.river_job ORDER BY id DESC LIMIT 1`).Scan(&kind); err != nil {
				t.Fatal(err)
			}
			if done.DenyId != begin.DenyId || action != done.DenyId || purpose != facts.PurposeDeny || kind != "deny.apply" {
				t.Errorf("deny %s, key use %s for %s, job %s; want deny %s, purpose deny and deny.apply", done.DenyId, purpose, action, kind, begin.DenyId)
			}

			// A new process reads the same from the log alone.
			e.restart()
			d := e.detail(tc.pr).Denies
			if d.State != apigen.DenyStateStops || len(d.Items) != 1 || d.Items[0].DenyId != done.DenyId || d.Items[0].PersonId != e.alice.personID ||
				d.Items[0].Reason != "not safe" || d.Items[0].Pr != tc.pr || !d.Items[0].At.Equal(done.At) || d.Items[0].Overruled {
				t.Errorf("getPR denies = %+v", d)
			}
			if tc.pr != 1 && e.detail(onCommit2).Denies.State != apigen.DenyStateStops {
				t.Error("the other PR on the commit doesn't show the deny")
			}
		})
	}
}

// A real deny goes through every state a release can bring it to.
func TestS386_1_DenyReleaseAndDenyAgain(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.passed(1)
	first := e.denyByKey(e.aliceP, e.alice, 1)
	e.wantState("denied", 1, id, apigen.DenyStateStops)
	e.combine(id)
	e.wantState("denied and recorded", 1, id, apigen.DenyStateStops)

	bobP := e.session(e.bob)
	req := e.request(id)
	if !slices.Equal(overruleIDs(req), []string{first.DenyId}) {
		t.Fatalf("overrules = %v, want %s", overruleIDs(req), first.DenyId)
	}
	if _, err := e.approve(bobP, e.bob, req); err != nil {
		t.Fatal(err)
	}
	e.combine(id)
	e.wantState("overruled", 1, id, apigen.DenyStateOverruled)

	second := e.denyByKey(e.aliceP, e.alice, 1)
	e.wantState("denied again", 1, id, apigen.DenyStateStops)
	e.combine(id)
	req = e.request(id)
	if req.Action.Overrules != sortedJoin(first.DenyId, second.DenyId) {
		t.Errorf("overrules = %s, want both denies", req.Action.Overrules)
	}
	if _, err := e.approve(bobP, e.bob, req); err != nil {
		t.Fatal(err)
	}
	e.wantState("overruled again", 1, id, apigen.DenyStateOverruled)
	// The deny stays for the next commit, so the same person has nothing to add.
	e.snapshot(1, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("a", 40) })
	if got := e.detail(1).Denies.State; got != apigen.DenyStateStops {
		t.Errorf("after a push = %s, want stops", got)
	}
	e.denyRefused("a deny that still stands", api.ErrInvalidState, func() error {
		_, err := e.svc.BeginDeny(e.ctx, e.aliceP, s386PR(1), "again")
		return err
	})
}

func TestS386_1_TwoPeopleNeeded(t *testing.T) {
	e := newS386Env(t, 2, nil)
	id := e.passed(1)
	e.denyByKey(e.aliceP, e.alice, 1)
	e.wantState("one of two", 1, id, apigen.DenyStateBelow)
	e.denyRefused("the same person again", api.ErrInvalidState, func() error {
		_, err := e.svc.BeginDeny(e.ctx, e.aliceP, s386PR(1), "again")
		return err
	})
	e.denyByKey(e.session(e.bob), e.bob, 1)
	e.wantState("two of two", 1, id, apigen.DenyStateStops)
}

// denyFromEach denies the commit of decision id as w from each PR from..to, all of
// which point at it.
func (e *s256Env) denyFromEach(w keyWorld, id string, from, to int64) (ids []string) {
	e.t.Helper()
	head := e.head(id)
	for pr := from; pr <= to; pr++ {
		e.snapshot(pr, func(s *facts.PRSnapshot) { s.Head = head })
		ids = append(ids, e.deny(w, id, s386Deny{raw: true, pr: pr}))
	}
	return ids
}

// The limit is each person's own: whatever one person signed, another person on the
// list can still deny, and a release still lists and overrules every deny.
func TestS386_1_NobodyUsesUpAnotherPersonsDenies(t *testing.T) {
	const limit = 64
	atCommit := func(e *s256Env, id string) func(*facts.PRSnapshot) {
		head := e.head(id)
		return func(s *facts.PRSnapshot) { s.Head = head }
	}
	refused := func(e *s256Env, label string, p api.Principal, pr int64) {
		e.t.Helper()
		e.denyRefused(label, api.ErrInvalidState, func() error {
			_, err := e.svc.BeginDeny(e.ctx, p, s386PR(pr), "x")
			return err
		})
	}
	release := func(e *s256Env, id string, want []string) {
		e.t.Helper()
		req := e.request(id)
		if got := overruleIDs(req); req.Action.Overrules != sortedJoin(want...) || !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want))) {
			e.t.Fatalf("request lists %d denies, want all %d", len(got), len(want))
		}
		if done, err := e.approve(e.session(e.bob), e.bob, req); err != nil || done.Status != apigen.ReleaseRequestStatusReleased {
			e.t.Fatalf("approve = %s, %v", done.Status, err)
		}
		e.combine(id)
		e.wantState("released", 1, id, apigen.DenyStateOverruled)
	}

	t.Run("two needed", func(t *testing.T) {
		e := newS386VolumeEnv(t, 2)
		id := e.passed(1)
		ids := e.denyFromEach(e.alice, id, 1, limit-1)
		e.snapshot(limit, atCommit(e, id))
		ids = append(ids, e.denyByKey(e.aliceP, e.alice, limit).DenyId)
		e.snapshot(limit+1, atCommit(e, id))
		refused(e, "alice's 65th", e.aliceP, limit+1)
		e.wantViewerDeny("alice's 65th", e.aliceP, limit+1, apigen.ViewerDenyDenyLimit)
		if d := e.detail(1).Denies; d.State != apigen.DenyStateBelow || d.People != 1 || len(d.Items) != limit {
			t.Fatalf("denies = %s by %d people, %d in all; want below by 1, %d", d.State, d.People, len(d.Items), limit)
		}
		ids = append(ids, e.denyByKey(e.session(e.bob), e.bob, 1).DenyId)
		e.wantState("bob denied too", 1, id, apigen.DenyStateStops)
		e.combine(id)
		release(e, id, ids)
	})

	t.Run("after a release overruled them", func(t *testing.T) {
		e := newS386VolumeEnv(t, 0)
		id := e.passed(1)
		ids := e.denyFromEach(e.alice, id, 1, limit)
		e.combine(id)
		release(e, id, ids)
		// Bob, from a PR that alice denied, and then alice herself.
		ids = append(ids, e.denyByKey(e.session(e.bob), e.bob, 1).DenyId)
		e.wantState("bob denied", 1, id, apigen.DenyStateStops)
		e.combine(id)
		release(e, id, ids)
		ids = append(ids, e.denyByKey(e.aliceP, e.alice, 1).DenyId)
		e.wantState("alice denied again", 1, id, apigen.DenyStateStops)
		e.combine(id)
		release(e, id, ids)
	})

	t.Run("the limit is reached between begin and finish", func(t *testing.T) {
		e := newS386VolumeEnv(t, 0)
		id := e.passed(1)
		e.denyFromEach(e.alice, id, 2, limit)
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.denyFromEach(e.alice, id, limit+1, limit+1)
		e.denyRefused("finish", api.ErrInvalidState, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	})

	// Whoever pushes other PRs that alice denied to this commit doesn't use up hers.
	t.Run("denied pull requests pushed to one commit", func(t *testing.T) {
		e := newS386VolumeEnv(t, 0)
		id := e.passed(1)
		other := e.passed(500)
		e.denyFromEach(e.alice, other, 2, limit+1)
		move := atCommit(e, id)
		for pr := int64(2); pr <= limit+1; pr++ {
			e.snapshot(pr, move)
		}
		e.denyByKey(e.aliceP, e.alice, 1)
		if d := e.detail(1).Denies; d.State != apigen.DenyStateStops || len(d.Items) != limit+1 {
			t.Errorf("denies = %s, %d in all; want stops, %d", d.State, len(d.Items), limit+1)
		}
	})
}

// One person's open denies, over however many sessions, never push out another's.
func TestS386_3_ManySessionsDontBlockOthers(t *testing.T) {
	e := newS386Env(t, 0, nil)
	e.passed(1)
	bobP := e.session(e.bob)
	bobs := e.beginDeny(bobP, 1)
	first := e.beginDeny(e.aliceP, 1)
	for range 17 {
		e.clock.Advance(time.Second)
		e.beginDeny(e.session(e.alice), 1)
	}
	wire := e.signDeny(e.alice, first)
	e.denyRefused("alice's oldest", api.ErrDenyRestart, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	if _, err := e.finishDeny(bobP, 1, e.signDeny(e.bob, bobs)); err != nil {
		t.Errorf("bob's deny: %v", err)
	}
}

func TestS386_2_Refused(t *testing.T) {
	begin := func(e *s256Env, p api.Principal, pr int64, reason string) func() error {
		return func() error { _, err := e.svc.BeginDeny(e.ctx, p, s386PR(pr), reason); return err }
	}
	t.Run("begin", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		e.passed(1)
		e.denyRefused("read token", api.ErrInsufficientScope, begin(e, e.readP, 1, "x"))
		e.denyRefused("propose token", api.ErrInsufficientScope, begin(e, e.proposeP, 1, "x"))
		for name, reason := range map[string]string{
			"empty": "", "spaces": "   ", "501 characters": strings.Repeat("é", 501), "line break": "a\nb",
			"direction character": "a\u202eb", "zero width": "a\u200bb", "not UTF-8": "a\xff",
		} {
			e.denyRefused("reason: "+name, api.ErrInvalidParameter, begin(e, e.aliceP, 1, reason))
		}
		e.denyRefused("unknown PR", api.ErrNotFound, begin(e, e.aliceP, 99, "x"))
		e.denyRefused("PR 0", api.ErrInvalidParameter, begin(e, e.aliceP, 0, "x"))
		e.denyRefused("another org", api.ErrNotFound, func() error {
			_, err := e.svc.BeginDeny(e.ctx, e.aliceP, api.GetPRParams{Owner: "other", Repo: "app", Number: 1}, "x")
			return err
		})
		if _, err := e.svc.BeginDeny(e.ctx, e.aliceP, s386PR(1), strings.Repeat("é", 500)); err != nil {
			t.Errorf("500 characters: %v", err)
		}
		e.denyByKey(e.aliceP, e.alice, 1)
		e.denyRefused("repeat", api.ErrInvalidState, begin(e, e.aliceP, 1, "x"))
	})
	t.Run("not on the list", func(t *testing.T) {
		e := newS256Env(t, s256Opts{policy: func(p *engine.Policy, _, bob string) { p.Release.Approvers = []string{bob} }})
		e.passed(1)
		e.denyRefused("begin", api.ErrForbidden, begin(e, e.aliceP, 1, "x"))
	})
	for name, tc := range map[string]struct {
		alice keyWorldOpts
		rule  func(r *engine.ReleaseRule)
		want  error
	}{
		"waiting key":       {keyWorldOpts{UsableAfter: testBaseTime.Unix() + 100}, func(*engine.ReleaseRule) {}, api.ErrDenyKeyWaiting},
		"synced key":        {keyWorldOpts{BackupEligible: true}, func(r *engine.ReleaseRule) { r.AllowSyncedPasskeys = false }, api.ErrForbidden},
		"unlisted model":    {keyWorldOpts{}, func(r *engine.ReleaseRule) { r.AAGUIDs = []string{strings.Repeat("61", 16)} }, api.ErrForbidden},
		"waiting and wrong": {keyWorldOpts{BackupEligible: true, UsableAfter: testBaseTime.Unix() + 100}, func(r *engine.ReleaseRule) { r.AllowSyncedPasskeys = false }, api.ErrForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS256Env(t, s256Opts{alice: tc.alice, policy: func(p *engine.Policy, _, _ string) { tc.rule(&p.Release) }})
			e.passed(1)
			e.denyRefused("begin", tc.want, begin(e, e.aliceP, 1, "x"))
		})
	}
	t.Run("no base branch", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		e.snapshot(1, func(s *facts.PRSnapshot) { s.BaseRef = "" })
		e.denyRefused("begin", api.ErrInvalidState, begin(e, e.aliceP, 1, "x"))
		// Too long for a check name, but the PR may be moved to another branch.
		e.snapshot(1, func(s *facts.PRSnapshot) { s.BaseRef = strings.Repeat("b", 300) })
		e.denyByKey(e.aliceP, e.alice, 1)
		e.snapshot(1, func(*facts.PRSnapshot) {})
		if got := e.detail(1).Denies.State; got != apigen.DenyStateStops {
			t.Errorf("after moving to main = %s, want stops", got)
		}
	})
	t.Run("damaged facts", func(t *testing.T) {
		for _, typ := range []string{facts.TypePRSnapshot, facts.TypePolicyVersion, facts.TypeGateRPConfigured} {
			e := newS386Env(t, 0, nil)
			e.passed(1)
			wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
			e.tamper("events", `UPDATE public.events SET hash = sha256('x') WHERE type = $1`, typ)
			e.denyRefused(typ+" begin", api.ErrChainInvalid, begin(e, e.aliceP, 1, "x"))
			e.denyRefused(typ+" finish", api.ErrChainInvalid, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
		}
	})
	t.Run("a damaged deny", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.passed(1)
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.deny(e.bob, id, s386Deny{badSig: true})
		e.denyRefused("finish", api.ErrChainInvalid, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
		e.denyRefused("begin", api.ErrChainInvalid, begin(e, e.aliceP, 1, "x"))
	})
}

// Only the caller's own accepted key, over exactly the begun deny, records one.
func TestS386_2_SignatureRefused(t *testing.T) {
	e := newS386Env(t, 0, func(p *engine.Policy) { p.Release.AllowSyncedPasskeys = false })
	held := e.seed(1, decisionSeed{InitiatorsComplete: true})
	now := e.clock.Now().Unix()
	waiting, synced, revoked := e.secondKey(e.alice, now+3600, false), e.secondKey(e.alice, 0, true), e.secondKey(e.alice, 0, false)
	spare := e.secondKey(e.alice, 0, false)
	e.revoke(revoked.credentialID)
	req := e.request(held)

	begin := e.beginDeny(e.aliceP, 1)
	ids := slices.Clone(*begin.Options.AllowCredentialIds)
	want := []string{e.alice.credentialID, spare.credentialID}
	slices.Sort(ids)
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("allowed keys = %v, want the two accepted ones %v", ids, want)
	}

	no, other := false, "https://evil.example.com"
	zeros := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for name, sign := range map[string]func(b apigen.DenyBeginResponse) facts.ReleaseAssertion{
		"bob's key":   func(b apigen.DenyBeginResponse) facts.ReleaseAssertion { return e.signDeny(e.bob, b) },
		"waiting key": func(b apigen.DenyBeginResponse) facts.ReleaseAssertion { return e.signDeny(waiting, b) },
		"synced key":  func(b apigen.DenyBeginResponse) facts.ReleaseAssertion { return e.signDeny(synced, b) },
		"revoked key": func(b apigen.DenyBeginResponse) facts.ReleaseAssertion { return e.signDeny(revoked, b) },
		"another challenge": func(apigen.DenyBeginResponse) facts.ReleaseAssertion {
			return s58SignWire(t, e.alice, zeros, webauthntest.Mutate{})
		},
		"a release": func(apigen.DenyBeginResponse) facts.ReleaseAssertion {
			return s58SignWire(t, e.alice, req.Digest, webauthntest.Mutate{})
		},
		"an earlier deny": func(apigen.DenyBeginResponse) facts.ReleaseAssertion { return e.signDeny(e.alice, begin) },
		"no user check": func(b apigen.DenyBeginResponse) facts.ReleaseAssertion {
			return s58SignWire(t, e.alice, b.Options.Challenge, webauthntest.Mutate{UV: &no})
		},
		"another website": func(b apigen.DenyBeginResponse) facts.ReleaseAssertion {
			return s58SignWire(t, e.alice, b.Options.Challenge, webauthntest.Mutate{Origin: &other})
		},
		"a wrong signature": func(b apigen.DenyBeginResponse) facts.ReleaseAssertion {
			return s58SignWire(t, e.alice, b.Options.Challenge, webauthntest.Mutate{SignWithAnotherKey: true})
		},
		"someone's key name": func(b apigen.DenyBeginResponse) facts.ReleaseAssertion {
			w := e.signDeny(e.bob, b)
			w.CredentialID = e.alice.credentialID
			return w
		},
	} {
		wire := sign(e.beginDeny(e.aliceP, 1))
		e.denyRefused(name, api.ErrForbidden, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	}
	wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
	wire.Signature = "!"
	e.denyRefused("malformed", api.ErrInvalidParameter, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })

	// The signature over a deny is no use anywhere else.
	begin = e.beginDeny(e.aliceP, 1)
	wire = e.signDeny(e.alice, begin)
	e.denyRefused("a deny as a release", api.ErrForbidden, func() error {
		_, err := e.svc.ApproveReleaseRequest(e.ctx, e.aliceP, req.ReleaseRequestId, wire, "")
		return err
	})
	// A regressed counter is the one refusal that is recorded, and only that.
	zero := uint32(0)
	before := e.denyTrace()
	if _, err := e.finishDeny(e.aliceP, 1, s58SignWire(t, e.alice, begin.Options.Challenge, webauthntest.Mutate{Counter: &zero})); !errors.Is(err, api.ErrForbidden) {
		t.Errorf("counter regression = %v, want ErrForbidden", err)
	}
	before.Events, before.Regressions = before.Events+1, before.Regressions+1
	if after := e.denyTrace(); after != before {
		t.Errorf("counter regression left %+v, want %+v", after, before)
	}
	// Any accepted key of the person will do, not only the one signed in with.
	e.denyByKey(e.aliceP, spare, 1)
	e.wantState("after every refusal", 1, held, apigen.DenyStateStops)
}

func TestS386_3_PendingDeny(t *testing.T) {
	restart := func(e *s256Env, label string, p api.Principal, pr int64, wire facts.ReleaseAssertion) {
		e.t.Helper()
		e.denyRefused(label, api.ErrDenyRestart, func() error { _, err := e.finishDeny(p, pr, wire); return err })
	}
	run := func(name string, fn func(t *testing.T, e *s256Env)) {
		t.Run(name, func(t *testing.T) {
			e := newS386Env(t, 0, nil)
			e.passed(1)
			fn(t, e)
		})
	}
	run("never begun", func(t *testing.T, e *s256Env) {
		restart(e, "finish", e.aliceP, 1, s58SignWire(t, e.alice, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), webauthntest.Mutate{}))
	})
	run("expired", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.clock.Advance(5 * time.Minute)
		restart(e, "after 5 minutes", e.aliceP, 1, wire)
		wire = e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.clock.Advance(5*time.Minute - time.Second)
		if _, err := e.finishDeny(e.aliceP, 1, wire); err != nil {
			t.Errorf("a second before it runs out: %v", err)
		}
	})
	run("used", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		if _, err := e.finishDeny(e.aliceP, 1, wire); err != nil {
			t.Fatal(err)
		}
		restart(e, "again", e.aliceP, 1, wire)
	})
	run("used by a wrong signature", func(t *testing.T, e *s256Env) {
		begin := e.beginDeny(e.aliceP, 1)
		wrong := s58SignWire(t, e.alice, begin.Options.Challenge, webauthntest.Mutate{SignWithAnotherKey: true})
		e.denyRefused("wrong", api.ErrForbidden, func() error { _, err := e.finishDeny(e.aliceP, 1, wrong); return err })
		restart(e, "right", e.aliceP, 1, e.signDeny(e.alice, begin))
	})
	run("another session, person or PR", func(t *testing.T, e *s256Env) {
		e.passed(2)
		otherP, bobP := e.session(e.alice), e.session(e.bob)
		begin := e.beginDeny(e.aliceP, 1)
		restart(e, "same person, another browser", otherP, 1, e.signDeny(e.alice, begin))
		restart(e, "another person with the begun action", bobP, 1, e.signDeny(e.bob, begin))
		restart(e, "another PR's path", e.aliceP, 2, e.signDeny(e.alice, begin))
		begin = e.beginDeny(e.aliceP, 1)
		e.denyRefused("another repo's path", api.ErrDenyRestart, func() error {
			_, err := e.svc.FinishDeny(e.ctx, e.aliceP, api.GetPRParams{Owner: "acme", Repo: "other", Number: 1}, e.signDeny(e.alice, begin))
			return err
		})
		// Bob's own deny is untouched by what alice does.
		bobs := e.beginDeny(bobP, 2)
		e.denyByKey(e.aliceP, e.alice, 1)
		if _, err := e.finishDeny(bobP, 2, e.signDeny(e.bob, bobs)); err != nil {
			t.Errorf("bob's own deny: %v", err)
		}
	})
	run("restart", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.restart()
		restart(e, "finish", e.aliceP, 1, wire)
		e.denyByKey(e.aliceP, e.alice, 1)
	})
	run("a second begin replaces the first", func(t *testing.T, e *s256Env) {
		first := e.beginDeny(e.aliceP, 1)
		second := e.beginDeny(e.aliceP, 1)
		if first.DenyId == second.DenyId || first.Action.Nonce == second.Action.Nonce {
			t.Error("two begins gave the same action")
		}
		e.denyRefused("the first", api.ErrForbidden, func() error { _, err := e.finishDeny(e.aliceP, 1, e.signDeny(e.alice, first)); return err })
	})
	run("rules change", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.newPolicy()
		e.denyRefused("finish", api.ErrConflict, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	})
	run("taken off the list", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		p := e.policy
		p.Release.Approvers = []string{e.bob.personID}
		appendAPIApp(t, e.ctx, e.app, "acme", events.Draft{
			Type: facts.TypePolicyVersion, Actor: "init", Subject: engine.HashPolicy(p), Payload: facts.PolicyVersion{Policy: p},
		})
		e.denyRefused("finish", api.ErrConflict, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
		e.denyRefused("begin", api.ErrForbidden, func() error { _, err := e.svc.BeginDeny(e.ctx, e.aliceP, s386PR(1), "x"); return err })
	})
	run("push", func(t *testing.T, e *s256Env) {
		begin := e.beginDeny(e.aliceP, 1)
		e.snapshot(1, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("a", 40) })
		if _, err := e.finishDeny(e.aliceP, 1, e.signDeny(e.alice, begin)); err != nil {
			t.Fatalf("finish after a push: %v", err)
		}
		d := e.detail(1)
		if d.Denies.State != apigen.DenyStateStops || d.Snapshot.HeadSha == begin.Action.Head || d.History[0].DenyState != apigen.DenyStateStops {
			t.Errorf("new commit %s, old commit %s; want both denied", d.Denies.State, d.History[0].DenyState)
		}
	})
	run("denied in another browser meanwhile", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.denyByKey(e.session(e.alice), e.alice, 1)
		e.denyRefused("finish", api.ErrInvalidState, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	})
	run("twice at once", func(t *testing.T, e *s256Env) {
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		before := e.denyTrace()
		errs := make([]error, 4)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { _, errs[i] = e.finishDeny(e.aliceP, 1, wire) })
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			if err == nil {
				ok++
			} else if !errors.Is(err, api.ErrDenyRestart) {
				t.Errorf("a losing call = %v, want ErrDenyRestart", err)
			}
		}
		if got := e.denyTrace(); ok != 1 || got.Denies != before.Denies+1 || got.Events != before.Events+2 {
			t.Errorf("%d succeeded and left %+v after %+v, want one deny", ok, got, before)
		}
	})
	for name, end := range map[string]func(e *s256Env, tx pgx.Tx) error{
		"signed out while waiting for the lock": func(e *s256Env, tx pgx.Tx) error {
			_, err := keys.NewWriter(nil).EndSession(e.ctx, tx, "acme", e.alice.personID, e.aliceP.SessionID)
			return err
		},
		"key revoked while waiting for the lock": func(e *s256Env, tx pgx.Tx) error {
			_, err := keys.NewWriter(nil).RevokeCredential(e.ctx, tx, "acme", "init", e.alice.credentialID)
			return err
		},
	} {
		run(name, func(t *testing.T, e *s256Env) {
			wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
			before := e.denyTrace()
			tx, err := e.app.Begin(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if err := end(e, tx); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { _, err := e.finishDeny(e.aliceP, 1, wire); done <- err }()
			for waiting, deadline := false, time.Now().Add(20*time.Second); !waiting; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the call never waited for the lock")
				}
				if err := e.admin.QueryRow(e.ctx, `SELECT count(*) > 0 FROM pg_stat_activity
					WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(e.ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, api.ErrUnauthenticated) {
				t.Errorf("finish = %v, want ErrUnauthenticated", err)
			}
			before.Events++ // the sign-out or revoke itself
			if after := e.denyTrace(); after != before {
				t.Errorf("left %+v, want %+v", after, before)
			}
		})
	}
}

func TestS386_4_FailedWriteRecordsNothing(t *testing.T) {
	for _, at := range []string{"statement", "commit"} {
		t.Run(at, func(t *testing.T) {
			e := newS386Env(t, 0, nil)
			id := e.passed(1)
			exec := func(sql string) {
				t.Helper()
				if _, err := e.admin.Exec(e.ctx, sql); err != nil {
					t.Fatal(err)
				}
			}
			exec(`CREATE FUNCTION public.s386_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 's386'; END $$`)
			timing, each := `CREATE TRIGGER s386_fail BEFORE INSERT`, ``
			if at == "commit" {
				timing, each = `CREATE CONSTRAINT TRIGGER s386_fail AFTER INSERT`, `DEFERRABLE INITIALLY DEFERRED`
			}
			for _, where := range [][2]string{
				{"events", `NEW.type = 'credential.asserted'`}, {"events", `NEW.type = 'deny.recorded'`}, {"river_job", `NEW.kind = 'deny.apply'`},
			} {
				wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
				before := e.denyTrace()
				exec(timing + ` ON public.` + where[0] + ` ` + each + ` FOR EACH ROW WHEN (` + where[1] + `) EXECUTE FUNCTION public.s386_fail()`)
				if out, err := e.finishDeny(e.aliceP, 1, wire); err == nil {
					t.Errorf("%s: finish = %+v, want an error", where[1], out)
				}
				exec(`DROP TRIGGER s386_fail ON public.` + where[0])
				if after := e.denyTrace(); after != before {
					t.Errorf("%s left %+v, want %+v", where[1], after, before)
				}
				e.wantState(where[1], 1, id, apigen.DenyStateNone)
				e.denyRefused("the same signature after a failure", api.ErrDenyRestart, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
			}
			// The key still works.
			e.denyByKey(e.aliceP, e.alice, 1)
			e.wantState("in the end", 1, id, apigen.DenyStateStops)
		})
	}
	// The deny is judged as a whole after its assertion is written. This one fails
	// there: the gate doesn't end a removed person's session yet (#236).
	t.Run("the deny does not verify", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		e.passed(1)
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		appendAPIApp(t, e.ctx, e.app, "acme", events.Draft{
			Type: facts.TypePersonRemoved, Actor: "app", Subject: e.alice.personID,
			Payload: facts.PersonRemoved{
				PersonID: e.alice.personID, PreviousSeq: 2, RevokedCredentialIDs: []string{}, ProposalID: "prp_" + strings.Repeat("a", 32),
				Authority: facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
			},
		})
		e.denyRefused("finish", api.ErrChainInvalid, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	})
	t.Run("no queue", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		e.passed(1)
		e.svc = api.NewServiceWithOptions(e.app, api.Options{Now: e.clock.Now})
		wire := e.signDeny(e.alice, e.beginDeny(e.aliceP, 1))
		e.denyRefused("finish", api.ErrInternal, func() error { _, err := e.finishDeny(e.aliceP, 1, wire); return err })
	})
}

// Someone who worked on the PR may deny it, and so may anyone on the list when the
// gate doesn't know who did.
func TestS386_6_IncompleteAuthorsCanDeny(t *testing.T) {
	for name, seed := range map[string]decisionSeed{
		"incomplete":   {},
		"worked on it": {InitiatorsComplete: true, Initiators: []int64{s256Alice}},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS386Env(t, 0, nil)
			seed.Outcome, seed.VerdictKind = engine.OutcomeApproved, engine.VerdictPass
			id := e.seed(1, seed)
			e.denyByKey(e.aliceP, e.alice, 1)
			e.wantState("denied", 1, id, apigen.DenyStateStops)
			req := e.request(id)
			before := e.denyTrace()
			if _, err := e.approve(e.aliceP, e.alice, req); !errors.Is(err, api.ErrForbidden) {
				t.Errorf("alice's release = %v, want ErrForbidden", err)
			}
			if after := e.denyTrace(); after != before {
				t.Errorf("the refused release left %+v, want %+v", after, before)
			}
		})
	}
}
