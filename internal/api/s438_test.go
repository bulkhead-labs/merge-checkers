package api_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// s438Env has the admins alice and bob, who each can approve alone, and carol,
// who is a member. A change waits for delay after it was suggested.
type s438Env struct {
	*s359Env
	bob, carol keyWorld
	bobP       api.Principal
}

func newS438Env(t *testing.T, delay time.Duration, mutate func(*engine.Policy), bob extraKeyOpts) *s438Env {
	t.Helper()
	base := s359Governance(func(g *engine.Governance) {
		g.AdminQuorum, g.ChangeDelaySeconds = intPtrAPI(1), intPtrAPI(int(delay/time.Second))
	}, s359Both)
	e := &s438Env{s359Env: newS359Env(t, s58Options{extra: []extraKeyOpts{bob, s359Carol}, policy: func(e *s58Env) engine.Policy {
		p := base(e)
		if mutate != nil {
			mutate(&p)
		}
		return p
	}})}
	e.bob, e.carol = e.extras[0], e.extras[1]
	e.bobP = e.sessionFor(e.bob)
	return e
}

func (e *s438Env) propose(in proposals.ActionRequest) apigen.Proposal {
	e.t.Helper()
	v, created, err := e.svc.CreateProposal(e.ctx, e.proposeP, in, "")
	if err != nil || !created {
		e.t.Fatalf("CreateProposal %s: created=%v, %v", in.Type, created, err)
	}
	return v
}

func (e *s438Env) addPerson() apigen.Proposal {
	e.t.Helper()
	return e.propose(proposals.ActionRequest{Type: "person.add", GitHubLogin: "erin", Roles: []string{facts.RoleMember}})
}

// rules is a rules change that leaves admins in charge.
func (e *s438Env) rules(admins ...keyWorld) proposals.ActionRequest {
	p, g := e.policy, *e.policy.Governance
	g.Admins = nil
	for _, w := range admins {
		g.Admins = append(g.Admins, w.personID)
	}
	slices.Sort(g.Admins)
	p.Governance, p.Release.RequestTTLSeconds = &g, 1800
	return proposals.ActionRequest{Type: "policy.change", Policy: &p}
}

func (e *s438Env) beginReject(p api.Principal, id string) apigen.RejectBeginResponse {
	e.t.Helper()
	out, err := e.svc.BeginRejectProposal(e.ctx, p, id)
	if err != nil {
		e.t.Fatalf("BeginRejectProposal: %v", err)
	}
	return out
}

func (e *s438Env) signReject(w keyWorld, b apigen.RejectBeginResponse) facts.ReleaseAssertion {
	e.t.Helper()
	return s58SignWire(e.t, w, b.Options.Challenge, webauthntest.Mutate{})
}

func (e *s438Env) finishReject(p api.Principal, id string, wire facts.ReleaseAssertion) error {
	_, err := e.svc.FinishRejectProposal(e.ctx, p, id, wire)
	return err
}

func (e *s438Env) reject(p api.Principal, w keyWorld, id string) apigen.Proposal {
	e.t.Helper()
	out, err := e.svc.FinishRejectProposal(e.ctx, p, id, e.signReject(w, e.beginReject(p, id)))
	if err != nil {
		e.t.Fatalf("FinishRejectProposal: %v", err)
	}
	return out
}

func (e *s438Env) get(id string) apigen.Proposal {
	e.t.Helper()
	v, err := e.svc.GetProposal(e.ctx, e.readP, id)
	if err != nil {
		e.t.Fatalf("GetProposal: %v", err)
	}
	return v
}

func (e *s438Env) wantStatus(label, id string, want apigen.ProposalStatus) {
	e.t.Helper()
	if got := e.get(id).Status; got != want {
		e.t.Errorf("%s: status = %s, want %s", label, got, want)
	}
}

// refused checks that call answers want and leaves nothing behind.
func (e *s438Env) refused(label string, want error, call func() error) {
	e.t.Helper()
	before := e.state()
	s359Want(e.t, label, call(), want)
	e.wantState(label, before)
}

func (e *s438Env) beginRefused(label string, want error, p api.Principal, id string) {
	e.t.Helper()
	e.refused(label, want, func() error { _, err := e.svc.BeginRejectProposal(e.ctx, p, id); return err })
}

func (e *s438Env) finishRefused(label string, want error, p api.Principal, id string, wire facts.ReleaseAssertion) {
	e.t.Helper()
	e.refused(label, want, func() error { return e.finishReject(p, id, wire) })
}

func (e *s438Env) approveRefused(label string, want error, id, digest string) {
	e.t.Helper()
	wire := s58SignWire(e.t, e.admin, digest, webauthntest.Mutate{})
	e.refused(label, want, func() error { _, err := e.svc.ApproveProposal(e.ctx, e.sessionP, id, wire, ""); return err })
}

func (e *s438Env) lastEvents(n int) []string {
	e.t.Helper()
	rows, err := e.adminPool.Query(e.ctx, `SELECT type FROM (SELECT type, seq FROM public.events ORDER BY seq DESC LIMIT $1) t ORDER BY seq`, n)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func TestS377_1_RejectClosesEveryKindOfChange(t *testing.T) {
	for name, in := range map[string]func(e *s438Env) proposals.ActionRequest{
		"policy.change": func(e *s438Env) proposals.ActionRequest { return e.rules(e.admin, e.bob) },
		"person.add": func(*s438Env) proposals.ActionRequest {
			return proposals.ActionRequest{Type: "person.add", GitHubLogin: "erin", Roles: []string{facts.RoleMember}}
		},
		"key.enroll": func(e *s438Env) proposals.ActionRequest {
			return proposals.ActionRequest{Type: "key.enroll", PersonID: e.admin.personID}
		},
		"key.revoke": func(e *s438Env) proposals.ActionRequest {
			return proposals.ActionRequest{Type: "key.revoke", CredentialID: e.bob.credentialID}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS438Env(t, 0, nil, s359Bob)
			change := e.propose(in(e))
			before := e.state()
			b := e.beginReject(e.sessionP, change.ProposalId)
			e.wantState("begin", before)
			if a := b.Action; string(a.Action) != engine.ActionProposalReject || a.Org != "acme" || a.ProposalId != change.ProposalId ||
				a.ProposalDigest != change.Digest || a.Expires != e.clock.Now().Unix()+300 || b.ExpiresAt.Unix() != a.Expires {
				t.Errorf("action = %+v, expires at %s", a, b.ExpiresAt)
			}
			a := engine.RejectAction{
				Action: string(b.Action.Action), Org: b.Action.Org, ProposalID: b.Action.ProposalId,
				ProposalDigest: b.Action.ProposalDigest, Nonce: b.Action.Nonce, Expires: b.Action.Expires,
			}
			digest, err := a.Digest()
			if err != nil || base64.RawURLEncoding.EncodeToString(digest[:]) != b.Options.Challenge {
				t.Errorf("challenge %s is not the digest of the action, err %v", b.Options.Challenge, err)
			}
			if !strings.HasPrefix(b.Display, "Reject a suggested change. This does not approve it.") || !strings.Contains(b.Display, change.ProposalId) {
				t.Errorf("display = %q", b.Display)
			}
			if ids := b.Options.AllowCredentialIds; ids == nil || !slices.Equal(*ids, []string{e.admin.credentialID}) {
				t.Errorf("allowed keys = %v, want alice's", ids)
			}

			done, err := e.svc.FinishRejectProposal(e.ctx, e.sessionP, change.ProposalId, e.signReject(e.admin, b))
			if err != nil {
				t.Fatal(err)
			}
			want := before
			want.Events, want.Nonces = want.Events+2, want.Nonces+1
			e.wantState("finish", want)
			if got := e.lastEvents(2); !slices.Equal(got, []string{facts.TypeCredentialAsserted, facts.TypeProposalRejected}) {
				t.Errorf("events = %v", got)
			}
			if r := done.Rejection; done.Status != apigen.ProposalStatusRejected || r == nil || r.PersonId != e.admin.personID ||
				r.CredentialId != e.admin.credentialID || !r.SignedAt.Equal(e.clock.Now()) || len(done.Approvals) != 0 {
				t.Errorf("rejected = %+v, rejection %+v", done, done.Rejection)
			}
			// Another process reads the same from the log.
			e.restart()
			if got := e.get(change.ProposalId); got.Status != done.Status || got.Rejection == nil || *got.Rejection != *done.Rejection {
				t.Errorf("read again = %s %+v, want %+v", got.Status, got.Rejection, done.Rejection)
			}
		})
	}
}

func TestS377_2_RejectedCannotBeApprovedOrApplied(t *testing.T) {
	e := newS438Env(t, 0, nil, s359Bob)
	change := e.addPerson()
	e.reject(e.sessionP, e.admin, change.ProposalId)
	e.approveRefused("approve", api.ErrInvalidState, change.ProposalId, change.Digest)
	closed := e.state()
	e.sweep()
	e.wantState("sweep", closed)
	e.beginRefused("reject again", api.ErrInvalidState, e.bobP, change.ProposalId)
}

func TestS377_3_RejectWhileItWaits(t *testing.T) {
	for name, after := range map[string]time.Duration{"after an hour": time.Hour, "after it would have expired": 25 * time.Hour, "due but not applied yet": 48 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			e := newS438Env(t, 48*time.Hour, nil, s359Bob)
			change := e.addPerson()
			if v := e.approve(e.sessionP, e.admin, change.ProposalId); v.Status != apigen.ProposalStatusApproved {
				t.Fatalf("approved = %s, want approved and waiting", v.Status)
			}
			e.clock.Advance(after)
			// The person who approved it may change their mind.
			if v := e.reject(e.sessionP, e.admin, change.ProposalId); v.Status != apigen.ProposalStatusRejected || len(v.Approvals) != 1 {
				t.Errorf("rejected = %s with %d approvals, want rejected with 1", v.Status, len(v.Approvals))
			}
			closed := e.state()
			e.clock.Advance(48 * time.Hour)
			e.sweep()
			e.wantState("sweep after the wait", closed)
		})
	}
}

// Rule 2: nobody blocks the revocation of their own key, with any key.
func TestS377_4_OwnKeyRevocation(t *testing.T) {
	e := newS438Env(t, 0, nil, s359Bob)
	second := seedExtraCredentialForPerson(t, e.ctx, e.appPool, e.admin, e.admin.personID)
	secondP := e.sessionFor(second)
	change := e.propose(proposals.ActionRequest{Type: "key.revoke", CredentialID: e.admin.credentialID})
	zeros := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for name, tc := range map[string]struct {
		p api.Principal
		w keyWorld
	}{"that key": {e.sessionP, e.admin}, "the person's other key": {secondP, second}} {
		e.beginRefused("begin with "+name, api.ErrRejectOwnRemoval, tc.p, change.ProposalId)
		e.finishRefused("finish with "+name, api.ErrRejectOwnRemoval, tc.p, change.ProposalId, s58SignWire(t, tc.w, zeros, webauthntest.Mutate{}))
	}
	if !errors.Is(api.ErrRejectOwnRemoval, api.ErrForbidden) {
		t.Error("the own-removal refusal must be a 403")
	}
	e.wantStatus("after the refusals", change.ProposalId, apigen.ProposalStatusPending)
	if v := e.reject(e.bobP, e.bob, change.ProposalId); v.Status != apigen.ProposalStatusRejected {
		t.Errorf("bob's reject = %s", v.Status)
	}
}

func TestS377_5_OwnRemovalFromTheAdminList(t *testing.T) {
	e := newS438Env(t, 0, nil, s359Bob)
	change := e.propose(e.rules(e.admin))
	zeros := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	e.beginRefused("begin", api.ErrRejectOwnRemoval, e.bobP, change.ProposalId)
	e.finishRefused("finish", api.ErrRejectOwnRemoval, e.bobP, change.ProposalId, s58SignWire(t, e.bob, zeros, webauthntest.Mutate{}))
	e.wantStatus("after the refusals", change.ProposalId, apigen.ProposalStatusPending)
	// An admin who stays may reject it, and it can then be suggested and approved.
	e.reject(e.sessionP, e.admin, change.ProposalId)
	again := e.propose(e.rules(e.admin))
	if v := e.approve(e.sessionP, e.admin, again.ProposalId); v.Status != apigen.ProposalStatusApplied {
		t.Errorf("approved = %s, want applied", v.Status)
	}
}

func TestS377_6_SuggestAgain(t *testing.T) {
	e := newS438Env(t, 0, nil, s359Bob)
	in := proposals.ActionRequest{Type: "key.enroll", PersonID: e.admin.personID}
	first, created := e.suggest(e.proposeP, "once")
	if !created {
		t.Fatal("the first suggestion was not new")
	}
	e.reject(e.bobP, e.bob, first.ProposalId)
	if same, created := e.suggest(e.proposeP, "once"); created || same.ProposalId != first.ProposalId || same.Status != apigen.ProposalStatusRejected {
		t.Errorf("same Idempotency-Key = %s %s created=%v, want the rejected change", same.ProposalId, same.Status, created)
	}
	again := e.propose(in)
	if again.ProposalId == first.ProposalId {
		t.Error("suggested again gave the rejected change")
	}
	if v := e.approve(e.sessionP, e.admin, again.ProposalId); v.Status != apigen.ProposalStatusApplied {
		t.Errorf("approved = %s, want applied", v.Status)
	}
	e.wantStatus("the first", first.ProposalId, apigen.ProposalStatusRejected)
}

// A reject stays valid after its key is revoked and its owner is no longer an
// admin: what counts is how things were when it was signed.
func TestS438_RejectOutlivesItsKeyAndItsAdmin(t *testing.T) {
	e := newS438Env(t, 0, nil, s359Bob)
	change := e.addPerson()
	rejected := e.reject(e.bobP, e.bob, change.ProposalId)
	for _, in := range []proposals.ActionRequest{e.rules(e.admin), {Type: "key.revoke", CredentialID: e.bob.credentialID}} {
		if v := e.approve(e.sessionP, e.admin, e.propose(in).ProposalId); v.Status != apigen.ProposalStatusApplied {
			t.Fatalf("%s = %s, want applied", in.Type, v.Status)
		}
	}
	if v := e.get(change.ProposalId); v.Status != apigen.ProposalStatusRejected || v.Rejection == nil || *v.Rejection != *rejected.Rejection {
		t.Errorf("after bob left = %s %+v, want %+v", v.Status, v.Rejection, rejected.Rejection)
	}
	e.approveRefused("approve", api.ErrInvalidState, change.ProposalId, change.Digest)
}

// Every writer takes the org head lock first, so the one that gets it decides.
func TestS438_Races(t *testing.T) {
	// ordered holds the lock until first and then second wait for it.
	ordered := func(e *s438Env, first, second func() error) (error, error) {
		e.t.Helper()
		tx, err := e.adminPool.Begin(e.ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		defer tx.Rollback(context.Background())
		if _, err := tx.Exec(e.ctx, `SELECT 1 FROM public.event_heads WHERE org_id = 'acme' FOR UPDATE`); err != nil {
			e.t.Fatal(err)
		}
		waitFor := func(n int) {
			e.t.Helper()
			for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				var got int
				if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM pg_stat_activity
					WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&got); err != nil {
					e.t.Fatal(err)
				}
				if got >= n {
					return
				}
				if time.Now().After(deadline) {
					e.t.Fatalf("%d calls wait for the lock, want %d", got, n)
				}
			}
		}
		one, two := make(chan error, 1), make(chan error, 1)
		go func() { one <- first() }()
		waitFor(1)
		go func() { two <- second() }()
		waitFor(2)
		if err := tx.Rollback(e.ctx); err != nil {
			e.t.Fatal(err)
		}
		return <-one, <-two
	}
	approve := func(e *s438Env, v apigen.Proposal) func() error {
		wire := s58SignWire(e.t, e.admin, v.Digest, webauthntest.Mutate{})
		return func() error { _, err := e.svc.ApproveProposal(e.ctx, e.sessionP, v.ProposalId, wire, ""); return err }
	}
	reject := func(e *s438Env, p api.Principal, w keyWorld, id string) func() error {
		wire := e.signReject(w, e.beginReject(p, id))
		return func() error { return e.finishReject(p, id, wire) }
	}
	sweep := func(e *s438Env) func() error {
		return func() error { return proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx) }
	}
	for _, tc := range []struct {
		name       string
		delay      time.Duration
		approved   bool
		calls      func(e *s438Env, v apigen.Proposal) (first, second func() error)
		wantSecond error
		status     apigen.ProposalStatus
		events     int
	}{
		{"approval first", 0, false, func(e *s438Env, v apigen.Proposal) (func() error, func() error) {
			return approve(e, v), reject(e, e.bobP, e.bob, v.ProposalId)
		}, api.ErrInvalidState, apigen.ProposalStatusApplied, 4},
		{"approval first, then a wait", time.Hour, false, func(e *s438Env, v apigen.Proposal) (func() error, func() error) {
			return approve(e, v), reject(e, e.bobP, e.bob, v.ProposalId)
		}, nil, apigen.ProposalStatusRejected, 4},
		{"reject before approval", 0, false, func(e *s438Env, v apigen.Proposal) (func() error, func() error) {
			return reject(e, e.bobP, e.bob, v.ProposalId), approve(e, v)
		}, api.ErrInvalidState, apigen.ProposalStatusRejected, 2},
		{"sweep first", time.Hour, true, func(e *s438Env, v apigen.Proposal) (func() error, func() error) {
			return sweep(e), reject(e, e.bobP, e.bob, v.ProposalId)
		}, api.ErrInvalidState, apigen.ProposalStatusApplied, 2},
		{"reject before sweep", time.Hour, true, func(e *s438Env, v apigen.Proposal) (func() error, func() error) {
			return reject(e, e.bobP, e.bob, v.ProposalId), sweep(e)
		}, nil, apigen.ProposalStatusRejected, 2},
		{"two rejects", 0, false, func(e *s438Env, v apigen.Proposal) (func() error, func() error) {
			return reject(e, e.sessionP, e.admin, v.ProposalId), reject(e, e.bobP, e.bob, v.ProposalId)
		}, api.ErrInvalidState, apigen.ProposalStatusRejected, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newS438Env(t, tc.delay, nil, s359Bob)
			change := e.addPerson()
			if tc.approved {
				e.approve(e.sessionP, e.admin, change.ProposalId)
				e.clock.Advance(tc.delay)
			}
			first, second := tc.calls(e, change)
			before := e.countEvents()
			err1, err2 := ordered(e, first, second)
			if err1 != nil || !errors.Is(err2, tc.wantSecond) {
				t.Errorf("first = %v, second = %v; want nil and %v", err1, err2, tc.wantSecond)
			}
			e.wantStatus("after both", change.ProposalId, tc.status)
			if got := e.countEvents() - before; got != tc.events {
				t.Errorf("wrote %d events, want %d", got, tc.events)
			}
		})
	}
}

func TestS438_NotRejectable(t *testing.T) {
	t.Run("expired", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		e.clock.Advance(24*time.Hour - time.Minute)
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, change.ProposalId))
		e.clock.Advance(2 * time.Minute)
		e.finishRefused("finish", api.ErrInvalidState, e.sessionP, change.ProposalId, wire)
		e.beginRefused("begin", api.ErrInvalidState, e.sessionP, change.ProposalId)
	})
	t.Run("applied", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		e.approve(e.sessionP, e.admin, change.ProposalId)
		e.beginRefused("begin", api.ErrInvalidState, e.bobP, change.ProposalId)
	})
	// The base policy is out of date but the change was not superseded, which the
	// writer alone would accept.
	t.Run("old base policy", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, change.ProposalId))
		s58SeedPolicy(t, e.ctx, e.appPool, "acme", *e.rules(e.admin, e.bob).Policy)
		e.finishRefused("finish", api.ErrInvalidState, e.sessionP, change.ProposalId, wire)
		e.beginRefused("begin", api.ErrInvalidState, e.sessionP, change.ProposalId)
	})
	t.Run("unknown or malformed", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, change.ProposalId))
		unknown := "prp_" + strings.Repeat("0", 32)
		e.beginRefused("begin unknown", api.ErrNotFound, e.sessionP, unknown)
		e.beginRefused("begin malformed", api.ErrInvalidParameter, e.sessionP, "prp_x")
		e.finishRefused("finish malformed", api.ErrInvalidParameter, e.sessionP, "prp_x", wire)
		bad := wire
		bad.Signature = "!"
		e.finishRefused("malformed assertion", api.ErrInvalidParameter, e.sessionP, change.ProposalId, bad)
		// None of these used the begun reject up; a well-formed finish does.
		e.finishRefused("finish unknown", api.ErrNotFound, e.sessionP, unknown, wire)
		e.finishRefused("after it", api.ErrRejectRestart, e.sessionP, change.ProposalId, wire)
	})
	t.Run("damaged", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, change.ProposalId))
		e.exec(`UPDATE public.proposals SET digest = $1`, base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
		e.beginRefused("begin", api.ErrChainInvalid, e.sessionP, change.ProposalId)
		e.finishRefused("finish", api.ErrChainInvalid, e.sessionP, change.ProposalId, wire)
	})
}

func TestS438_WhoMayReject(t *testing.T) {
	t.Run("member, admin off the list and tokens", func(t *testing.T) {
		dave := extraKeyOpts{Roles: []string{facts.RoleAdmin}, Login: "dave", GitHubID: 45}
		e := newS438Env(t, 0, nil, s359Bob)
		off := seedExtraAPIKeyPerson(t, e.ctx, e.appPool, e.admin, dave)
		change := e.addPerson()
		e.beginRefused("member", api.ErrForbidden, e.sessionFor(e.carol), change.ProposalId)
		e.beginRefused("admin who isn't on the list", api.ErrForbidden, e.sessionFor(off), change.ProposalId)
		e.beginRefused("read token", api.ErrInsufficientScope, e.readP, change.ProposalId)
		e.beginRefused("propose token", api.ErrInsufficientScope, e.proposeP, change.ProposalId)
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, change.ProposalId))
		e.finishRefused("propose token at finish", api.ErrInsufficientScope, e.proposeP, change.ProposalId, wire)
	})
	bobWith := func(set func(*extraKeyOpts)) extraKeyOpts { b := s359Bob; set(&b); return b }
	later := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC).Unix()
	noSynced := func(p *engine.Policy) { p.Release.AllowSyncedPasskeys = false }
	for name, tc := range map[string]struct {
		bob    extraKeyOpts
		policy func(*engine.Policy)
		want   error
	}{
		"waiting key":        {bobWith(func(b *extraKeyOpts) { b.UsableAfter = later }), nil, api.ErrRejectKeyWaiting},
		"synced key":         {bobWith(func(b *extraKeyOpts) { b.BackupEligible = true }), noSynced, api.ErrForbidden},
		"waiting and synced": {bobWith(func(b *extraKeyOpts) { b.UsableAfter, b.BackupEligible = later, true }), noSynced, api.ErrForbidden},
		"unlisted model": {s359Bob, func(p *engine.Policy) {
			p.Release.AAGUIDs = []string{strings.Repeat("61", 16)}
		}, api.ErrForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS438Env(t, 0, tc.policy, tc.bob)
			change := e.addPerson()
			_, err := e.svc.BeginRejectProposal(e.ctx, e.bobP, change.ProposalId)
			if !errors.Is(err, tc.want) || errors.Is(err, api.ErrRejectOwnRemoval) {
				t.Errorf("begin = %v, want %v", err, tc.want)
			}
		})
	}
}

// Only the caller's own accepted key, over exactly the begun reject, records one.
func TestS438_SignatureRefused(t *testing.T) {
	no, other, zero := false, "https://evil.example.com", uint32(0)
	sign := func(m webauthntest.Mutate) func(*s438Env, apigen.Proposal, apigen.RejectBeginResponse) facts.ReleaseAssertion {
		return func(e *s438Env, _ apigen.Proposal, b apigen.RejectBeginResponse) facts.ReleaseAssertion {
			return s58SignWire(e.t, e.admin, b.Options.Challenge, m)
		}
	}
	// Two environments share the cases, so that neither signs too often.
	for part, cases := range []map[string]func(*s438Env, apigen.Proposal, apigen.RejectBeginResponse) facts.ReleaseAssertion{
		{
			"no user check":     sign(webauthntest.Mutate{UV: &no}),
			"another website":   sign(webauthntest.Mutate{Origin: &other}),
			"a wrong signature": sign(webauthntest.Mutate{SignWithAnotherKey: true}),
		},
		{
			"bob's key": func(e *s438Env, _ apigen.Proposal, b apigen.RejectBeginResponse) facts.ReleaseAssertion {
				return e.signReject(e.bob, b)
			},
			"an approval of the change": func(e *s438Env, v apigen.Proposal, _ apigen.RejectBeginResponse) facts.ReleaseAssertion {
				return s58SignWire(e.t, e.admin, v.Digest, webauthntest.Mutate{})
			},
			"an earlier begin": func(e *s438Env, v apigen.Proposal, b apigen.RejectBeginResponse) facts.ReleaseAssertion {
				e.beginReject(e.sessionP, v.ProposalId)
				return e.signReject(e.admin, b)
			},
		},
	} {
		t.Run([]string{"broken", "for something else"}[part], func(t *testing.T) {
			e := newS438Env(t, 0, nil, s359Bob)
			change := e.addPerson()
			for name, wire := range cases {
				w := wire(e, change, e.beginReject(e.sessionP, change.ProposalId))
				e.finishRefused(name, api.ErrForbidden, e.sessionP, change.ProposalId, w)
				e.finishRefused(name+", again", api.ErrRejectRestart, e.sessionP, change.ProposalId, w)
			}
			e.wantStatus("after the refusals", change.ProposalId, apigen.ProposalStatusPending)
		})
	}
	t.Run("a reject as an approval", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		b := e.beginReject(e.sessionP, change.ProposalId)
		e.approveRefused("approve", api.ErrForbidden, change.ProposalId, b.Options.Challenge)
		// Any of the person's accepted keys will do, not only the one signed in with.
		second := seedExtraCredentialForPerson(t, e.ctx, e.appPool, e.admin, e.admin.personID)
		if v := e.reject(e.sessionP, second, change.ProposalId); v.Rejection == nil || v.Rejection.CredentialId != second.credentialID {
			t.Errorf("rejection = %+v, want alice's second key", v.Rejection)
		}
	})
	// One good key opens the reject; a key the rules don't accept can't close it.
	t.Run("the person's synced key", func(t *testing.T) {
		e := newS438Env(t, 0, func(p *engine.Policy) { p.Release.AllowSyncedPasskeys = false }, s359Bob)
		synced := (&s256Env{t: t, ctx: e.ctx, app: e.appPool}).secondKey(e.admin, 0, true)
		change := e.addPerson()
		b := e.beginReject(e.sessionP, change.ProposalId)
		if ids := *b.Options.AllowCredentialIds; !slices.Equal(ids, []string{e.admin.credentialID}) {
			t.Errorf("allowed keys = %v, want only the one that isn't synced", ids)
		}
		e.finishRefused("finish", api.ErrForbidden, e.sessionP, change.ProposalId, e.signReject(synced, b))
	})
	// The one refusal that is recorded, and only that.
	t.Run("the counter went backwards", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		change := e.addPerson()
		b := e.beginReject(e.sessionP, change.ProposalId)
		want := e.state()
		want.Events++
		s359Want(t, "finish", e.finishReject(e.sessionP, change.ProposalId, s58SignWire(t, e.admin, b.Options.Challenge, webauthntest.Mutate{Counter: &zero})), api.ErrForbidden)
		e.wantState("finish", want)
		if got := e.lastEvents(1); got[0] != facts.TypeCredentialCounterRegression {
			t.Errorf("recorded %v, want the counter regression", got)
		}
		e.wantStatus("after it", change.ProposalId, apigen.ProposalStatusPending)
	})
}

func TestS438_PendingReject(t *testing.T) {
	run := func(name string, fn func(t *testing.T, e *s438Env, id string)) {
		t.Run(name, func(t *testing.T) {
			e := newS438Env(t, 0, nil, s359Bob)
			fn(t, e, e.addPerson().ProposalId)
		})
	}
	run("ran out", func(t *testing.T, e *s438Env, id string) {
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, id))
		e.clock.Advance(5 * time.Minute)
		e.finishRefused("after 5 minutes", api.ErrRejectRestart, e.sessionP, id, wire)
		wire = e.signReject(e.admin, e.beginReject(e.sessionP, id))
		e.clock.Advance(5*time.Minute - time.Second)
		if err := e.finishReject(e.sessionP, id, wire); err != nil {
			t.Errorf("a second before it runs out: %v", err)
		}
		e.finishRefused("the same finish again", api.ErrInvalidState, e.sessionP, id, wire)
	})
	run("restart", func(t *testing.T, e *s438Env, id string) {
		wire := e.signReject(e.admin, e.beginReject(e.sessionP, id))
		e.restart()
		e.finishRefused("finish", api.ErrRejectRestart, e.sessionP, id, wire)
		e.reject(e.sessionP, e.admin, id)
	})
	run("another session, person or change", func(t *testing.T, e *s438Env, id string) {
		other := e.propose(proposals.ActionRequest{Type: "key.enroll", PersonID: e.carol.personID}).ProposalId
		b, bobs := e.beginReject(e.sessionP, id), e.beginReject(e.bobP, other)
		wire := e.signReject(e.admin, b)
		e.finishRefused("another browser", api.ErrRejectRestart, e.sessionFor(e.admin), id, wire)
		e.finishRefused("another person", api.ErrRejectRestart, e.bobP, id, e.signReject(e.bob, b))
		e.finishRefused("another change", api.ErrRejectRestart, e.sessionP, other, wire)
		// Bob's own attempt used his up; it is his to start again.
		e.finishRefused("bob's used one", api.ErrRejectRestart, e.bobP, other, e.signReject(e.bob, bobs))
		e.reject(e.bobP, e.bob, other)
	})
	for name, end := range map[string]func(e *s438Env, tx pgx.Tx) error{
		"signed out while waiting for the lock": func(e *s438Env, tx pgx.Tx) error {
			_, err := keys.NewWriter(nil).EndSession(e.ctx, tx, "acme", e.admin.personID, e.sessionP.SessionID)
			return err
		},
		"key revoked while waiting for the lock": func(e *s438Env, tx pgx.Tx) error {
			_, err := keys.NewWriter(nil).RevokeCredential(e.ctx, tx, "acme", "init", e.admin.credentialID)
			return err
		},
	} {
		run(name, func(t *testing.T, e *s438Env, id string) {
			wire := e.signReject(e.admin, e.beginReject(e.sessionP, id))
			before := e.countEvents()
			tx, err := e.appPool.Begin(e.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if err := end(e, tx); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- e.finishReject(e.sessionP, id, wire) }()
			e.waitForLockWaiter()
			if err := tx.Commit(e.ctx); err != nil {
				t.Fatal(err)
			}
			s359Want(t, "finish", <-done, api.ErrUnauthenticated)
			if got := e.countEvents(); got != before+1 {
				t.Errorf("wrote %d events, want only the sign-out or revoke", got-before)
			}
			e.wantStatus("after it", id, apigen.ProposalStatusPending)
		})
	}
	// Signing with another key than the session's: the session lives on when that
	// key is revoked, but the reject is refused.
	run("the signing key was revoked", func(t *testing.T, e *s438Env, id string) {
		second := seedExtraCredentialForPerson(t, e.ctx, e.appPool, e.admin, e.admin.personID)
		wire := e.signReject(second, e.beginReject(e.sessionP, id))
		if err := pgx.BeginFunc(e.ctx, e.appPool, func(tx pgx.Tx) error {
			_, err := keys.NewWriter(nil).RevokeCredential(e.ctx, tx, "acme", "init", second.credentialID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.finishRefused("finish", api.ErrForbidden, e.sessionP, id, wire)
	})
}

func TestS438_FailedWriteRecordsNothing(t *testing.T) {
	for _, at := range []string{"statement", "commit"} {
		t.Run(at, func(t *testing.T) {
			e := newS438Env(t, 0, nil, s359Bob)
			id := e.addPerson().ProposalId
			e.exec(`CREATE FUNCTION public.s438_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 's438'; END $$`)
			timing, each := `CREATE TRIGGER s438_fail BEFORE INSERT`, ``
			if at == "commit" {
				timing, each = `CREATE CONSTRAINT TRIGGER s438_fail AFTER INSERT`, `DEFERRABLE INITIALLY DEFERRED`
			}
			for _, typ := range []string{facts.TypeCredentialAsserted, facts.TypeProposalRejected} {
				wire := e.signReject(e.admin, e.beginReject(e.sessionP, id))
				before := e.state()
				e.exec(timing + ` ON public.events ` + each + ` FOR EACH ROW WHEN (NEW.type = '` + typ + `') EXECUTE FUNCTION public.s438_fail()`)
				if err := e.finishReject(e.sessionP, id, wire); err == nil {
					t.Errorf("%s: finish succeeded", typ)
				}
				e.exec(`DROP TRIGGER s438_fail ON public.events`)
				e.wantState(typ, before)
				e.wantStatus(typ, id, apigen.ProposalStatusPending)
				e.finishRefused("the same signature after a failure", api.ErrRejectRestart, e.sessionP, id, wire)
			}
			e.reject(e.sessionP, e.admin, id)
		})
	}
}

// Someone adding a key whose request is rejected meanwhile starts again, with a
// new request.
func TestS438_RejectedWhileAddingAKey(t *testing.T) {
	e := newS438Env(t, 0, nil, s359Bob)
	begun := e.beginConfirm(e.sessionP)
	e.reject(e.bobP, e.bob, begun.Proposal.ProposalId)
	wire := e.sign(e.admin, begun)
	e.refused("confirm", api.ErrAddKeyRestart, func() error {
		_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
		return err
	})
	if again := e.beginConfirm(e.sessionP); again.Proposal.ProposalId == begun.Proposal.ProposalId {
		t.Error("begin offered the rejected request again")
	}
}
