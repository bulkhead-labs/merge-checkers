package api_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type s359Env struct{ *s58Env }

func newS359Env(t *testing.T, opts s58Options) *s359Env {
	t.Helper()
	e := &s359Env{newS58Env(t, opts)}
	e.restart()
	return e
}

// restart replaces the service with a new one: same database, empty memory.
func (e *s359Env) restart() {
	e.svc = api.NewServiceWithOptions(e.appPool, api.Options{
		Now:    e.clock.Now,
		Enroll: enroll.NewService(e.appPool, enroll.Options{Now: e.clock.Now}),
	})
}

func (e *s359Env) begin(p api.Principal) apigen.AddKeyBeginResponse {
	e.t.Helper()
	resp, err := e.svc.BeginAddKey(e.ctx, p, "")
	if err != nil {
		e.t.Fatalf("BeginAddKey: %v", err)
	}
	return resp
}

// beginConfirm begins and requires something to sign.
func (e *s359Env) beginConfirm(p api.Principal) apigen.AddKeyBeginResponse {
	e.t.Helper()
	resp := e.begin(p)
	if resp.Confirm == nil {
		e.t.Fatalf("begin = %+v, want a confirmation", resp)
	}
	return resp
}

func (e *s359Env) sign(w keyWorld, resp apigen.AddKeyBeginResponse) facts.ReleaseAssertion {
	e.t.Helper()
	return s58SignWire(e.t, w, resp.Confirm.Options.Challenge, webauthntest.Mutate{})
}

// open begins and confirms, and returns the open window.
func (e *s359Env) open(p api.Principal, w keyWorld) apigen.AddKeyConfirmResponse {
	e.t.Helper()
	resp, err := e.svc.ConfirmAddKey(e.ctx, p, e.sign(w, e.beginConfirm(p)), "")
	if err != nil {
		e.t.Fatalf("ConfirmAddKey: %v", err)
	}
	return resp
}

func (e *s359Env) finish(p api.Principal, in enroll.RegisterInput) error {
	_, err := e.svc.FinishAddKey(e.ctx, p, in, "")
	return err
}

func s359Authenticator(t *testing.T, opts webauthntest.Options) *webauthntest.Authenticator {
	t.Helper()
	opts.UV, opts.UP, opts.CounterStep = true, true, 1
	auth, err := webauthntest.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return auth
}

func s359Register(t *testing.T, auth *webauthntest.Authenticator, window apigen.AddKeyConfirmResponse) enroll.RegisterInput {
	t.Helper()
	challenge, err := base64.RawURLEncoding.DecodeString(window.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(testRPID, testOrigin, challenge, []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return enroll.RegisterInput{
		CredentialID:      b64(reg.CredentialID),
		ClientDataJSON:    b64(reg.ClientDataJSON),
		AttestationObject: b64(reg.AttestationObject),
	}
}

func s359NewKey(t *testing.T, window apigen.AddKeyConfirmResponse) enroll.RegisterInput {
	t.Helper()
	return s359Register(t, s359Authenticator(t, webauthntest.Options{}), window)
}

// s359State is everything the three operations can leave behind.
type s359State struct{ Events, Keys, Nonces, Proposals, Approvals, Applied, Invites int }

func (e *s359Env) state() s359State {
	e.t.Helper()
	var st s359State
	if err := e.adminPool.QueryRow(e.ctx, `
		SELECT (SELECT count(*) FROM public.events),
		       (SELECT count(*) FROM public.credentials),
		       (SELECT count(*) FROM public.nonce_uses),
		       (SELECT count(*) FROM public.proposals),
		       (SELECT count(*) FROM public.proposal_approvals),
		       (SELECT count(*) FROM public.proposals WHERE applied_seq IS NOT NULL),
		       (SELECT count(*) FROM public.enroll_invites)`).
		Scan(&st.Events, &st.Keys, &st.Nonces, &st.Proposals, &st.Approvals, &st.Applied, &st.Invites); err != nil {
		e.t.Fatalf("read state: %v", err)
	}
	return st
}

func (e *s359Env) wantState(label string, want s359State) {
	e.t.Helper()
	if got := e.state(); got != want {
		e.t.Errorf("%s: state = %+v, want %+v", label, got, want)
	}
}

func (e *s359Env) keysOf(personID string) []string {
	e.t.Helper()
	list, err := e.svc.ListKeys(e.ctx, e.readP)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, k := range list.Items {
		if k.Person.PersonId == personID && k.RevokedAt == nil {
			out = append(out, k.CredentialId)
		}
	}
	return out
}

func (e *s359Env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.adminPool.Exec(e.ctx, sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *s359Env) approve(p api.Principal, w keyWorld, proposalID string) apigen.Proposal {
	e.t.Helper()
	pr, err := e.svc.GetProposal(e.ctx, e.readP, proposalID)
	if err != nil {
		e.t.Fatal(err)
	}
	view, err := e.svc.ApproveProposal(e.ctx, p, proposalID, s58SignWire(e.t, w, pr.Digest, webauthntest.Mutate{}), "")
	if err != nil {
		e.t.Fatalf("ApproveProposal: %v", err)
	}
	return view
}

func (e *s359Env) sweep() {
	e.t.Helper()
	if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
		e.t.Fatal(err)
	}
}

func s359Want(t *testing.T, label string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s = %v, want %v", label, err, want)
	}
}

func s359Governance(mutate func(*engine.Governance), admins func(e *s58Env) []string) func(e *s58Env) engine.Policy {
	return func(e *s58Env) engine.Policy {
		return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
			ids := admins(e)
			slices.Sort(ids)
			p.Governance = &engine.Governance{Admins: ids}
			mutate(p.Governance)
		})
	}
}

func s359Alice(e *s58Env) []string { return []string{e.admin.personID} }
func s359Both(e *s58Env) []string  { return []string{e.admin.personID, e.extras[0].personID} }

var (
	s359Carol = extraKeyOpts{Roles: []string{facts.RoleMember}, Login: "carol", GitHubID: 43}
	s359Bob   = extraKeyOpts{Roles: []string{facts.RoleAdmin}, Login: "bob", GitHubID: 44}
)

func TestS_359_1_OnlyAdminSignsOnce(t *testing.T) {
	e := newS359Env(t, s58Options{})
	before := e.state()
	begin := e.beginConfirm(e.sessionP)
	if begin.Proposal.Status != apigen.ProposalSummaryStatusPending || begin.Confirm.Options.AllowCredentialIds == nil ||
		!slices.Equal(*begin.Confirm.Options.AllowCredentialIds, []string{e.admin.credentialID}) ||
		!begin.Confirm.ExpiresAt.Equal(e.clock.Now().Add(5*time.Minute)) {
		t.Errorf("begin = %+v", begin)
	}
	pr, err := e.svc.GetProposal(e.ctx, e.readP, begin.Proposal.ProposalId)
	if err != nil || pr.Digest != begin.Confirm.Options.Challenge || pr.Display != begin.Confirm.Display {
		t.Errorf("the confirmation must be the request itself: %+v vs %+v, err %v", begin.Confirm, pr, err)
	}
	window, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
	if err != nil {
		t.Fatalf("ConfirmAddKey: %v", err)
	}
	if window.ProposalId != begin.Proposal.ProposalId || !window.ExpiresAt.Equal(e.clock.Now().Add(5*time.Minute)) ||
		!slices.Contains(window.Options.ExcludeCredentialIds, e.admin.credentialID) {
		t.Errorf("window = %+v", window)
	}
	input := s359NewKey(t, window)
	added, err := e.svc.FinishAddKey(e.ctx, e.sessionP, input, "")
	if err != nil {
		t.Fatalf("FinishAddKey: %v", err)
	}
	if want := e.clock.Now().Unix() + engine.DefaultEnrollmentDelaySeconds; added.Credential.CredentialId != input.CredentialID ||
		added.Credential.UsableAfter.Unix() != want || added.Person.PersonId != e.admin.personID {
		t.Errorf("added = %+v, want usable_after %d", added, want)
	}
	if got := e.keysOf(e.admin.personID); len(got) != 2 {
		t.Errorf("keys = %v, want two", got)
	}
	// created, asserted, approved, applied and enrolled: one signature.
	e.wantState("after the flow", s359State{
		Events: before.Events + 5, Keys: before.Keys + 1, Nonces: before.Nonces + 1,
		Proposals: 1, Approvals: 1, Applied: 1, Invites: 1,
	})
}

func TestS_359_2_ApprovalComesFirst(t *testing.T) {
	e := newS359Env(t, s58Options{extra: []extraKeyOpts{s359Carol}})
	carol := e.extras[0]
	carolP := e.sessionFor(carol)
	refused := func(label string) {
		t.Helper()
		before := e.state()
		_, err := e.svc.ConfirmAddKey(e.ctx, carolP, s58SignWire(t, carol, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), webauthntest.Mutate{}), "")
		s359Want(t, label+": confirm", err, api.ErrAddKeyRestart)
		s359Want(t, label+": finish", e.finish(carolP, enroll.RegisterInput{}), api.ErrAddKeyRestart)
		e.wantState(label, before)
	}

	first := e.begin(carolP)
	if first.Confirm != nil || first.Proposal.Status != apigen.ProposalSummaryStatusPending {
		t.Fatalf("member begin = %+v, want a pending request and nothing to sign", first)
	}
	refused("pending")
	opened := e.state()
	if again := e.begin(carolP); again.Confirm != nil || again.Proposal.ProposalId != first.Proposal.ProposalId {
		t.Errorf("second begin = %+v, want the same request", again)
	}
	e.wantState("second begin", opened)

	// The approval alone opens nothing.
	e.approve(e.sessionP, e.admin, first.Proposal.ProposalId)
	refused("approved")
	begin := e.beginConfirm(carolP)
	if begin.Proposal.ProposalId != first.Proposal.ProposalId || begin.Proposal.Status != apigen.ProposalSummaryStatusApplied {
		t.Errorf("begin after approval = %+v", begin)
	}
	window, err := e.svc.ConfirmAddKey(e.ctx, carolP, e.sign(carol, begin), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.finish(carolP, s359NewKey(t, window)); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if got := e.keysOf(carol.personID); len(got) != 2 {
		t.Errorf("carol's keys = %v, want two", got)
	}

	// The next key needs a new request, and one that went stale or ran out is
	// replaced.
	next := e.begin(carolP)
	if next.Confirm != nil || next.Proposal.ProposalId == first.Proposal.ProposalId {
		t.Errorf("begin after the approval was used = %+v, want a new request", next)
	}
	changed := e.policy
	changed.Release.RequestTTLSeconds = 1800
	s126ApplyProposal(t, e.s58Env, proposals.ActionRequest{Type: "policy.change", Policy: &changed})
	stale := e.begin(carolP)
	if stale.Confirm != nil || stale.Proposal.ProposalId == next.Proposal.ProposalId || stale.Proposal.Status != apigen.ProposalSummaryStatusPending {
		t.Errorf("begin after the rules changed = %+v, want a new request", stale)
	}
	e.clock.Advance(time.Duration(proposals.DefaultProposalLifetime+1) * time.Second)
	expired := e.begin(carolP)
	if expired.Confirm != nil || expired.Proposal.ProposalId == stale.Proposal.ProposalId || expired.Proposal.Status != apigen.ProposalSummaryStatusPending {
		t.Errorf("begin after the request ran out = %+v, want a new request", expired)
	}

	t.Run("no linked GitHub account", func(t *testing.T) {
		e := newS359Env(t, s58Options{extra: []extraKeyOpts{{Roles: []string{facts.RoleMember}}}})
		p := e.sessionFor(e.extras[0])
		before := e.state()
		_, err := e.svc.BeginAddKey(e.ctx, p, "")
		s359Want(t, "begin", err, api.ErrForbidden)
		e.wantState("begin", before)
	})

	t.Run("someone else finishes the approval first", func(t *testing.T) {
		e := newS359Env(t, s58Options{extra: []extraKeyOpts{s359Bob},
			policy: s359Governance(func(g *engine.Governance) { g.AdminQuorum = intPtrAPI(1) }, s359Both)})
		bob := e.extras[0]
		begin := e.beginConfirm(e.sessionP)
		wire := e.sign(e.admin, begin)
		if v := e.approve(e.sessionFor(bob), bob, begin.Proposal.ProposalId); v.Status != apigen.ProposalStatusApplied {
			t.Fatalf("bob's approval = %+v", v)
		}
		before := e.state()
		_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
		s359Want(t, "confirm after someone else approved", err, api.ErrAddKeyRestart)
		e.wantState("refused confirm", before)
		window := e.open(e.sessionP, e.admin)
		if window.ProposalId != begin.Proposal.ProposalId {
			t.Errorf("window proposal = %s, want %s", window.ProposalId, begin.Proposal.ProposalId)
		}
		if err := e.finish(e.sessionP, s359NewKey(t, window)); err != nil {
			t.Errorf("finish: %v", err)
		}
	})
}

func TestS_359_3_QuorumAndDelay(t *testing.T) {
	t.Run("two admins", func(t *testing.T) {
		e := newS359Env(t, s58Options{extra: []extraKeyOpts{s359Bob},
			policy: s359Governance(func(g *engine.Governance) { g.AdminQuorum = intPtrAPI(2) }, s359Both)})
		bob := e.extras[0]
		bobP := e.sessionFor(bob)
		first := e.begin(e.sessionP)
		if first.Confirm != nil {
			t.Fatalf("begin with two approvals missing = %+v, want nothing to sign", first)
		}
		// Alice's own approval, given on the approval page, is not enough and
		// never counts as the confirmation.
		e.approve(e.sessionP, e.admin, first.Proposal.ProposalId)
		if again := e.begin(e.sessionP); again.Confirm != nil {
			t.Fatalf("begin while bob is missing = %+v, want nothing to sign", again)
		}
		s359Want(t, "finish before the change applied", e.finish(e.sessionP, enroll.RegisterInput{}), api.ErrAddKeyRestart)
		e.approve(bobP, bob, first.Proposal.ProposalId)
		s359Want(t, "finish without a confirmation", e.finish(e.sessionP, enroll.RegisterInput{}), api.ErrAddKeyRestart)
		window := e.open(e.sessionP, e.admin)
		if window.ProposalId != first.Proposal.ProposalId {
			t.Errorf("window proposal = %s, want %s", window.ProposalId, first.Proposal.ProposalId)
		}

		// When the other admin approved first, one signature finishes it.
		mine := e.begin(bobP)
		if mine.Confirm != nil {
			t.Fatalf("bob's begin = %+v, want nothing to sign", mine)
		}
		e.approve(e.sessionP, e.admin, mine.Proposal.ProposalId)
		begin := e.beginConfirm(bobP)
		if begin.Proposal.Status != apigen.ProposalSummaryStatusPending {
			t.Errorf("bob's begin after alice = %+v, want pending", begin)
		}
		if _, err := e.svc.ConfirmAddKey(e.ctx, bobP, e.sign(bob, begin), ""); err != nil {
			t.Fatalf("bob's confirm: %v", err)
		}
		if v, err := e.svc.GetProposal(e.ctx, e.readP, mine.Proposal.ProposalId); err != nil || v.Status != apigen.ProposalStatusApplied {
			t.Errorf("bob's request = %+v err=%v, want applied", v, err)
		}
	})

	t.Run("changes wait two days", func(t *testing.T) {
		const delay = 48 * time.Hour
		e := newS359Env(t, s58Options{policy: s359Governance(func(g *engine.Governance) {
			g.AdminQuorum, g.ChangeDelaySeconds = intPtrAPI(1), intPtrAPI(int(delay/time.Second))
		}, s359Alice)})
		first := e.begin(e.sessionP)
		if first.Confirm != nil {
			t.Fatalf("begin under a change delay = %+v, want nothing to sign", first)
		}
		if v := e.approve(e.sessionP, e.admin, first.Proposal.ProposalId); v.Status != apigen.ProposalStatusApproved {
			t.Fatalf("approval = %+v, want approved and waiting", v)
		}
		waiting := e.state()
		for _, wait := range []time.Duration{0, 25 * time.Hour, delay - 25*time.Hour} {
			e.clock.Advance(wait)
			again := e.begin(e.sessionP)
			if again.Confirm != nil || again.Proposal.ProposalId != first.Proposal.ProposalId || again.Proposal.Status != apigen.ProposalSummaryStatusApproved {
				t.Fatalf("begin while waiting = %+v, want the same approved request", again)
			}
			s359Want(t, "finish while waiting", e.finish(e.sessionP, enroll.RegisterInput{}), api.ErrAddKeyRestart)
			e.wantState("while waiting", waiting)
		}
		e.sweep()
		if window := e.open(e.sessionP, e.admin); window.ProposalId != first.Proposal.ProposalId {
			t.Errorf("window proposal = %s, want %s", window.ProposalId, first.Proposal.ProposalId)
		}
	})

	t.Run("rules change before it applies", func(t *testing.T) {
		e := newS359Env(t, s58Options{})
		begin := e.beginConfirm(e.sessionP)
		changed := e.policy
		changed.Release.RequestTTLSeconds = 1800
		s126ApplyProposal(t, e.s58Env, proposals.ActionRequest{Type: "policy.change", Policy: &changed})
		before := e.state()
		_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
		s359Want(t, "confirm after the rules changed", err, api.ErrAddKeyRestart)
		e.wantState("refused confirm", before)
		if next := e.beginConfirm(e.sessionP); next.Proposal.ProposalId == begin.Proposal.ProposalId {
			t.Error("begin after the rules changed kept the old request")
		}
	})
}

func TestS_359_4_OneApprovalOneKey(t *testing.T) {
	e := newS359Env(t, s58Options{})
	window := e.open(e.sessionP, e.admin)
	input := s359NewKey(t, window)
	if err := e.finish(e.sessionP, input); err != nil {
		t.Fatal(err)
	}
	// The answer was lost, or a second key is tried: refused, and the key list
	// shows what happened.
	after := e.state()
	s359Want(t, "same finish again", e.finish(e.sessionP, input), api.ErrAddKeyRestart)
	s359Want(t, "another key", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrAddKeyRestart)
	if !slices.Contains(e.keysOf(e.admin.personID), input.CredentialID) {
		t.Error("listKeys does not show the added key")
	}
	_, _, err := e.svc.CreateEnrollInvite(e.ctx, e.sessionP, window.ProposalId, "")
	s359Want(t, "link from a used approval", err, api.ErrInvalidState)
	e.wantState("after the refusals", after)

	concurrently := func(calls ...func() error) (ok int) {
		t.Helper()
		results := make(chan error, len(calls))
		for _, call := range calls {
			go func() { results <- call() }()
		}
		for range calls {
			if err := <-results; err == nil {
				ok++
			} else if !errors.Is(err, api.ErrAddKeyRestart) {
				t.Errorf("concurrent finish = %v, want ErrAddKeyRestart", err)
			}
		}
		return ok
	}
	window = e.open(e.sessionP, e.admin)
	a, b := s359NewKey(t, window), s359NewKey(t, window)
	before := e.state()
	if n := concurrently(
		func() error { return e.finish(e.sessionP, a) },
		func() error { return e.finish(e.sessionP, b) },
	); n != 1 {
		t.Errorf("concurrent finishes that worked = %d, want 1", n)
	}
	if got := e.state(); got.Keys != before.Keys+1 || got.Invites != before.Invites+1 {
		t.Errorf("after concurrent finishes = %+v, before %+v, want one key", got, before)
	}

	// Two servers each hold a window for the same approval: the database still
	// allows one key.
	windowA := e.open(e.sessionP, e.admin)
	svcA := e.svc
	e.restart()
	windowB := e.open(e.sessionP, e.admin)
	if windowA.ProposalId != windowB.ProposalId {
		t.Fatalf("windows are for %s and %s, want one approval", windowA.ProposalId, windowB.ProposalId)
	}
	a, b = s359NewKey(t, windowA), s359NewKey(t, windowB)
	before = e.state()
	if n := concurrently(
		func() error { _, err := svcA.FinishAddKey(e.ctx, e.sessionP, a, ""); return err },
		func() error { return e.finish(e.sessionP, b) },
	); n != 1 {
		t.Errorf("finishes on two servers that worked = %d, want 1", n)
	}
	if got := e.state(); got.Keys != before.Keys+1 {
		t.Errorf("keys after two servers = %d, want %d", got.Keys, before.Keys+1)
	}

	// A link made while the window is open takes the approval.
	window = e.open(e.sessionP, e.admin)
	inv, created, err := e.svc.CreateEnrollInvite(e.ctx, e.sessionP, window.ProposalId, "")
	if err != nil || !created {
		t.Fatalf("CreateEnrollInvite = %v", err)
	}
	before = e.state()
	s359Want(t, "finish after a link was made", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrAddKeyRestart)
	e.wantState("after the refusal", before)
	var usable bool
	if err := e.adminPool.QueryRow(e.ctx, `SELECT consumed_at IS NULL FROM public.enroll_invites WHERE invite_id = $1`, inv.InviteId).Scan(&usable); err != nil || !usable {
		t.Errorf("the link is unused = %v err=%v, want true", usable, err)
	}
	if next := e.begin(e.sessionP); next.Proposal.ProposalId == window.ProposalId {
		t.Error("begin offered an approval that already made a link")
	}
}

func TestS_359_5_OnlyThisSession(t *testing.T) {
	e := newS359Env(t, s58Options{extra: []extraKeyOpts{s359Carol}})
	carol := e.extras[0]
	second := seedExtraCredentialForPerson(t, e.ctx, e.appPool, e.admin, e.admin.personID)
	others := map[string]struct {
		p api.Principal
		w keyWorld
	}{
		"same key, another session":     {e.sessionFor(e.admin), e.admin},
		"another key of the person":     {e.sessionFor(second), second},
		"another person":                {e.sessionFor(carol), carol},
		"another person, alice's proof": {e.sessionFor(carol), e.admin},
	}
	begin := e.beginConfirm(e.sessionP)
	before := e.state()
	refuse := func(step string, call func(p api.Principal, w keyWorld) error) {
		t.Helper()
		for label, o := range others {
			s359Want(t, step+" by "+label, call(o.p, o.w), api.ErrAddKeyRestart)
		}
		for label, p := range map[string]api.Principal{"read": e.readP, "propose": e.proposeP} {
			s359Want(t, step+" by a "+label+" token", call(p, e.admin), api.ErrInsufficientScope)
		}
		s359Want(t, step+" without a session", call(api.Principal{}, e.admin), api.ErrUnauthenticated)
		e.wantState(step, before)
	}
	refuse("confirm", func(p api.Principal, w keyWorld) error {
		_, err := e.svc.ConfirmAddKey(e.ctx, p, e.sign(w, begin), "")
		return err
	})
	window, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
	if err != nil {
		t.Fatalf("the session's own confirm: %v", err)
	}
	before = e.state()
	input := s359NewKey(t, window)
	refuse("finish", func(p api.Principal, _ keyWorld) error { return e.finish(p, input) })
	if err := e.finish(e.sessionP, input); err != nil {
		t.Errorf("the session's own finish: %v", err)
	}
}

func TestS_359_6_Expiry(t *testing.T) {
	e := newS359Env(t, s58Options{})
	begin := e.beginConfirm(e.sessionP)
	before := e.state()
	e.clock.Advance(5 * time.Minute)
	_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
	s359Want(t, "confirm at five minutes", err, api.ErrAddKeyRestart)
	e.wantState("expired confirmation", before)

	begin = e.beginConfirm(e.sessionP)
	e.clock.Advance(5*time.Minute - time.Second)
	window, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
	if err != nil {
		t.Fatalf("confirm just in time: %v", err)
	}
	before = e.state()
	e.clock.Advance(5 * time.Minute)
	s359Want(t, "finish at five minutes", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrAddKeyRestart)
	e.wantState("expired window", before)

	// The approval is still unused: no new one is needed.
	begin = e.beginConfirm(e.sessionP)
	if begin.Proposal.ProposalId != window.ProposalId || begin.Proposal.Status != apigen.ProposalSummaryStatusApplied {
		t.Errorf("begin after the window ran out = %+v, want the applied request", begin)
	}
	e.wantState("begin after the window ran out", before)
	e.clock.Advance(5 * time.Minute)
	_, err = e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
	s359Want(t, "key.add confirm at five minutes", err, api.ErrAddKeyRestart)
	e.wantState("expired key.add confirmation", before)
	window = e.open(e.sessionP, e.admin)
	e.clock.Advance(5*time.Minute - time.Second)
	if err := e.finish(e.sessionP, s359NewKey(t, window)); err != nil {
		t.Errorf("finish just in time: %v", err)
	}
}

func TestS_359_6_BeginReplaces(t *testing.T) {
	e := newS359Env(t, s58Options{})
	applied := s126ApplyKeyEnroll(t, e.s58Env, e.admin.personID)
	old := e.beginConfirm(e.sessionP)
	current := e.beginConfirm(e.sessionP)
	if old.Confirm.Options.Challenge == current.Confirm.Options.Challenge {
		t.Fatal("two confirmations share a challenge")
	}
	before := e.state()
	_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, old), "")
	s359Want(t, "the replaced confirmation", err, api.ErrForbidden)
	_, err = e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, current), "")
	s359Want(t, "after the one attempt", err, api.ErrAddKeyRestart)
	e.wantState("refused confirms", before)

	window := e.open(e.sessionP, e.admin)
	before = e.state()
	begin := e.beginConfirm(e.sessionP)
	s359Want(t, "the replaced window", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrAddKeyRestart)
	e.wantState("replaced window", before)
	if begin.Proposal.ProposalId != applied.ProposalId {
		t.Errorf("begin = %s, want the same approval %s", begin.Proposal.ProposalId, applied.ProposalId)
	}
	if _, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), ""); err != nil {
		t.Errorf("the newest confirmation: %v", err)
	}
}

// s359Action rebuilds the signed action from the text the person sees, so the
// text is proven to show all of it.
func s359Action(t *testing.T, c *apigen.AddKeyConfirmation) enroll.KeyAddAction {
	t.Helper()
	field := func(name string) string {
		for line := range strings.Lines(c.Display) {
			if v, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), name+": "); ok {
				if u, err := strconv.Unquote(v); err == nil {
					return u
				}
				return v
			}
		}
		t.Fatalf("display has no %s:\n%s", name, c.Display)
		return ""
	}
	expires, err := time.Parse(time.RFC3339, field("expires"))
	if err != nil {
		t.Fatal(err)
	}
	return enroll.KeyAddAction{
		Action: field("action"), Org: field("org"), PersonID: field("person_id"), ProposalID: field("proposal_id"),
		SessionID: field("session_id"), Nonce: field("nonce"), Expires: expires.Unix(),
	}
}

func s359Digest(t *testing.T, a enroll.KeyAddAction) string {
	t.Helper()
	d, err := a.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(d[:])
}

func TestS_359_7_WhatTheKeySigns(t *testing.T) {
	e := newS359Env(t, s58Options{extra: []extraKeyOpts{s359Carol}})
	second := seedExtraCredentialForPerson(t, e.ctx, e.appPool, e.admin, e.admin.personID)
	confirm := func(wire facts.ReleaseAssertion) (apigen.AddKeyConfirmResponse, error) {
		return e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
	}
	noWindow := func(label string) {
		t.Helper()
		s359Want(t, label+": finish", e.finish(e.sessionP, enroll.RegisterInput{}), api.ErrAddKeyRestart)
	}

	// Refused signatures over the request itself, then over key.add.
	for _, kind := range []string{"request", "key.add"} {
		if kind == "key.add" {
			pr := e.begin(e.sessionP)
			e.approve(e.sessionP, e.admin, pr.Proposal.ProposalId)
		}
		e.begin(e.sessionP) // opens the request
		before := e.state()
		other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
		wrongOrigin, no := "https://evil.example.com", false
		for label, sign := range map[string]func(challenge string) facts.ReleaseAssertion{
			"another challenge":         func(string) facts.ReleaseAssertion { return s58SignWire(t, e.admin, other, webauthntest.Mutate{}) },
			"another key of the person": func(c string) facts.ReleaseAssertion { return s58SignWire(t, second, c, webauthntest.Mutate{}) },
			"another person's key":      func(c string) facts.ReleaseAssertion { return s58SignWire(t, e.extras[0], c, webauthntest.Mutate{}) },
			"a forged signature": func(c string) facts.ReleaseAssertion {
				return s58SignWire(t, e.admin, c, webauthntest.Mutate{SignWithAnotherKey: true})
			},
			"another origin": func(c string) facts.ReleaseAssertion {
				return s58SignWire(t, e.admin, c, webauthntest.Mutate{Origin: &wrongOrigin})
			},
			"no user verification": func(c string) facts.ReleaseAssertion {
				return s58SignWire(t, e.admin, c, webauthntest.Mutate{UV: &no})
			},
		} {
			begin := e.beginConfirm(e.sessionP)
			_, err := confirm(sign(begin.Confirm.Options.Challenge))
			s359Want(t, kind+": "+label, err, api.ErrForbidden)
			noWindow(kind + ": " + label)
			e.wantState(kind+": "+label, before)
		}
		_, err := confirm(facts.ReleaseAssertion{})
		s359Want(t, kind+": empty", err, api.ErrInvalidParameter)
	}

	// Every field of key.add is bound.
	before := e.state()
	for label, change := range map[string]func(*enroll.KeyAddAction){
		"org":      func(a *enroll.KeyAddAction) { a.Org = "other" },
		"person":   func(a *enroll.KeyAddAction) { a.PersonID = e.extras[0].personID },
		"proposal": func(a *enroll.KeyAddAction) { a.ProposalID = "prp_" + strings.Repeat("0", 32) },
		"session":  func(a *enroll.KeyAddAction) { a.SessionID += "0" },
		"nonce":    func(a *enroll.KeyAddAction) { a.Nonce += "A" },
		"expiry":   func(a *enroll.KeyAddAction) { a.Expires++ },
	} {
		begin := e.beginConfirm(e.sessionP)
		action := s359Action(t, begin.Confirm)
		if got := s359Digest(t, action); got != begin.Confirm.Options.Challenge {
			t.Fatalf("the challenge is not the digest of what is shown: %s, want %s", begin.Confirm.Options.Challenge, got)
		}
		if action.Action != "key.add" || action.Org != "acme" || action.PersonID != e.admin.personID ||
			action.ProposalID != begin.Proposal.ProposalId || action.SessionID != e.sessionP.SessionID ||
			!begin.Confirm.ExpiresAt.Equal(time.Unix(action.Expires, 0)) {
			t.Fatalf("action = %+v", action)
		}
		change(&action)
		_, err := confirm(s58SignWire(t, e.admin, s359Digest(t, action), webauthntest.Mutate{}))
		s359Want(t, "changed "+label, err, api.ErrForbidden)
		noWindow("changed " + label)
	}
	e.wantState("changed fields", before)

	// Two confirms at once: one wins, and sending it again changes nothing.
	begin := e.beginConfirm(e.sessionP)
	wires := []facts.ReleaseAssertion{e.sign(e.admin, begin), e.sign(e.admin, begin)}
	type result struct {
		resp apigen.AddKeyConfirmResponse
		err  error
	}
	results := make(chan result, len(wires))
	for _, wire := range wires {
		go func() {
			resp, err := confirm(wire)
			results <- result{resp, err}
		}()
	}
	var window *apigen.AddKeyConfirmResponse
	for range wires {
		r := <-results
		if r.err == nil && window == nil {
			window = &r.resp
			continue
		}
		s359Want(t, "the losing confirm", r.err, api.ErrAddKeyRestart)
	}
	if window == nil {
		t.Fatal("no confirm won")
	}
	after := e.state()
	if after.Nonces != before.Nonces+1 {
		t.Errorf("signatures recorded = %d, want 1", after.Nonces-before.Nonces)
	}
	for _, wire := range wires {
		_, err := confirm(wire)
		s359Want(t, "sent twice", err, api.ErrAddKeyRestart)
	}
	e.wantState("sent twice", after)
	if err := e.finish(e.sessionP, s359NewKey(t, *window)); err != nil {
		t.Errorf("finish in the winner's window: %v", err)
	}

	// A key whose counter went back is recorded and refused, for both kinds.
	for _, kind := range []string{"request", "key.add"} {
		begin := e.beginConfirm(e.sessionP)
		if kind == "key.add" {
			e.approve(e.sessionP, e.admin, begin.Proposal.ProposalId)
			begin = e.beginConfirm(e.sessionP)
		}
		before := e.state()
		regressions := e.countEventsType(facts.TypeCredentialCounterRegression)
		_, err := confirm(s58SignWire(t, e.admin, begin.Confirm.Options.Challenge, webauthntest.Mutate{Counter: uint32PtrAPI(1)}))
		s359Want(t, kind+": counter regression", err, api.ErrForbidden)
		noWindow(kind + ": counter regression")
		before.Events++
		e.wantState(kind+": counter regression", before)
		if got := e.countEventsType(facts.TypeCredentialCounterRegression); got != regressions+1 {
			t.Errorf("%s: counter regressions recorded = %d, want 1", kind, got-regressions)
		}
	}
}

func TestS_359_7_WaitingKey(t *testing.T) {
	usable := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	bobOpts := s359Bob
	bobOpts.UsableAfter = usable.Unix()
	e := newS359Env(t, s58Options{extra: []extraKeyOpts{bobOpts},
		policy: s359Governance(func(g *engine.Governance) { g.AdminQuorum = intPtrAPI(1) }, s359Both)})
	bob := e.extras[0]
	bobP := e.sessionFor(bob)
	before := e.state()
	_, err := e.svc.BeginAddKey(e.ctx, bobP, "")
	s359Want(t, "begin with a waiting key", err, api.ErrKeyWaiting)
	e.wantState("waiting key", before)
	e.clock.now = usable
	window := e.open(bobP, bob)
	if err := e.finish(bobP, s359NewKey(t, window)); err != nil {
		t.Errorf("finish once the key is usable: %v", err)
	}
}

func TestS_359_8_RevokedOrSignedOut(t *testing.T) {
	endings := map[string]func(e *s359Env, tx pgx.Tx, p api.Principal) error{
		"signed out": func(e *s359Env, tx pgx.Tx, p api.Principal) error {
			_, err := keys.NewWriter(nil).EndSession(e.ctx, tx, "acme", p.PersonID, p.SessionID)
			return err
		},
		"key revoked": func(e *s359Env, tx pgx.Tx, p api.Principal) error {
			_, err := keys.NewWriter(nil).RevokeCredential(e.ctx, tx, "acme", "init", p.CredentialID)
			return err
		},
	}
	for label, end := range endings {
		for _, step := range []string{"confirm", "finish"} {
			for _, waiting := range []bool{false, true} {
				name := step + " " + label
				if waiting {
					name += " while waiting for the lock"
				}
				t.Run(name, func(t *testing.T) {
					e := newS359Env(t, s58Options{})
					begin := e.beginConfirm(e.sessionP)
					wire := e.sign(e.admin, begin)
					call := func() error {
						_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
						return err
					}
					if step == "finish" {
						if err := call(); err != nil {
							t.Fatal(err)
						}
						e.restart()
						window := e.open(e.sessionP, e.admin)
						input := s359NewKey(t, window)
						call = func() error { return e.finish(e.sessionP, input) }
					}
					before := e.state()
					tx, err := e.appPool.Begin(e.ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer tx.Rollback(context.Background())
					if _, err := tx.Exec(e.ctx, `SELECT seq FROM public.mc_lock_head($1::text)`, "acme"); err != nil {
						t.Fatal(err)
					}
					if err := end(e, tx, e.sessionP); err != nil {
						t.Fatal(err)
					}
					done := make(chan error, 1)
					if waiting {
						go func() { done <- call() }()
						e.waitForLockWaiter()
					}
					if err := tx.Commit(e.ctx); err != nil {
						t.Fatal(err)
					}
					if !waiting {
						done <- call()
					}
					s359Want(t, name, <-done, api.ErrUnauthenticated)
					before.Events++ // the sign-out or revoke itself
					e.wantState(name, before)
				})
			}
		}
	}
	t.Run("session expired", func(t *testing.T) {
		e := newS359Env(t, s58Options{})
		e.clock.now = e.sessionP.ExpiresAt.Add(-time.Minute)
		window := e.open(e.sessionP, e.admin)
		before := e.state()
		e.clock.Advance(time.Minute)
		s359Want(t, "finish", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrUnauthenticated)
		_, err := e.svc.BeginAddKey(e.ctx, e.sessionP, "")
		s359Want(t, "begin", err, api.ErrUnauthenticated)
		e.wantState("expired session", before)
	})
}

func (e *s359Env) waitForLockWaiter() {
	e.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			e.t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("the call never waited for the lock")
}

func TestS_359_9_KeyRulesStillApply(t *testing.T) {
	e := newS359Env(t, s58Options{extra: []extraKeyOpts{s359Bob},
		policy: s359Governance(func(g *engine.Governance) { g.AdminQuorum = intPtrAPI(1) }, s359Both)})
	setPolicy := func(mutate func(*engine.Policy)) {
		t.Helper()
		p := e.policy
		g := *p.Governance
		p.Governance = &g
		mutate(&p)
		s58SeedPolicy(t, e.ctx, e.appPool, "acme", p)
	}
	setPolicy(func(p *engine.Policy) { p.Release.AllowSyncedPasskeys = true })
	window := e.open(e.sessionP, e.admin)

	// After the confirmation the rules change: a new wait, no synced passkeys,
	// and Alice is no longer an admin. The approval stands, the key rules are
	// the new ones, and a refused key leaves room for another.
	setPolicy(func(p *engine.Policy) {
		p.Governance.EnrollmentDelaySeconds = intPtrAPI(3600)
		p.Governance.Admins = []string{e.extras[0].personID}
	})
	before := e.state()
	synced := s359Authenticator(t, webauthntest.Options{BackupEligible: true})
	s359Want(t, "synced passkey", e.finish(e.sessionP, s359Register(t, synced, window)), api.ErrSyncedKeyNotAllowed)
	s359Want(t, "key already enrolled", e.finish(e.sessionP, s359Register(t, e.admin.auth, window)), api.ErrConflict)
	broken := s359NewKey(t, window)
	broken.AttestationObject = s359NewKey(t, window).AttestationObject
	if err := e.finish(e.sessionP, broken); err == nil {
		t.Error("a mismatched registration was accepted")
	}
	wrong := window
	wrong.Options.Challenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	if err := e.finish(e.sessionP, s359NewKey(t, wrong)); err == nil {
		t.Error("a registration over another challenge was accepted")
	}
	e.wantState("refused keys", before)
	added, err := e.svc.FinishAddKey(e.ctx, e.sessionP, s359NewKey(t, window), "")
	if err != nil {
		t.Fatalf("an accepted key in the same window: %v", err)
	}
	if want := e.clock.Now().Add(time.Hour).Unix(); added.Credential.UsableAfter.Unix() != want {
		t.Errorf("usable_after = %d, want the new one-hour wait %d", added.Credential.UsableAfter.Unix(), want)
	}

	// Only listed key models.
	setPolicy(func(*engine.Policy) {})
	window = e.open(e.sessionP, e.admin)
	setPolicy(func(p *engine.Policy) { p.Release.AAGUIDs = []string{strings.Repeat("61", 16)} })
	before = e.state()
	s359Want(t, "unlisted key model", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrKeyModelNotAllowed)
	e.wantState("unlisted key model", before)
	// Alice's own key is not listed either. It still confirms on an approval
	// that applied.
	window = e.open(e.sessionP, e.admin)
	if string(window.Options.Attestation) != "direct" {
		t.Errorf("attestation = %q, want direct under a key model list", window.Options.Attestation)
	}
	setPolicy(func(p *engine.Policy) { p.Governance.EnrollmentDelaySeconds = intPtrAPI(0) })
	added, err = e.svc.FinishAddKey(e.ctx, e.sessionP, s359NewKey(t, window), "")
	if err != nil {
		t.Fatalf("finish without a list: %v", err)
	}
	if got := added.Credential.UsableAfter.Unix(); got > e.clock.Now().Unix() {
		t.Errorf("usable_after = %d, want no wait", got)
	}
}

func TestS_359_10_Restart(t *testing.T) {
	e := newS359Env(t, s58Options{})
	begin := e.beginConfirm(e.sessionP)
	wire := e.sign(e.admin, begin)
	window, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
	if err != nil {
		t.Fatal(err)
	}
	before := e.state()

	// The answer to confirm was lost, without a restart: begin again.
	if again := e.beginConfirm(e.sessionP); again.Proposal.ProposalId != begin.Proposal.ProposalId || again.Proposal.Status != apigen.ProposalSummaryStatusApplied {
		t.Errorf("begin after a lost answer = %+v, want the applied request", again)
	}
	e.restart()
	s359Want(t, "finish after a restart", e.finish(e.sessionP, s359NewKey(t, window)), api.ErrAddKeyRestart)
	_, err = e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
	s359Want(t, "old confirm after a restart", err, api.ErrAddKeyRestart)
	again := e.open(e.sessionP, e.admin)
	if again.ProposalId != begin.Proposal.ProposalId {
		t.Errorf("begin after a restart used %s, want %s", again.ProposalId, begin.Proposal.ProposalId)
	}
	if got := e.state(); got.Proposals != before.Proposals || got.Approvals != before.Approvals || got.Keys != before.Keys {
		t.Errorf("state = %+v, want no new request or approval beyond %+v", got, before)
	}
	if err := e.finish(e.sessionP, s359NewKey(t, again)); err != nil {
		t.Fatal(err)
	}
	e.restart()
	if next := e.begin(e.sessionP); next.Proposal.ProposalId == begin.Proposal.ProposalId {
		t.Error("a used approval was offered after a restart")
	}
}

func TestS_359_11_LogAndReplay(t *testing.T) {
	var logs bytes.Buffer
	oldSlog, oldLog := slog.Default(), log.Writer()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	log.SetOutput(&logs)
	defer func() { slog.SetDefault(oldSlog); log.SetOutput(oldLog) }()

	e := newS359Env(t, s58Options{})
	var seen []string // errors and challenges
	var challenges []string
	flowOnce := func() apigen.AddKeyBeginResponse {
		t.Helper()
		begin := e.beginConfirm(e.sessionP)
		window, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
		if err != nil {
			t.Fatal(err)
		}
		challenges = append(challenges, window.Options.Challenge)
		synced := s359Register(t, s359Authenticator(t, webauthntest.Options{BackupEligible: true}), window)
		wrong := window
		wrong.Options.Challenge = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		for _, in := range []enroll.RegisterInput{synced, s359NewKey(t, wrong), {}} {
			err := e.finish(e.sessionP, in)
			if err == nil {
				t.Fatal("a refused registration was accepted")
			}
			seen = append(seen, err.Error())
		}
		if err := e.finish(e.sessionP, s359NewKey(t, window)); err != nil {
			t.Fatal(err)
		}
		return begin
	}
	byRequest := flowOnce()
	e.approve(e.sessionP, e.admin, e.begin(e.sessionP).Proposal.ProposalId)
	byKeyAdd := flowOnce()

	// The log ties the confirmation to its approval.
	action := s359Action(t, byKeyAdd.Confirm)
	var body []byte
	if err := e.adminPool.QueryRow(e.ctx, `SELECT body FROM public.events WHERE type = $1 ORDER BY seq DESC LIMIT 1`,
		facts.TypeCredentialAsserted).Scan(&body); err != nil {
		t.Fatal(err)
	}
	asserted, err := facts.DecodeCredentialAsserted(body)
	if err != nil || asserted.Purpose != facts.PurposeEnroll || asserted.Action != byKeyAdd.Proposal.ProposalId ||
		asserted.Nonce != action.Nonce || asserted.PersonID != e.admin.personID {
		t.Errorf("credential.asserted = %+v err=%v", asserted, err)
	}

	// No event, error or log line holds a registration challenge.
	rows, err := e.adminPool.Query(e.ctx, `SELECT convert_from(body, 'UTF8') FROM public.events`)
	if err != nil {
		t.Fatal(err)
	}
	bodies, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	seen = append(append(seen, bodies...), logs.String())
	for _, c := range challenges {
		for _, s := range seen {
			if strings.Contains(s, c) {
				t.Errorf("a registration challenge appears in %.200q", s)
			}
		}
	}

	// Replaying the log rebuilds the same state.
	tables := []string{"credentials", "nonce_uses", "proposals", "proposal_approvals", "persons", "sessions", "policy_versions"}
	snapshot := func() map[string]string {
		out := map[string]string{}
		for _, table := range tables {
			var all string
			if err := e.adminPool.QueryRow(e.ctx, `SELECT coalesce(json_agg(row_to_json(t) ORDER BY row_to_json(t)::text)::text, '') FROM public.`+table+` t`).Scan(&all); err != nil {
				t.Fatal(err)
			}
			out[table] = all
		}
		return out
	}
	before := snapshot()
	e.exec(`TRUNCATE public.proposal_approvals, public.proposals, public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions, public.policy_versions, public.decisions, public.runs, public.verdicts, public.release_requests`)
	if err := pgx.BeginFunc(e.ctx, e.adminPool, func(tx pgx.Tx) error {
		all := slices.Concat(flow.Projectors(), keys.Projectors(), release.Projectors(), proposals.Projectors())
		return events.Replay(e.ctx, tx, "acme", all...)
	}); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	for table, got := range snapshot() {
		if got != before[table] {
			t.Errorf("replayed %s differs\nbefore %s\nafter  %s", table, before[table], got)
		}
	}
	reports, err := events.Verify(e.ctx, e.adminPool, "acme")
	if err != nil || len(reports) != 1 || !reports[0].OK() {
		t.Errorf("events.Verify = %+v err=%v", reports, err)
	}

	// Both signed actions stay used, even with a new signature over them.
	_, err = e.svc.ApproveProposal(e.ctx, e.sessionP, byRequest.Proposal.ProposalId, e.sign(e.admin, byRequest), "")
	if err == nil {
		t.Error("the request was approved again after the replay")
	}
	challenge, err := base64.RawURLEncoding.DecodeString(byKeyAdd.Confirm.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := e.admin.auth.GetAssertion(testRPID, testOrigin, challenge, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(e.ctx, e.appPool, func(tx pgx.Tx) error {
		_, err := keys.VerifyAndRecordAssertion(e.ctx, tx, keys.NewWriter(nil), keys.AssertionRequest{
			Org: "acme", Actor: "test", CredentialID: e.admin.credentialID, Nonce: action.Nonce,
			Purpose: facts.PurposeEnroll, Action: action.ProposalID, RequireUsable: true, SignedAt: e.clock.Now().Unix(),
			Expect: webauthn.Expect{RPID: testRPID, Origin: testOrigin, Challenge: [32]byte(challenge)},
			Assertion: webauthn.Assertion{
				CredentialID: assertion.CredentialID, AuthenticatorData: assertion.AuthenticatorData,
				ClientDataJSON: assertion.ClientDataJSON, Signature: assertion.Signature, UserHandle: assertion.UserHandle,
			},
		})
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("the key.add action used again = %v, want a used nonce", err)
	}
}

func TestS_359_12_FailureLeavesNothing(t *testing.T) {
	injected := func(t *testing.T, err error) {
		t.Helper()
		var pgErr interface{ SQLState() string }
		if !errors.As(err, &pgErr) || pgErr.SQLState() != "P0001" {
			t.Fatalf("err = %v, want the injected failure", err)
		}
	}
	// When the statement fails, and when only the commit does.
	for _, at := range []string{"statement", "commit"} {
		t.Run(at, func(t *testing.T) {
			e := newS359Env(t, s58Options{})
			e.exec(`CREATE FUNCTION public.s359_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 's359'; END $$`)
			failOn := func(eventType string) (undo func()) {
				timing, each := `CREATE TRIGGER s359_fail BEFORE INSERT`, ``
				if at == "commit" {
					timing, each = `CREATE CONSTRAINT TRIGGER s359_fail AFTER INSERT`, `DEFERRABLE INITIALLY DEFERRED`
				}
				e.exec(timing + ` ON public.events ` + each + ` FOR EACH ROW WHEN (NEW.type = '` + eventType + `') EXECUTE FUNCTION public.s359_fail()`)
				return func() { e.exec(`DROP TRIGGER s359_fail ON public.events`) }
			}
			failedConfirm := func(eventType string) {
				t.Helper()
				begin := e.beginConfirm(e.sessionP)
				before := e.state()
				undo := failOn(eventType)
				_, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, e.sign(e.admin, begin), "")
				if at == "statement" && eventType == facts.TypeCredentialAsserted {
					// The keys package reports any failure to record a
					// signature as a refused signature.
					s359Want(t, "failed confirm", err, api.ErrForbidden)
				} else {
					injected(t, err)
				}
				undo()
				e.wantState("failed confirm", before)
				s359Want(t, "finish after a failed confirm", e.finish(e.sessionP, enroll.RegisterInput{}), api.ErrAddKeyRestart)
			}
			failedConfirm(facts.TypeProposalApplied)
			e.open(e.sessionP, e.admin) // applies the request, so key.add is next
			failedConfirm(facts.TypeCredentialAsserted)
			window := e.open(e.sessionP, e.admin)

			input := s359NewKey(t, window)
			before := e.state()
			undo := failOn(facts.TypeCredentialEnrolled)
			injected(t, e.finish(e.sessionP, input))
			undo()
			e.wantState("failed finish", before)
			if err := e.finish(e.sessionP, input); err != nil {
				t.Errorf("finish again in the same window: %v", err)
			}
		})
	}

	// A changed fact stops every step.
	for label, tamper := range map[string]func(e *s359Env, proposalID string){
		"request": func(e *s359Env, id string) {
			e.exec(`UPDATE public.proposals SET action_body = $2 WHERE proposal_id = $1`, id, []byte(`{"tampered":true}`))
		},
		"person": func(e *s359Env, _ string) {
			e.exec(`UPDATE public.persons SET roles = $2 WHERE person_id = $1`, e.admin.personID, []string{"admin", "member"})
		},
		"policy": func(e *s359Env, _ string) {
			e.exec(`ALTER TABLE public.events DISABLE TRIGGER ALL`)
			e.exec(`UPDATE public.events SET body = body || ' '::bytea WHERE type = $1`, facts.TypePolicyVersion)
			e.exec(`ALTER TABLE public.events ENABLE TRIGGER ALL`)
		},
	} {
		t.Run("tampered "+label, func(t *testing.T) {
			for _, step := range []string{"begin", "confirm", "confirm key.add", "finish"} {
				e := newS359Env(t, s58Options{})
				if step == "confirm key.add" {
					s126ApplyKeyEnroll(t, e.s58Env, e.admin.personID)
				}
				begin := e.beginConfirm(e.sessionP)
				wire := e.sign(e.admin, begin)
				call := func() error { _, err := e.svc.BeginAddKey(e.ctx, e.sessionP, ""); return err }
				switch step {
				case "confirm", "confirm key.add":
					call = func() error { _, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, ""); return err }
				case "finish":
					window, err := e.svc.ConfirmAddKey(e.ctx, e.sessionP, wire, "")
					if err != nil {
						t.Fatal(err)
					}
					input := s359NewKey(t, window)
					call = func() error { return e.finish(e.sessionP, input) }
				}
				tamper(e, begin.Proposal.ProposalId)
				before := e.state()
				s359Want(t, step, call(), api.ErrChainInvalid)
				e.wantState(step, before)
			}
		})
	}
}
