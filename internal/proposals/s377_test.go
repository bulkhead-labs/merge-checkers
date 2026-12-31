package proposals_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// s377Change is one suggested change in the log.
type s377Change struct {
	id     string
	action engine.ProposalAction
}

type s377Env struct {
	*testEnv
	alice, bob testPerson
	policy     engine.Policy
	hash       string
}

// newS377Env is a gate with two admins, alice and bob. One approval is enough
// and changes wait delay seconds.
func newS377Env(t *testing.T, delay int) *s377Env {
	t.Helper()
	e := &s377Env{testEnv: newTestEnv(t)}
	people := e.seedWorld(
		personSpec{Login: "alice", GitHubID: 101, Creds: []credSpec{{}, {}}},
		personSpec{Login: "bob", GitHubID: 102},
	)
	e.alice, e.bob = people[0], people[1]
	admins := []string{e.alice.PersonID, e.bob.PersonID}
	slices.Sort(admins)
	e.policy = makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: admins, AdminQuorum: intPtr(1), ChangeDelaySeconds: intPtr(delay)}
	})
	e.hash = e.seedPolicy(e.policy)
	return e
}

func (e *s377Env) now() time.Time { return e.clock.Now().UTC().Truncate(time.Microsecond) }

func (e *s377Env) suggest(kind string, policy *engine.Policy, mutate func(*engine.ProposalAction)) s377Change {
	e.t.Helper()
	action := testProposalAction(kind, e.org, e.hash, "", e.now())
	action.AppliesAt += int64(*e.policy.Governance.ChangeDelaySeconds)
	if mutate != nil {
		mutate(&action)
	}
	id, created := e.appendCreated(action, policy, e.alice.PersonID, "", e.now())
	return s377Change{id, created.Action}
}

// enrollChange suggests a change that takes nothing away from anyone.
func (e *s377Env) enrollChange() s377Change {
	e.t.Helper()
	return e.suggest("key.enroll", nil, func(a *engine.ProposalAction) { a.PersonID = e.bob.PersonID })
}

func (e *s377Env) approve(cred testCred, c s377Change) {
	e.t.Helper()
	wire, count := signProposalAction(e.t, cred, c.action, webauthntest.Mutate{})
	e.appendApproval(cred, c.id, c.action, wire, count, e.now())
}

func (e *s377Env) rejectAction(c s377Change) engine.RejectAction {
	e.t.Helper()
	nonce, err := proposals.NewNonce()
	if err != nil {
		e.t.Fatal(err)
	}
	return engine.RejectAction{
		Action: engine.ActionProposalReject, Org: e.org, ProposalID: c.id,
		ProposalDigest: mustDigest(e.t, c.action), Nonce: nonce,
		Expires: e.now().Unix() + facts.RejectTTLSeconds,
	}
}

func s377Sign(t *testing.T, cred testCred, digest [32]byte, mutate webauthntest.Mutate) (facts.ReleaseAssertion, int64) {
	t.Helper()
	a, err := cred.Auth.GetAssertion(testRPID, testOrigin, digest[:], mutate)
	if err != nil {
		t.Fatal(err)
	}
	count, err := webauthn.SignCountFromAuthenticatorData(a.AuthenticatorData)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	return facts.ReleaseAssertion{
		CredentialID: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJSON: b64(a.ClientDataJSON), Signature: b64(a.Signature), UserHandle: b64(a.UserHandle),
	}, int64(count)
}

// signReject signs a reject of c and returns its two payloads.
func (e *s377Env) signReject(cred testCred, c s377Change) (facts.CredentialAsserted, facts.ProposalRejected) {
	e.t.Helper()
	action := e.rejectAction(c)
	digest, err := action.Digest()
	if err != nil {
		e.t.Fatal(err)
	}
	wire, count := s377Sign(e.t, cred, digest, webauthntest.Mutate{})
	return facts.CredentialAsserted{
		CredentialID: cred.CredentialID, PersonID: cred.PersonID, Nonce: action.Nonce,
		SignCount: count, Purpose: facts.PurposeReject, Action: c.id,
	}, facts.ProposalRejected{Action: action, PersonID: cred.PersonID, Assertion: wire}
}

func (e *s377Env) try(fn func(ctx context.Context, tx pgx.Tx, log *events.Log) error) error {
	e.t.Helper()
	tx, err := e.appPool.Begin(e.ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := fn(e.ctx, tx, proposals.NewFullLog(e.now())); err != nil {
		return err
	}
	return tx.Commit(e.ctx)
}

func (e *s377Env) reject(cred testCred, c s377Change) error {
	e.t.Helper()
	asserted, rejected := e.signReject(cred, c)
	return e.write(asserted, rejected)
}

// write records a reject the way the app does.
func (e *s377Env) write(asserted facts.CredentialAsserted, rejected facts.ProposalRejected) error {
	e.t.Helper()
	return e.try(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
		if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", asserted); err != nil {
			return err
		}
		_, err := proposals.NewWriter(log).AppendProposalRejected(ctx, tx, e.org, "app", rejected, e.now())
		return err
	})
}

// force puts a reject in the log without the writer's own check, as a
// compromised app could. asserted may be nil.
func (e *s377Env) force(asserted *facts.CredentialAsserted, rejected facts.ProposalRejected) error {
	e.t.Helper()
	return e.try(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
		if asserted != nil {
			if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", *asserted); err != nil {
				return err
			}
		}
		draft, err := proposals.DraftProposalRejected("app", rejected)
		if err != nil {
			return err
		}
		draft.At = e.now()
		_, err = log.Append(ctx, tx, e.org, draft)
		return err
	})
}

func (e *s377Env) mustReject(cred testCred, c s377Change) proposals.Verified {
	e.t.Helper()
	if err := e.reject(cred, c); err != nil {
		e.t.Fatalf("reject: %v", err)
	}
	return e.want(c, "rejected")
}

func (e *s377Env) want(c s377Change, status string) proposals.Verified {
	e.t.Helper()
	v, err := e.load(c.id)
	if err != nil {
		e.t.Fatalf("load: %v", err)
	}
	if v.Row.Status != status || (v.Rejected != nil) != (status == "rejected") {
		e.t.Fatalf("status = %q rejected = %v, want %q", v.Row.Status, v.Rejected, status)
	}
	return v
}

// wantInvalid requires that the change can't be read at all, so that no reader
// takes it for an open one.
func (e *s377Env) wantInvalid(label string, c s377Change, reason string) {
	e.t.Helper()
	_, err := e.load(c.id)
	if !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), reason) {
		e.t.Errorf("%s: load = %v, want ErrInvalid with %q", label, err, reason)
	}
}

func (e *s377Env) sweep() {
	e.t.Helper()
	if err := proposals.NewSweeperWithClock(e.appPool, e.clock.Now).RunSweep(e.ctx); err != nil {
		e.t.Fatal(err)
	}
}

// S-377-1 and S-377-3: a reject closes a change that waits for approvals and one
// that waits for its time, and nothing applies later.
func TestS377_1_3_RejectClosesTheChange(t *testing.T) {
	e := newS377Env(t, 48*3600)
	next := e.policy
	next.Release.AllowSyncedPasskeys = true
	pending := e.suggest("policy.change", &next, func(a *engine.ProposalAction) { a.PolicyHash = engine.HashPolicy(next) })
	approved := e.enrollChange()
	e.approve(e.alice.Creds[0], approved)
	e.want(approved, "approved")

	before := e.countEvents()
	v := e.mustReject(e.bob.Creds[0], pending)
	if v.Rejected.Rejected.PersonID != e.bob.PersonID || !v.Rejected.At.Equal(e.now()) || v.LatestPolicy != e.hash {
		t.Errorf("rejected = %+v latest policy %s, want bob, now and the same rules", v.Rejected, v.LatestPolicy)
	}
	// Past the 24 hours a change has to collect approvals: an approved change
	// still waits, so it can still be rejected, also by who approved it.
	e.clock.Advance(25 * time.Hour)
	e.mustReject(e.alice.Creds[0], approved)
	if got := e.countEvents(); got != before+4 {
		t.Errorf("two rejects wrote %d events, want 4", got-before)
	}
	if err := e.reject(e.bob.Creds[0], approved); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Errorf("second reject = %v, want not open", err)
	}

	e.clock.Advance(48 * time.Hour)
	before = e.countEvents()
	e.sweep()
	err := e.try(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
		_, err := proposals.Apply(ctx, tx, log, e.org, "app", e.now(), e.want(approved, "rejected"))
		return err
	})
	if !errors.Is(err, proposals.ErrNotReady) {
		t.Errorf("apply a rejected change = %v, want ErrNotReady", err)
	}
	if got := e.countEvents(); got != before {
		t.Errorf("the sweep wrote %d events after the rejects", got-before)
	}
	e.want(pending, "rejected")
}

// S-377-4: nobody rejects the revocation of their own key, with any of their
// keys, and a signed one placed in the log does not verify.
func TestS377_4_OwnKeyRevocation(t *testing.T) {
	e := newS377Env(t, 0)
	revoke := func() s377Change {
		return e.suggest("key.revoke", nil, func(a *engine.ProposalAction) { a.CredentialID = e.alice.Creds[0].CredentialID })
	}
	c := revoke()
	for i, cred := range e.alice.Creds {
		if err := e.reject(cred, c); !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), proposals.ErrOwnRemoval.Error()) {
			t.Errorf("own revocation with key %d = %v, want own removal", i, err)
		}
	}
	e.want(c, "pending")
	e.mustReject(e.bob.Creds[0], c)

	forced := revoke()
	asserted, rejected := e.signReject(e.alice.Creds[1], forced)
	if err := e.force(&asserted, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("own revocation in the log", forced, proposals.ErrOwnRemoval.Error())
}

// S-377-5: nobody rejects a rules change that takes them off the admin list.
func TestS377_5_OwnAdminRemoval(t *testing.T) {
	e := newS377Env(t, 0)
	next := e.policy
	next.Governance = &engine.Governance{Admins: []string{e.bob.PersonID}, AdminQuorum: intPtr(1), ChangeDelaySeconds: intPtr(0)}
	suggest := func() s377Change {
		return e.suggest("policy.change", &next, func(a *engine.ProposalAction) { a.PolicyHash = engine.HashPolicy(next) })
	}
	c := suggest()
	if err := e.reject(e.alice.Creds[0], c); !errors.Is(err, facts.ErrInvalid) || !strings.Contains(err.Error(), proposals.ErrOwnRemoval.Error()) {
		t.Errorf("own admin removal = %v, want own removal", err)
	}
	e.want(c, "pending")
	e.mustReject(e.bob.Creds[0], c)

	forced := suggest()
	asserted, rejected := e.signReject(e.alice.Creds[0], forced)
	if err := e.force(&asserted, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("own admin removal in the log", forced, proposals.ErrOwnRemoval.Error())
}

func TestS377_CrossUse_ApprovalIsNoReject(t *testing.T) {
	e := newS377Env(t, 3600)
	cred := e.alice.Creds[0]

	// The stored approval itself, with the reject naming the approval's nonce.
	c := e.enrollChange()
	wire, count := signProposalAction(t, cred, c.action, webauthntest.Mutate{})
	e.appendApproval(cred, c.id, c.action, wire, count, e.now())
	action := e.rejectAction(c)
	action.Nonce = c.action.Nonce
	if err := e.force(nil, facts.ProposalRejected{Action: action, PersonID: cred.PersonID, Assertion: wire}); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("stored approval", c, "found 0")

	// An approval signature recorded as if it had been a reject.
	c = e.enrollChange()
	wire, count = signProposalAction(t, cred, c.action, webauthntest.Mutate{})
	action = e.rejectAction(c)
	asserted := facts.CredentialAsserted{
		CredentialID: cred.CredentialID, PersonID: cred.PersonID, Nonce: action.Nonce,
		SignCount: int64(count), Purpose: facts.PurposeReject, Action: c.id,
	}
	if err := e.force(&asserted, facts.ProposalRejected{Action: action, PersonID: cred.PersonID, Assertion: wire}); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("approval signature", c, "assertion verification")
}

func TestS377_CrossUse_RejectIsNoApproval(t *testing.T) {
	e := newS377Env(t, 3600)
	c := e.enrollChange()
	asserted, rejected := e.signReject(e.alice.Creds[0], c)
	asserted.Purpose, asserted.Nonce = facts.PurposeProposal, c.action.Nonce
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		log := proposals.NewFullLog(e.now())
		if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", asserted); err != nil {
			return err
		}
		_, err := proposals.NewWriter(log).AppendProposalApproved(ctx, tx, e.org, "app", facts.ProposalApproved{
			ProposalID: c.id, PersonID: asserted.PersonID, CredentialID: asserted.CredentialID,
			Digest: mustDigest(t, c.action), Assertion: rejected.Assertion,
		}, e.now())
		return err
	})
	e.wantInvalid("reject as an approval", c, "assertion verification")
}

func TestS377_CrossUse_RejectOfAnotherChange(t *testing.T) {
	e := newS377Env(t, 3600)
	a, b := e.enrollChange(), e.enrollChange()
	asserted, rejected := e.signReject(e.alice.Creds[0], a)
	asserted.Action = b.id

	// Only the id moved: the digest still names the other change.
	rejected.Action.ProposalID = b.id
	if err := e.force(&asserted, rejected); err == nil || !strings.Contains(err.Error(), "digest does not match") {
		t.Errorf("reject with another change's digest = %v, want refused", err)
	}
	e.want(b, "pending")

	// Both moved: the signature no longer covers it.
	rejected.Action.ProposalDigest = mustDigest(t, b.action)
	if err := e.write(asserted, rejected); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("writer accepted a moved reject: %v", err)
	}
	if err := e.force(&asserted, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("moved reject", b, "assertion verification")
	e.want(a, "pending")
}

func TestS377_CheckRejecter(t *testing.T) {
	const me, other = "per_a", "per_b"
	both := []string{me, other}
	for name, tc := range map[string]struct {
		action, owner string
		admins, next  []string
		ok, own       bool
	}{
		"person.add":                 {action: "person.add", admins: both, ok: true},
		"key.enroll":                 {action: "key.enroll", admins: both, ok: true},
		"revoke own key":             {action: "key.revoke", admins: both, owner: me, own: true},
		"revoke another's key":       {action: "key.revoke", admins: both, owner: other, ok: true},
		"revoke an unknown key":      {action: "key.revoke", admins: both},
		"rules keep me":              {action: "policy.change", admins: both, next: both, ok: true},
		"rules remove another admin": {action: "policy.change", admins: both, next: []string{me}, ok: true},
		"rules remove me":            {action: "policy.change", admins: both, next: []string{other}, own: true},
		"rules with no new admins":   {action: "policy.change", admins: both, own: true},
		"person.set_roles":           {action: "person.set_roles", admins: both, next: both},
		"person.remove":              {action: "person.remove", admins: both, next: both},
		"unknown kind":               {action: "other", admins: both, next: both},
	} {
		err := proposals.CheckRejecter(proposals.Verified{
			Action: engine.ProposalAction{Action: tc.action}, Admins: tc.admins, NewAdmins: tc.next, RevokedKeyOwner: tc.owner,
		}, me)
		if (err == nil) != tc.ok || errors.Is(err, proposals.ErrOwnRemoval) != tc.own {
			t.Errorf("%s: %v, want ok=%v own=%v", name, err, tc.ok, tc.own)
		}
	}
}

// The admins on both sides come from the policies and the people as they were
// when the change was suggested, also when governance.admins is not set.
func TestS377_NewAdminsFollowGovernance(t *testing.T) {
	e := newS377Env(t, 0)
	everyone := e.policy.Governance.Admins
	onlyBob := []string{e.bob.PersonID}
	with := func(g *engine.Governance) s377Change {
		next := e.policy
		next.Governance = g
		return e.suggest("policy.change", &next, func(a *engine.ProposalAction) { a.PolicyHash = engine.HashPolicy(next) })
	}
	check := func(name string, c s377Change, admins, next []string, mayAlice bool) {
		t.Helper()
		v := e.want(c, "pending")
		if !slices.Equal(v.Admins, admins) || !slices.Equal(v.NewAdmins, next) {
			t.Errorf("%s: admins %v -> %v, want %v -> %v", name, v.Admins, v.NewAdmins, admins, next)
		}
		if err := proposals.CheckRejecter(v, e.alice.PersonID); (err == nil) != mayAlice {
			t.Errorf("%s: alice's reject = %v, want allowed=%v", name, err, mayAlice)
		}
	}
	check("list removed", with(&engine.Governance{ChangeDelaySeconds: intPtr(0)}), everyone, everyone, true)
	check("list changed", with(&engine.Governance{Admins: onlyBob, AdminQuorum: intPtr(1)}), everyone, onlyBob, false)

	e.policy.Governance = &engine.Governance{ChangeDelaySeconds: intPtr(0)}
	e.hash = e.seedPolicy(e.policy)
	check("list added", with(&engine.Governance{Admins: onlyBob, AdminQuorum: intPtr(1)}), everyone, onlyBob, false)
}

// A reject that was signed but can't count makes the change unreadable, never
// open.
func TestS377_Tamper_Signer(t *testing.T) {
	e := newS377Env(t, 3600)
	cred := e.alice.Creds[0]

	c := e.enrollChange()
	_, rejected := e.signReject(cred, c)
	if err := e.force(nil, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("no credential.asserted", c, "found 0")

	c = e.enrollChange()
	asserted, rejected := e.signReject(cred, c)
	asserted.Purpose = facts.PurposeProposal
	if err := e.force(&asserted, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("asserted for another purpose", c, "found 0")

	c = e.enrollChange()
	asserted, rejected = e.signReject(cred, c)
	rejected.PersonID = e.bob.PersonID
	if err := e.force(&asserted, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("another person named", c, "person does not match")

	c = e.enrollChange()
	asserted, rejected = e.signReject(cred, c)
	e.tx(func(ctx context.Context, tx pgx.Tx) error {
		log := proposals.NewFullLog(e.now())
		if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", asserted); err != nil {
			return err
		}
		_, err := keys.NewWriter(log).RevokeCredential(ctx, tx, e.org, "app", cred.CredentialID)
		return err
	})
	if err := e.force(nil, rejected); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("revoked key", c, "revoked before signing")
}

func TestS377_Tamper_NotAnAdmin(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{}, personSpec{Roles: []string{facts.RoleMember}})
	x := &s377Env{testEnv: e, alice: people[0], bob: people[1]}
	x.policy = makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{ChangeDelaySeconds: intPtr(0)}
	})
	x.hash = e.seedPolicy(x.policy)
	c := x.enrollChange()
	asserted, rejected := x.signReject(x.bob.Creds[0], c)
	if err := x.write(asserted, rejected); !errors.Is(err, facts.ErrInvalid) {
		t.Errorf("a member's reject = %v, want refused", err)
	}
	x.want(c, "pending")
	if err := x.force(&asserted, rejected); err != nil {
		t.Fatal(err)
	}
	x.wantInvalid("a member's reject in the log", c, "not an effective admin")
}

func TestS377_Tamper_EventAndRow(t *testing.T) {
	e := newS377Env(t, 3600)
	rejected := func() (s377Change, int64) {
		c := e.enrollChange()
		return c, e.mustReject(e.alice.Creds[0], c).Rejected.Seq
	}

	c, seq := rejected()
	e.rewriteEventPayload(seq, func(p map[string]any) {
		a := p["assertion"].(map[string]any)
		sig := []byte(a["signature"].(string))
		if sig[20] == 'A' {
			sig[20] = 'B'
		} else {
			sig[20] = 'A'
		}
		a["signature"] = string(sig)
	})
	e.wantInvalid("damaged signature", c, "assertion verification")

	c, seq = rejected()
	e.rewriteEventPayload(seq, func(p map[string]any) {
		a := p["action"].(map[string]any)
		a["proposal_digest"] = strings.Repeat("A", 43)
	})
	e.wantInvalid("changed digest", c, "another change")

	c, seq = rejected()
	e.rewriteEventPayload(seq, func(p map[string]any) { p["reason"] = "x" })
	e.wantInvalid("extra field", c, "payload")

	for _, tc := range []struct{ name, set string }{
		{"row says pending", `status='pending', rejected_seq=NULL, rejected_at=NULL, rejected_by=NULL`},
		{"row says superseded", `status='superseded', superseded_seq=1, superseded_at=now(), superseded_reason='precondition', rejected_seq=NULL, rejected_at=NULL, rejected_by=NULL`},
		{"another person", `rejected_by='` + e.bob.PersonID + `'`},
		{"another event", `rejected_seq=1`},
	} {
		c, _ = rejected()
		if _, err := e.ownerPool.Exec(e.ctx, `UPDATE public.proposals SET `+tc.set+` WHERE proposal_id=$1`, c.id); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		e.wantInvalid(tc.name, c, "")
	}

	// The row says rejected and the log does not.
	c = e.enrollChange()
	if _, err := e.ownerPool.Exec(e.ctx, `UPDATE public.proposals SET status='rejected', rejected_seq=1, rejected_at=now(), rejected_by=$2 WHERE proposal_id=$1`,
		c.id, e.bob.PersonID); err != nil {
		t.Fatal(err)
	}
	e.wantInvalid("no event", c, "closed columns")
}

// The log itself refuses a reject of a closed change and anything after one.
func TestS377_Tamper_Order(t *testing.T) {
	e := newS377Env(t, 0)
	cred := e.alice.Creds[0]

	applied := e.enrollChange()
	e.approve(cred, applied)
	e.sweep()
	e.want(applied, "applied")
	asserted, rejected := e.signReject(cred, applied)
	if err := e.force(&asserted, rejected); err == nil || !strings.Contains(err.Error(), "not open") {
		t.Errorf("reject after applied = %v, want refused", err)
	}
	e.want(applied, "applied")

	c := e.enrollChange()
	e.mustReject(e.bob.Creds[0], c)
	wire, count := signProposalAction(t, cred, c.action, webauthntest.Mutate{})
	if err := e.try(func(ctx context.Context, tx pgx.Tx, log *events.Log) error {
		if _, err := keys.NewWriter(log).RecordAssertion(ctx, tx, e.org, "app", facts.CredentialAsserted{
			CredentialID: cred.CredentialID, PersonID: cred.PersonID, Nonce: c.action.Nonce,
			SignCount: int64(count), Purpose: facts.PurposeProposal, Action: c.id,
		}); err != nil {
			return err
		}
		_, err := proposals.NewWriter(log).AppendProposalApproved(ctx, tx, e.org, "app", facts.ProposalApproved{
			ProposalID: c.id, PersonID: cred.PersonID, CredentialID: cred.CredentialID,
			Digest: mustDigest(t, c.action), Assertion: wire,
		}, e.now())
		return err
	}); err == nil {
		t.Error("an approval after the reject was accepted")
	}
	e.want(c, "rejected")

	// Too late to sign, and too late to reject a change that expired.
	late := e.enrollChange()
	asserted, rejected = e.signReject(cred, late)
	e.clock.Advance(time.Duration(facts.RejectTTLSeconds+1) * time.Second)
	if err := e.write(asserted, rejected); err == nil || !strings.Contains(err.Error(), "outside its lifetime") {
		t.Errorf("reject signed too long ago = %v, want refused", err)
	}
	e.clock.Advance(24 * time.Hour)
	if err := e.reject(cred, late); err == nil || !strings.Contains(err.Error(), "after the proposal expires") {
		t.Errorf("reject of an expired change = %v, want refused", err)
	}
	e.want(late, "pending")
}

func TestS377_Replay(t *testing.T) {
	e := newS377Env(t, 3600)
	pending, approved := e.enrollChange(), e.enrollChange()
	e.approve(e.alice.Creds[0], approved)
	e.mustReject(e.bob.Creds[0], pending)
	e.mustReject(e.bob.Creds[0], approved)
	again := e.enrollChange()
	e.approve(e.alice.Creds[0], again)

	tables := []string{"persons", "credentials", "nonce_uses", "policy_versions", "proposal_approvals", "proposals"}
	snapshot := func() map[string][]string {
		out := map[string][]string{}
		for _, table := range tables {
			out[table] = snapshotJSON(t, e.ownerPool, `SELECT row_to_json(t)::text FROM public.`+table+` t ORDER BY 1`)
		}
		return out
	}
	before := snapshot()
	if len(before["proposals"]) != 3 {
		t.Fatalf("proposals = %v, want 3", before["proposals"])
	}
	if _, err := e.ownerPool.Exec(e.ctx, `TRUNCATE public.proposal_approvals, public.proposals, public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions, public.policy_versions, public.decisions, public.runs, public.verdicts, public.release_requests`); err != nil {
		t.Fatal(err)
	}
	tx, err := e.ownerPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := events.Replay(e.ctx, tx, e.org, slices.Concat(flow.Projectors(), keys.Projectors(), release.Projectors(), proposals.Projectors())...); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	after := snapshot()
	for _, table := range tables {
		if !slices.Equal(before[table], after[table]) {
			t.Errorf("replayed %s differs\nbefore=%v\nafter=%v", table, before[table], after[table])
		}
	}
	e.want(pending, "rejected")
	e.want(approved, "rejected")
	e.want(again, "approved")
}

func TestS377_DisplayReject(t *testing.T) {
	change := engine.ProposalAction{
		Action: "key.revoke", Org: "acme", BasePolicyHash: strings.Repeat("b", 64), AppliesAt: 1800000000,
		Nonce: strings.Repeat("N", 43), Expires: 1800086400, CredentialID: "AQID",
	}
	reject := engine.RejectAction{
		Action: engine.ActionProposalReject, Org: "acme\nx", ProposalID: "prp_1", ProposalDigest: "D", Nonce: "R", Expires: 1800000300,
	}
	want := `Reject a suggested change. This does not approve it. The rules stay the same.

action: "proposal.reject"
org: "acme\nx"
proposal_id: "prp_1"
proposal_digest: "D"
expires: 2027-01-15T08:05:00Z
nonce: "R"

The change you reject:

` + strings.SplitN(proposals.Display(change), "\n\n", 2)[1]
	if got := proposals.DisplayReject(reject, change); got != want {
		t.Errorf("display =\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(want, `credential_id: "AQID"`) {
		t.Error("the change's own fields are missing")
	}
}
