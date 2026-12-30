package release_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

// s356World is a gate with three people on the release list, one snapshot of
// PR 1 and a policy.
type s356World struct {
	*testEnv
	creds  []testCred
	policy engine.Policy
}

func newS356World(t *testing.T, mutate func(*engine.Policy, []testCred)) *s356World {
	t.Helper()
	e := newTestEnv(t)
	w := &s356World{testEnv: e}
	w.creds = e.seedWorld([2]interface{}{"ada", int64(1)}, [2]interface{}{"ben", int64(2)}, [2]interface{}{"cat", int64(3)})
	w.policy = engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	w.policy.Release.Approvers = []string{w.creds[0].PersonID, w.creds[1].PersonID, w.creds[2].PersonID}
	if mutate != nil {
		mutate(&w.policy, w.creds)
	}
	w.setPolicy(w.policy)
	w.snapshot(1, testHead)
	return w
}

func (w *s356World) append(d events.Draft) events.Event {
	w.t.Helper()
	var ev events.Event
	w.tx(func(ctx context.Context, tx pgx.Tx) error {
		evs, err := w.log.Append(ctx, tx, w.org, d)
		if err == nil {
			ev = evs[0]
		}
		return err
	})
	return ev
}

func (w *s356World) setPolicy(p engine.Policy) events.Event {
	w.policy = p
	return w.append(events.Draft{
		Type: facts.TypePolicyVersion, Actor: "app", Subject: engine.HashPolicy(p), Payload: facts.PolicyVersion{Policy: p},
	})
}

func (w *s356World) snapshot(pr int64, head string) events.Event {
	return w.append(events.Draft{
		Type: facts.TypePRSnapshot, Actor: "ingest", Subject: facts.DenySubject(testRepo, pr),
		Payload: facts.PRSnapshot{
			Repo: testRepo, PR: pr, Head: head, Base: testBase, BaseRef: "main",
			Entries: []facts.SnapshotEntry{}, Links: []facts.SnapshotLink{}, Complete: true,
			Initiators: []int64{9}, InitiatorsComplete: true,
		},
	})
}

func (w *s356World) denyAction() engine.DenyAction {
	w.t.Helper()
	nonce, err := release.NewNonce()
	if err != nil {
		w.t.Fatal(err)
	}
	a := engine.DenyAction{
		Action: engine.ActionDeny, Org: w.org, Repo: testRepo, PR: 1, Head: testHead, Base: testBase, BaseRef: "main",
		PolicyHash: engine.HashPolicy(w.policy), Reason: "not safe", Nonce: nonce, Expires: w.clock.now.Unix() + 60,
	}
	a.Decision = engine.DecisionID(engine.Key{Org: a.Org, Repo: a.Repo, Head: a.Head, Base: a.Base, BaseRef: a.BaseRef, PolicyHash: a.PolicyHash})
	return a
}

type s356Deny struct {
	action   engine.DenyAction
	mutate   webauthntest.Mutate
	at       time.Time
	purpose  string                                     // default deny
	target   string                                     // default the deny id
	raw      bool                                       // append without the writer's own verification
	skip     bool                                       // no credential.asserted
	late     bool                                       // credential.asserted after the deny
	tamper   func(*facts.ReleaseAssertion)              // after signing
	signOver func(engine.DenyAction) [32]byte           // default the action digest
	before   func(ctx context.Context, tx pgx.Tx) error // before deny.recorded, same tx
}

// deny signs d with cred and appends it in one transaction. raw skips the
// writer's check, as a writer with a bug would, so that readers are tested.
func (w *s356World) deny(cred testCred, d s356Deny) (string, error) {
	w.t.Helper()
	id, err := d.action.ID()
	if err != nil {
		w.t.Fatal(err)
	}
	digest, _ := d.action.Digest()
	if d.signOver != nil {
		digest = d.signOver(d.action)
	}
	signed := signForDigest(w.t, cred, digest, d.mutate)
	if d.tamper != nil {
		d.tamper(&signed.wire)
	}
	if d.at.IsZero() {
		d.at = w.clock.now
	}
	if d.purpose == "" {
		d.purpose = facts.PurposeDeny
	}
	if d.target == "" {
		d.target = id
	}
	count, err := webauthn.SignCountFromAuthenticatorData(signed.assertion.AuthenticatorData)
	if err != nil {
		w.t.Fatal(err)
	}
	tx, err := w.appPool.Begin(w.ctx)
	if err != nil {
		w.t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	assert := func() error {
		_, err := w.keysWriter.RecordAssertion(w.ctx, tx, w.org, "app", facts.CredentialAsserted{
			CredentialID: cred.CredentialID, PersonID: cred.PersonID, Nonce: d.action.Nonce,
			SignCount: int64(count), Purpose: d.purpose, Action: d.target,
		})
		return err
	}
	if !d.skip && !d.late {
		if err := assert(); err != nil {
			return id, err
		}
	}
	if d.before != nil {
		if err := d.before(w.ctx, tx); err != nil {
			w.t.Fatal(err)
		}
	}
	if d.raw {
		draft, err := release.DraftDenyRecorded("app", d.action, signed.wire)
		if err != nil {
			return id, err
		}
		draft.At = d.at
		if _, err := w.log.Append(w.ctx, tx, w.org, draft); err != nil {
			return id, err
		}
	} else if _, err := w.pubWriter.AppendDenyRecorded(w.ctx, tx, w.org, "app", d.action, signed.wire, d.at); err != nil {
		return id, err
	}
	if d.late {
		if err := assert(); err != nil {
			return id, err
		}
	}
	return id, tx.Commit(w.ctx)
}

func (w *s356World) mustDeny(cred testCred) string {
	w.t.Helper()
	id, err := w.deny(cred, s356Deny{action: w.denyAction()})
	if err != nil {
		w.t.Fatalf("deny: %v", err)
	}
	return id
}

func (w *s356World) load(head string) ([]engine.Deny, error) {
	w.t.Helper()
	var out []engine.Deny
	var loadErr error
	w.readTx(func(ctx context.Context, tx pgx.Tx) error {
		out, loadErr = release.LoadDenies(ctx, tx, w.org, testRepo, head, math.MaxInt64)
		return nil
	})
	return out, loadErr
}

func (w *s356World) mustLoad(head string, want ...string) []engine.Deny {
	w.t.Helper()
	out, err := w.load(head)
	if err != nil {
		w.t.Fatalf("LoadDenies: %v", err)
	}
	if out == nil || len(out) != len(want) {
		w.t.Fatalf("denies = %+v, want %d", out, len(want))
	}
	for i := range want {
		if out[i].ID != want[i] {
			w.t.Errorf("deny %d = %s, want %s", i, out[i].ID, want[i])
		}
	}
	return out
}

func (w *s356World) mustFail(head, why string) {
	w.t.Helper()
	if out, err := w.load(head); !errors.Is(err, release.ErrUnverified) || out != nil {
		w.t.Errorf("%s: denies = %+v, err = %v, want ErrUnverified and no list", why, out, err)
	}
}

func TestS356_4_DenyFollowsEveryCommitOfItsPR(t *testing.T) {
	other, later := strings.Repeat("2", 40), strings.Repeat("3", 40)
	w := newS356World(t, nil)
	w.mustLoad(testHead)
	id := w.mustDeny(w.creds[0])
	w.mustLoad(testHead, id)
	w.mustLoad(other)
	// A PR that was never denied brings no deny, until the denied one joins it.
	w.snapshot(2, other)
	w.mustLoad(other)
	w.snapshot(1, other)
	w.mustLoad(other, id)
	w.snapshot(1, later)
	w.mustLoad(later, id)
	w.mustLoad(testHead, id)
}

// GitHub repository names have no case, so a deny holds however the name is
// written in the deny, the snapshots or the question.
func TestS356_4_RepositoryNamesMatchWithoutCase(t *testing.T) {
	other := strings.Repeat("2", 40)
	w := newS356World(t, nil)
	a := w.denyAction()
	a.Repo = strings.ToUpper(testRepo)
	a.Decision = engine.DecisionID(engine.Key{Org: a.Org, Repo: a.Repo, Head: a.Head, Base: a.Base, BaseRef: a.BaseRef, PolicyHash: a.PolicyHash})
	id, err := w.deny(w.creds[0], s356Deny{action: a})
	if err != nil {
		t.Fatal(err)
	}
	w.snapshot(1, other)
	w.mustLoad(testHead, id)
	w.mustLoad(other, id)
}

func TestS356_9_NeededIsTheLowestSinceTheDeny(t *testing.T) {
	w := newS356World(t, nil)
	id := w.mustDeny(w.creds[0])
	raised := w.policy
	raised.Release.DeniesRequired = 2
	w.setPolicy(raised)
	if got := w.mustLoad(testHead, id); got[0].Needed != 1 {
		t.Errorf("needed after raising = %d, want 1", got[0].Needed)
	}

	w = newS356World(t, func(p *engine.Policy, _ []testCred) { p.Release.DeniesRequired = 2 })
	id = w.mustDeny(w.creds[0])
	if got := w.mustLoad(testHead, id); got[0].Needed != 2 || engine.DeniesStop(got) {
		t.Errorf("one of two = %+v, want below the number", got)
	}
	lowered := w.policy
	lowered.Release.DeniesRequired = 1
	w.setPolicy(lowered)
	raised.Release.Approvers = lowered.Release.Approvers
	w.setPolicy(raised)
	if got := w.mustLoad(testHead, id); got[0].Needed != 1 || !engine.DeniesStop(got) {
		t.Errorf("after lowering and raising = %+v, want denied", got)
	}
}

func TestS356_14_LaterChangesLeaveTheDenyStanding(t *testing.T) {
	w := newS356World(t, nil)
	cred := w.creds[0]
	id := w.mustDeny(cred)
	w.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := w.keysWriter.RevokeCredential(ctx, tx, w.org, "app", cred.CredentialID)
		return err
	})
	w.mustLoad(testHead, id)
	w.removePerson(cred.PersonID)
	w.mustLoad(testHead, id)
	p := w.policy
	p.Release.Approvers = []string{w.creds[1].PersonID}
	w.setPolicy(p)
	w.mustLoad(testHead, id)
}

func (w *s356World) removePerson(personID string) events.Event {
	return w.append(events.Draft{
		Type: facts.TypePersonRemoved, Actor: "app", Subject: personID,
		Payload: facts.PersonRemoved{
			PersonID: personID, PreviousSeq: 2, RevokedCredentialIDs: []string{}, ProposalID: "prp_" + strings.Repeat("a", 32),
			Authority: facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
		},
	})
}

// Each case is refused by the writer, and if a row like it is in the log
// anyway, the whole commit fails to load.
func TestS356_14_15_InvalidDeniesAreRefusedAndNeverIgnored(t *testing.T) {
	no := false
	cases := map[string]struct {
		policy func(*engine.Policy, []testCred)
		cred   func(*s356World) testCred
		deny   func(*s356World, *s356Deny)
	}{
		"person not on the list": {policy: func(p *engine.Policy, c []testCred) { p.Release.Approvers = []string{c[1].PersonID} }},
		"person removed before": {deny: func(w *s356World, d *s356Deny) {
			d.before = func(ctx context.Context, tx pgx.Tx) error {
				_, err := events.NewLog().Append(ctx, tx, w.org, events.Draft{
					Type: facts.TypePersonRemoved, Actor: "app", Subject: w.creds[0].PersonID,
					Payload: facts.PersonRemoved{
						PersonID: w.creds[0].PersonID, PreviousSeq: 2, RevokedCredentialIDs: []string{}, ProposalID: "prp_" + strings.Repeat("a", 32),
						Authority: facts.Authority{Permission: facts.PermissionPeoplePropose, Seq: 1},
					},
				})
				return err
			}
		}},
		"key revoked before": {deny: func(w *s356World, d *s356Deny) {
			d.before = func(ctx context.Context, tx pgx.Tx) error {
				_, err := w.keysWriter.RevokeCredential(ctx, tx, w.org, "app", w.creds[0].CredentialID)
				return err
			}
		}},
		"key still waiting": {cred: func(w *s356World) testCred {
			return w.addCredential(w.creds[0].PersonID, 1, webauthntest.Options{CounterStep: 1}, w.clock.now.Unix()+3600)
		}},
		"synced passkey": {cred: func(w *s356World) testCred {
			return w.addCredential(w.creds[0].PersonID, 1, webauthntest.Options{CounterStep: 1, BackupEligible: true}, 0)
		}},
		"key model not allowed": {policy: func(p *engine.Policy, _ []testCred) {
			p.Release.AAGUIDs = []string{strings.Repeat("f", 32)}
		}},
		"policy not in force": {deny: func(w *s356World, d *s356Deny) {
			d.action.PolicyHash = strings.Repeat("a", 64)
			d.action.Decision = engine.DecisionID(engine.Key{Org: w.org, Repo: testRepo, Head: testHead, Base: testBase, BaseRef: "main", PolicyHash: d.action.PolicyHash})
		}},
		"expired":           {deny: func(w *s356World, d *s356Deny) { d.at = w.clock.now.Add(61 * time.Second) }},
		"lives too long":    {deny: func(w *s356World, d *s356Deny) { d.action.Expires = w.clock.now.Unix() + 301 }},
		"no user check":     {deny: func(_ *s356World, d *s356Deny) { d.mutate.UV = &no }},
		"no assertion fact": {deny: func(_ *s356World, d *s356Deny) { d.skip = true }},
		"assertion after":   {deny: func(_ *s356World, d *s356Deny) { d.late = true }},
		"release purpose":   {deny: func(_ *s356World, d *s356Deny) { d.purpose = facts.PurposeRelease; d.target = d.action.Decision }},
		"proposal purpose": {deny: func(_ *s356World, d *s356Deny) {
			d.purpose = facts.PurposeProposal
			d.target = "prp_" + strings.Repeat("a", 32)
		}},
		"release purpose, the deny's id": {deny: func(_ *s356World, d *s356Deny) { d.purpose = facts.PurposeRelease }},
		"another deny's id":              {deny: func(_ *s356World, d *s356Deny) { d.target = strings.Repeat("b", 64) }},
		"another reason signed": {deny: func(_ *s356World, d *s356Deny) {
			d.signOver = func(a engine.DenyAction) [32]byte { a.Reason = "fine"; sum, _ := a.Digest(); return sum }
		}},
		"release signed": {deny: func(_ *s356World, d *s356Deny) {
			d.signOver = func(a engine.DenyAction) [32]byte {
				sum, _ := engine.ReleaseAction{Action: "release", Org: a.Org, Repo: a.Repo, PR: a.PR, Head: a.Head, Base: a.Base,
					BaseRef: a.BaseRef, Decision: a.Decision, PolicyHash: a.PolicyHash, Nonce: a.Nonce, Expires: a.Expires}.Digest()
				return sum
			}
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newS356World(t, tc.policy)
			cred := w.creds[0]
			if tc.cred != nil {
				cred = tc.cred(w)
			}
			d := s356Deny{action: w.denyAction()}
			if tc.deny != nil {
				tc.deny(w, &d)
			}
			if _, err := w.deny(cred, d); err == nil {
				t.Fatal("the writer accepted it")
			}
			w.mustLoad(testHead)
			d.raw = true
			if _, err := w.deny(cred, d); err != nil {
				t.Fatalf("append the bad row: %v", err)
			}
			w.mustFail(testHead, name)
			// The bad row names this PR only, but another commit's denies are
			// still known.
			w.mustLoad(strings.Repeat("9", 40))
		})
	}
}

func TestS356_15_NonceAndSignatureCannotBeReused(t *testing.T) {
	w := newS356World(t, nil)
	a := w.denyAction()
	if _, err := w.deny(w.creds[0], s356Deny{action: a}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.deny(w.creds[0], s356Deny{action: a}); err == nil {
		t.Error("the same nonce was accepted twice")
	}
	// The same signed row again, without a new assertion, fails the commit.
	if _, err := w.deny(w.creds[0], s356Deny{action: a, skip: true, raw: true}); err != nil {
		t.Fatal(err)
	}
	w.mustFail(testHead, "repeated deny")

	// A key's deny is refused as a release.
	w = newS356World(t, nil)
	d := w.denyAction()
	id, err := w.deny(w.creds[0], s356Deny{action: d})
	if err != nil {
		t.Fatal(err)
	}
	rel := engine.ReleaseAction{Action: "release", Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		Decision: d.Decision, PolicyHash: d.PolicyHash, Nonce: d.Nonce, Expires: d.Expires}
	digest, _ := d.Digest()
	signed := signForDigest(t, w.creds[0], digest, webauthntest.Mutate{})
	w.recordReleaseRecord(rel, signed.wire, w.clock.now)
	w.readTx(func(ctx context.Context, tx pgx.Tx) error {
		records, err := facts.ReleaseRecordsForDecision(ctx, tx, w.org, d.Decision)
		if err != nil {
			return err
		}
		if _, err := release.Verify(ctx, tx, w.org, d.Decision, records, w.clock.now); err == nil {
			t.Error("a deny signature verified as a release")
		}
		return nil
	})
	w.mustLoad(testHead, id)
}

func TestS356_15_ReasonAndPayloadAreStrict(t *testing.T) {
	w := newS356World(t, nil)
	for name, reason := range map[string]string{
		"empty": "", "spaces": "   ", "newline": "a\nb", "bidi": "a\u202eb", "zero width": "a\u200bb",
		"invalid UTF-8": "a\xff", "too long": strings.Repeat("é", 501), "invisible": "a\u3164b", "blank braille": "a\u2800",
	} {
		a := w.denyAction()
		a.Reason = reason
		if err := facts.ValidateDenyAction(a); err == nil {
			t.Errorf("%s reason accepted", name)
		}
	}
	a := w.denyAction()
	a.Reason = strings.Repeat("é", 500)
	if err := facts.ValidateDenyAction(a); err != nil {
		t.Errorf("500 characters refused: %v", err)
	}
	signed := signForDigest(t, w.creds[0], [32]byte{1}, webauthntest.Mutate{})
	one, err := json.Marshal(signed.wire)
	if err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]int{"none": 0, "two": 2} {
		payload := facts.DenyRecorded{Action: a, Assertions: []json.RawMessage{}}
		for range n {
			payload.Assertions = append(payload.Assertions, one)
		}
		tx, err := w.appPool.Begin(w.ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = w.log.Append(w.ctx, tx, w.org, events.Draft{
			Type: facts.TypeDenyRecorded, Actor: "app", Subject: facts.DenySubject(a.Repo, a.PR), Payload: payload,
		})
		_ = tx.Rollback(w.ctx)
		if err == nil {
			t.Errorf("a deny with %s assertions was appended", name)
		}
	}
}

func TestS356_16_UnreadableRowsAreNeverNoDeny(t *testing.T) {
	break1 := func(b []byte) []byte { out := append([]byte(nil), b...); out[0] = '['; return out }
	for name, typ := range map[string]string{
		"deny row": facts.TypeDenyRecorded, "snapshot row": facts.TypePRSnapshot, "policy row": facts.TypePolicyVersion,
		"assertion row": facts.TypeCredentialAsserted, "key row": facts.TypeCredentialEnrolled,
	} {
		t.Run(name, func(t *testing.T) {
			w := newS356World(t, nil)
			w.mustDeny(w.creds[0])
			var seq int64
			if err := w.ownerPool.QueryRow(w.ctx, `SELECT min(seq) FROM public.events WHERE org_id=$1 AND type=$2`, w.org, typ).Scan(&seq); err != nil {
				t.Fatal(err)
			}
			w.tamperEvent(typ, seq, break1)
			w.mustFail(testHead, name)
		})
	}

	// A damaged snapshot of a denied PR could name any commit.
	w := newS356World(t, nil)
	w.mustDeny(w.creds[0])
	other := w.snapshot(1, strings.Repeat("2", 40))
	w.tamperEvent(facts.TypePRSnapshot, other.Seq, break1)
	w.mustFail(testHead, "snapshot of another commit")
	w.mustFail(strings.Repeat("9", 40), "commit it could have named")

	// The database not answering is not the same as a bad row.
	w = newS356World(t, nil)
	w.mustDeny(w.creds[0])
	w.readTx(func(_ context.Context, tx pgx.Tx) error {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		out, err := release.LoadDenies(ctx, tx, w.org, testRepo, testHead, math.MaxInt64)
		if err == nil || errors.Is(err, release.ErrUnverified) || out != nil {
			t.Errorf("cancelled read: denies = %v, err = %v, want a retryable error", out, err)
		}
		return nil
	})
}

func TestS356_18_ReplayAcceptsDeniesAndKeepsNonceUses(t *testing.T) {
	w := newS356World(t, nil)
	id := w.mustDeny(w.creds[0])
	const uses = `SELECT count(*) FROM public.nonce_uses WHERE org_id=$1 AND purpose='deny' AND action=$2`
	var before, after int
	if err := w.ownerPool.QueryRow(w.ctx, uses, w.org, id).Scan(&before); err != nil || before != 1 {
		t.Fatalf("nonce uses = %d, %v, want 1", before, err)
	}
	tx, err := w.ownerPool.Begin(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	for _, table := range []string{"sessions", "nonce_uses", "credentials", "persons", "gate_rp"} {
		if _, err := tx.Exec(w.ctx, `DELETE FROM public.`+table+` WHERE org_id=$1`, w.org); err != nil {
			t.Fatalf("empty %s: %v", table, err)
		}
	}
	if err := events.Replay(w.ctx, tx, w.org, append(keys.Projectors(), release.Projectors()...)...); err != nil {
		t.Fatalf("Replay: %v", err)
	}
	if err := tx.QueryRow(w.ctx, uses, w.org, id).Scan(&after); err != nil || after != before {
		t.Errorf("nonce uses after replay = %d, %v, want %d", after, err, before)
	}
	denies, err := release.LoadDenies(w.ctx, tx, w.org, testRepo, testHead, math.MaxInt64)
	if err != nil || len(denies) != 1 || denies[0].ID != id {
		t.Errorf("denies after replay = %+v, %v", denies, err)
	}
}

// A key revoked before a pass was recorded never helps that pass, whatever was
// signed earlier. One revoked after it doesn't undo it.
func TestS356_14_RevokedBeforeOrAfterTheRecordedPass(t *testing.T) {
	w := newS356World(t, nil)
	cred, action := w.creds[0], testAction(testDecisionID(), testNonce(9), w.clock.now.Unix()+60)
	w.recordApproval(cred, action, signForAction(t, cred, action, webauthntest.Mutate{}), w.clock.now)
	revoked := w.append(mustDraft(keys.DraftCredentialRevoked("app", cred.CredentialID)))
	verify := func(passSeq int64) (v release.Verified, err error) {
		w.readTx(func(ctx context.Context, tx pgx.Tx) error {
			records, lerr := facts.ReleaseRecordsForDecision(ctx, tx, w.org, action.Decision)
			if lerr != nil || len(records) != 1 {
				t.Fatalf("records = %v, %v", records, lerr)
			}
			v, err = release.VerifyCounted(ctx, tx, w.org, action.Decision, records, w.clock.now, passSeq)
			return nil
		})
		return v, err
	}
	if v, err := verify(revoked.Seq); err != nil || len(v.Releases) != 1 || len(v.Releases[0].Signatures) != 1 {
		t.Errorf("a pass before the revocation: %+v, %v, want the release to count", v, err)
	}
	for _, passSeq := range []int64{0, revoked.Seq + 1} {
		if v, err := verify(passSeq); err == nil {
			t.Errorf("pass at %d: %+v, want an error", passSeq, v)
		}
	}
}

// A credential.asserted entry for another purpose is no proof of a release, even
// when everything else about it matches.
func TestS356_15_ReleaseNeedsAnAssertionMadeForARelease(t *testing.T) {
	w := newS356World(t, nil)
	cred, action := w.creds[0], testAction(testDecisionID(), testNonce(9), w.clock.now.Unix()+60)
	signed := signForAction(t, cred, action, webauthntest.Mutate{})
	count, err := webauthn.SignCountFromAuthenticatorData(signed.assertion.AuthenticatorData)
	if err != nil {
		t.Fatal(err)
	}
	w.tx(func(ctx context.Context, tx pgx.Tx) error {
		_, err := w.keysWriter.RecordAssertion(ctx, tx, w.org, "app", facts.CredentialAsserted{
			CredentialID: cred.CredentialID, PersonID: cred.PersonID, Nonce: action.Nonce,
			SignCount: int64(count), Purpose: facts.PurposeDeny, Action: action.Decision,
		})
		return err
	})
	w.recordReleaseRecord(action, signed.wire, w.clock.now)
	w.readTx(func(ctx context.Context, tx pgx.Tx) error {
		records, err := facts.ReleaseRecordsForDecision(ctx, tx, w.org, action.Decision)
		if err != nil {
			return err
		}
		if v, err := release.Verify(ctx, tx, w.org, action.Decision, records, w.clock.now); err == nil {
			t.Errorf("verified %+v, want an error", v)
		}
		return nil
	})
}

func mustDraft(d events.Draft, err error) events.Draft {
	if err != nil {
		panic(err)
	}
	return d
}
