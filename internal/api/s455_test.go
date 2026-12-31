package api_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s455PolicyEnv(t *testing.T) (*s58Env, *api.Service) {
	t.Helper()
	env := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
				p.Release.AllowInitiators = true
				p.Release.RequestTTLSeconds = 60
			})
		},
	})
	producer, err := queue.NewProducer(env.appPool)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(env.appPool, api.Options{Now: env.clock.Now, Producer: producer, Blobs: testBlobs(t, env.appPool)})
	return env, svc
}

func s455ApplyPolicy(t *testing.T, env *s58Env, svc *api.Service, p engine.Policy) {
	t.Helper()
	prop, created, err := svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &p}, "")
	if err != nil || !created {
		t.Fatalf("create policy.change = %+v created=%v err=%v", prop, created, err)
	}
	wire := s58SignWire(t, env.admin, prop.Digest, webauthntest.Mutate{})
	applied, err := svc.ApproveProposal(env.ctx, env.sessionP, prop.ProposalId, wire, "")
	if err != nil || applied.Status != apigen.ProposalStatusApplied {
		t.Fatalf("approve policy.change = %+v err=%v", applied, err)
	}
}

func s455SeedDecision(t *testing.T, env *s58Env, p engine.Policy, hash, head string) string {
	t.Helper()
	return s455SeedDecisionAt(t, env, p, hash, head, strings.Repeat("b", 40))
}

func s455SeedDecisionAt(t *testing.T, env *s58Env, p engine.Policy, hash, head, base string) string {
	t.Helper()
	id, _, _, _ := seedDecision(t, env.ctx, env.appPool, nil, decisionSeed{
		Org: "acme", Repo: "app", PR: 7, Head: head, Base: base,
		Policy: p, PolicyHash: hash, Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	return id
}

func s455Snapshot(t *testing.T, env *s58Env, pr int64, head, base, baseRef string) {
	t.Helper()
	appendAPIApp(t, env.ctx, env.appPool, "acme", events.Draft{
		Type: facts.TypePRSnapshot, Actor: "ingest", Subject: fmt.Sprintf("app#%d", pr),
		Payload: facts.PRSnapshot{
			Repo: "app", PR: pr, Head: head, Base: base, BaseRef: baseRef,
			Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
			Links:   []facts.SnapshotLink{}, Complete: true,
			Initiators: []int64{101}, InitiatorsComplete: true,
		},
	})
}

// TestS_455_3_SupersededRequestCanBeOpenAgain proves scenario 3 on the real
// service: a superseded release request reads open again once the same policy
// and decision are current again and it has not expired, reads released again
// when a counted release exists, and reads expired (not open) after its time.
func TestS_455_3_SupersededRequestCanBeOpenAgain(t *testing.T) {
	t.Run("open again after a policy rollback", func(t *testing.T) {
		env, svc := s455PolicyEnv(t)
		policyA, hashA := env.policy, env.baseHash
		head := strings.Repeat("a", 40)
		decisionA := s455SeedDecision(t, env, policyA, hashA, head)
		req, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
		if err != nil || !created || req.Status != apigen.ReleaseRequestStatusOpen {
			t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", req, created, err)
		}
		policyB := policyA
		policyB.Release.RequestTTLSeconds = 120
		hashB := engine.HashPolicy(policyB)
		if hashB == hashA {
			t.Fatal("policy B hash equals policy A")
		}
		s455ApplyPolicy(t, env, svc, policyB)
		s455SeedDecision(t, env, policyB, hashB, head)
		super, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId)
		if err != nil || super.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("request under B = %+v err=%v, want superseded", super, err)
		}
		before := env.countEvents()
		if _, err := svc.ApproveReleaseRequest(env.ctx, env.sessionP, req.ReleaseRequestId, s58SignWire(t, env.admin, req.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrInvalidState) {
			t.Errorf("approve a superseded request = %v, want ErrInvalidState", err)
		}
		if got := env.countEvents(); got != before {
			t.Errorf("refused approval appended %d events", got-before)
		}
		s455ApplyPolicy(t, env, svc, policyA)
		again, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId)
		if err != nil || again.Status != apigen.ReleaseRequestStatusOpen || again.ReleaseRequestId != req.ReleaseRequestId {
			t.Fatalf("request after rollback to A = %+v err=%v, want open again", again, err)
		}
	})

	t.Run("released again after a policy rollback", func(t *testing.T) {
		env, svc := s455PolicyEnv(t)
		policyA, hashA := env.policy, env.baseHash
		head := strings.Repeat("a", 40)
		decisionA := s455SeedDecision(t, env, policyA, hashA, head)
		req, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
		if err != nil || !created {
			t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", req, created, err)
		}
		released, err := svc.ApproveReleaseRequest(env.ctx, env.sessionP, req.ReleaseRequestId, s58SignWire(t, env.admin, req.Digest, webauthntest.Mutate{}), "")
		if err != nil || released.Status != apigen.ReleaseRequestStatusReleased || len(released.Approvals) != 1 {
			t.Fatalf("ApproveReleaseRequest A = %+v err=%v", released, err)
		}
		policyB := policyA
		policyB.Release.RequestTTLSeconds = 120
		hashB := engine.HashPolicy(policyB)
		s455ApplyPolicy(t, env, svc, policyB)
		s455SeedDecision(t, env, policyB, hashB, head)
		super, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId)
		if err != nil || super.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("released request under B = %+v err=%v, want superseded", super, err)
		}
		s455ApplyPolicy(t, env, svc, policyA)
		again, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId)
		if err != nil || again.Status != apigen.ReleaseRequestStatusReleased || len(again.Approvals) != 1 {
			t.Fatalf("released request after rollback to A = %+v err=%v, want released with its approval", again, err)
		}
	})

	t.Run("expired after superseded and a rollback", func(t *testing.T) {
		env, svc := s455PolicyEnv(t)
		policyA, hashA := env.policy, env.baseHash
		head := strings.Repeat("a", 40)
		decisionA := s455SeedDecision(t, env, policyA, hashA, head)
		req, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
		if err != nil || !created || req.Status != apigen.ReleaseRequestStatusOpen {
			t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", req, created, err)
		}
		policyB := policyA
		policyB.Release.RequestTTLSeconds = 120
		hashB := engine.HashPolicy(policyB)
		s455ApplyPolicy(t, env, svc, policyB)
		s455SeedDecision(t, env, policyB, hashB, head)
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("request under B = %+v err=%v, want superseded", got, err)
		}
		env.clock.Advance(2 * time.Minute) // past the 60s request lifetime
		s455ApplyPolicy(t, env, svc, policyA)
		expired, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId)
		if err != nil || expired.Status != apigen.ReleaseRequestStatusExpired {
			t.Fatalf("request after rollback and expiry = %+v err=%v, want expired", expired, err)
		}
		before := env.countEvents()
		if _, err := svc.ApproveReleaseRequest(env.ctx, env.sessionP, req.ReleaseRequestId, s58SignWire(t, env.admin, req.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrInvalidState) {
			t.Errorf("approve an expired request = %v, want ErrInvalidState", err)
		}
		if got := env.countEvents(); got != before {
			t.Errorf("refused approval appended %d events", got-before)
		}
	})

	t.Run("base commit change supersedes and rollback restores", func(t *testing.T) {
		env, svc := s455PolicyEnv(t)
		policyA, hashA := env.policy, env.baseHash
		head := strings.Repeat("a", 40)
		base1, base2 := strings.Repeat("b", 40), strings.Repeat("c", 40)
		decisionA := s455SeedDecisionAt(t, env, policyA, hashA, head, base1)
		req, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
		if err != nil || !created || req.Status != apigen.ReleaseRequestStatusOpen {
			t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", req, created, err)
		}
		s455Snapshot(t, env, 7, head, base2, "main")
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("request under a new base commit = %+v err=%v, want superseded", got, err)
		}
		s455Snapshot(t, env, 7, head, base1, "main")
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusOpen {
			t.Fatalf("request after the base commit rolled back = %+v err=%v, want open again", got, err)
		}
		released, err := svc.ApproveReleaseRequest(env.ctx, env.sessionP, req.ReleaseRequestId, s58SignWire(t, env.admin, req.Digest, webauthntest.Mutate{}), "")
		if err != nil || released.Status != apigen.ReleaseRequestStatusReleased {
			t.Fatalf("ApproveReleaseRequest = %+v err=%v, want released", released, err)
		}
		s455Snapshot(t, env, 7, head, base2, "main")
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("released request under a new base commit = %+v err=%v, want superseded", got, err)
		}
		s455Snapshot(t, env, 7, head, base1, "main")
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusReleased {
			t.Fatalf("released request after the base commit rolled back = %+v err=%v, want released again", got, err)
		}
	})

	t.Run("base commit change and rollback after expiry", func(t *testing.T) {
		env, svc := s455PolicyEnv(t)
		policyA, hashA := env.policy, env.baseHash
		head := strings.Repeat("a", 40)
		base1, base2 := strings.Repeat("b", 40), strings.Repeat("c", 40)
		decisionA := s455SeedDecisionAt(t, env, policyA, hashA, head, base1)
		req, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
		if err != nil || !created || req.Status != apigen.ReleaseRequestStatusOpen {
			t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", req, created, err)
		}
		env.clock.Advance(2 * time.Minute)
		s455Snapshot(t, env, 7, head, base2, "main")
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("expired request under a new base commit = %+v err=%v, want superseded", got, err)
		}
		s455Snapshot(t, env, 7, head, base1, "main")
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusExpired {
			t.Fatalf("expired request after the base commit rolled back = %+v err=%v, want expired", got, err)
		}
	})

	t.Run("released again after a rollback past expiry", func(t *testing.T) {
		env, svc := s455PolicyEnv(t)
		policyA, hashA := env.policy, env.baseHash
		head := strings.Repeat("a", 40)
		decisionA := s455SeedDecision(t, env, policyA, hashA, head)
		req, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
		if err != nil || !created {
			t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", req, created, err)
		}
		released, err := svc.ApproveReleaseRequest(env.ctx, env.sessionP, req.ReleaseRequestId, s58SignWire(t, env.admin, req.Digest, webauthntest.Mutate{}), "")
		if err != nil || released.Status != apigen.ReleaseRequestStatusReleased || len(released.Approvals) != 1 {
			t.Fatalf("ApproveReleaseRequest A = %+v err=%v", released, err)
		}
		policyB := policyA
		policyB.Release.RequestTTLSeconds = 120
		hashB := engine.HashPolicy(policyB)
		s455ApplyPolicy(t, env, svc, policyB)
		s455SeedDecision(t, env, policyB, hashB, head)
		if got, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId); err != nil || got.Status != apigen.ReleaseRequestStatusSuperseded {
			t.Fatalf("released request under B = %+v err=%v, want superseded", got, err)
		}
		env.clock.Advance(2 * time.Minute) // past the 60s request lifetime
		s455ApplyPolicy(t, env, svc, policyA)
		again, err := svc.GetReleaseRequest(env.ctx, env.readP, req.ReleaseRequestId)
		if err != nil || again.Status != apigen.ReleaseRequestStatusReleased || len(again.Approvals) != 1 {
			t.Fatalf("released request after rollback and expiry = %+v err=%v, want released", again, err)
		}
	})
}

// TestS455_DecisionStatusKeptAfterRelease proves that a recorded decision
// status does not change when a person denies the pull request or a release is
// counted: status stays approved or held while deny_state and passes change.
func TestS455_DecisionStatusKeptAfterRelease(t *testing.T) {
	e := newS386Env(t, 0, nil)
	approved := e.passed(1)
	e.deny(e.alice, approved, s386Deny{})
	e.combine(approved)
	d := e.decision(approved)
	if d.Status != apigen.DecisionStatusApproved || d.Passes == nil || *d.Passes || d.Denies.State != apigen.DenyStateStops {
		t.Fatalf("approved decision after a deny = status %s passes %s denies %s, want approved, false, stops", d.Status, boolText(d.Passes), d.Denies.State)
	}
	if _, err := e.approve(e.aliceP, e.alice, e.request(approved)); err != nil {
		t.Fatalf("approve release of the denied approved decision: %v", err)
	}
	e.combine(approved)
	d = e.decision(approved)
	if d.Status != apigen.DecisionStatusApproved || d.Passes == nil || !*d.Passes || d.Denies.State != apigen.DenyStateOverruled {
		t.Errorf("released approved decision = status %s passes %s denies %s, want approved, true, overruled", d.Status, boolText(d.Passes), d.Denies.State)
	}
	detail := e.detail(1)
	if detail.Decision == nil || detail.Decision.Status != apigen.DecisionStatusApproved || detail.Decision.Passes == nil || !*detail.Decision.Passes ||
		detail.Decision.Denies.State != apigen.DenyStateOverruled {
		t.Errorf("getPR decision = %+v", detail.Decision)
	}

	held := e.seed(2, decisionSeed{InitiatorsComplete: true})
	if _, err := e.approve(e.aliceP, e.alice, e.request(held)); err != nil {
		t.Fatalf("approve release of the held decision: %v", err)
	}
	e.combine(held)
	hd := e.decision(held)
	if hd.Status != apigen.DecisionStatusHeld || hd.Passes == nil || !*hd.Passes {
		t.Errorf("released held decision = status %s passes %s, want held and true", hd.Status, boolText(hd.Passes))
	}
	// A deciding decision can already have a verdict and a person's deny; it
	// still reads deciding.
	undecided := e.seed(3, decisionSeed{InitiatorsComplete: true, SkipRecorded: true, VerdictKind: engine.VerdictPass})
	e.deny(e.alice, undecided, s386Deny{})
	ud := e.decision(undecided)
	if ud.Status != apigen.DecisionStatusDeciding || ud.Passes != nil || len(ud.Verdicts) != 1 || ud.Denies.State != apigen.DenyStateStops {
		t.Errorf("undecided decision with a verdict and a deny = status %s passes %v verdicts %d denies %s, want deciding, null, 1, stops",
			ud.Status, ud.Passes, len(ud.Verdicts), ud.Denies.State)
	}
	wantPR := map[int64]struct {
		status apigen.DecisionSummaryStatus
		passes string
		denies apigen.DenyState
	}{
		1: {apigen.DecisionSummaryStatusApproved, "true", apigen.DenyStateOverruled},
		2: {apigen.DecisionSummaryStatusHeld, "true", apigen.DenyStateNone},
		3: {apigen.DecisionSummaryStatusDeciding, "null", apigen.DenyStateStops},
	}
	items := e.list(api.ListPRsParams{Limit: 10}).Items
	if len(items) != len(wantPR) {
		t.Fatalf("listPRs items = %d, want %d", len(items), len(wantPR))
	}
	for _, item := range items {
		want, ok := wantPR[item.Number]
		if !ok || item.Decision.Status != want.status || boolText(item.Passes) != want.passes || item.Decision.DenyState != want.denies {
			t.Errorf("listPRs PR %d = status %s passes %s denies %s, want %+v (ok=%v)", item.Number, item.Decision.Status, boolText(item.Passes), item.Decision.DenyState, want, ok)
		}
	}
}

// TestS455_PendingOnStoppedCommitCanBecomeHeld proves the other half of the
// pending wording: on a commit a person's deny has stopped, an incomplete
// pending record is recorded again as held when the remaining check reports an
// error. TestS356_1_DenyIsRecordedBeforeTheChecksFinish proves the approved
// half.
func TestS455_PendingOnStoppedCommitCanBecomeHeld(t *testing.T) {
	e := newS256Env(t, s256Opts{policy: s256TwoChecks})
	id := e.seed(1, decisionSeed{InitiatorsComplete: true, SkipRecorded: true, VerdictKind: engine.VerdictPass})
	e.deny(e.alice, id, s386Deny{})
	e.combine(id)
	if d := e.decision(id); d.Status != apigen.DecisionStatusPending {
		t.Fatalf("incomplete record on a stopped commit = %s, want pending", d.Status)
	}
	e.verdict(id, "second", engine.VerdictError)
	e.combine(id)
	if d := e.decision(id); d.Status != apigen.DecisionStatusHeld {
		t.Fatalf("re-recorded after the remaining check errored = %s, want held", d.Status)
	}
}

// TestS455_ProposalStaleBaseFollowsLatestPolicy proves the read-time stale-base
// branch of Proposal.status without a recorded supersede event: the status is
// superseded while another policy is latest and reads pending, approved or
// expired again when the proposal's base policy hash is latest again.
func TestS455_ProposalStaleBaseFollowsLatestPolicy(t *testing.T) {
	t.Run("pending", func(t *testing.T) {
		env := newS58Env(t, s58Options{})
		prop, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
		if err != nil || !created || prop.Status != apigen.ProposalStatusPending {
			t.Fatalf("CreateProposal = %+v created=%v err=%v", prop, created, err)
		}
		policyB := env.policy
		policyB.Release.RequestTTLSeconds = 1800
		hashB := s58SeedPolicy(t, env.ctx, env.appPool, "acme", policyB)
		if hashB == env.baseHash {
			t.Fatal("seeded policy hash equals the base policy")
		}
		stale, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || stale.Status != apigen.ProposalStatusSuperseded {
			t.Fatalf("proposal under a different latest policy = %+v err=%v, want superseded", stale, err)
		}
		if sum := s455ProposalSummary(t, env.ctx, env.svc, env.readP, prop.ProposalId); sum.Status != apigen.ProposalSummaryStatusSuperseded {
			t.Errorf("summary under a different latest policy = %s, want superseded", sum.Status)
		}
		if n := env.countEventsType(facts.TypeProposalSuperseded); n != 0 {
			t.Fatalf("proposal.superseded events = %d, want 0 (this is the read-time branch)", n)
		}
		s58SeedPolicy(t, env.ctx, env.appPool, "acme", env.policy)
		back, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || back.Status != apigen.ProposalStatusPending {
			t.Fatalf("proposal after its base policy is latest again = %+v err=%v, want pending", back, err)
		}
		if sum := s455ProposalSummary(t, env.ctx, env.svc, env.readP, prop.ProposalId); sum.Status != apigen.ProposalSummaryStatusPending {
			t.Errorf("summary after its base policy is latest again = %s, want pending", sum.Status)
		}
	})

	t.Run("expired", func(t *testing.T) {
		env := newS58Env(t, s58Options{})
		prop, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
		if err != nil || !created {
			t.Fatalf("CreateProposal = %+v created=%v err=%v", prop, created, err)
		}
		env.clock.Advance(25 * time.Hour)
		expired, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || expired.Status != apigen.ProposalStatusExpired {
			t.Fatalf("proposal past expiry = %+v err=%v, want expired", expired, err)
		}
		policyB := env.policy
		policyB.Release.RequestTTLSeconds = 1800
		s58SeedPolicy(t, env.ctx, env.appPool, "acme", policyB)
		stale, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || stale.Status != apigen.ProposalStatusSuperseded {
			t.Fatalf("expired proposal under a different latest policy = %+v err=%v, want superseded", stale, err)
		}
		s58SeedPolicy(t, env.ctx, env.appPool, "acme", env.policy)
		back, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || back.Status != apigen.ProposalStatusExpired {
			t.Fatalf("expired proposal after its base policy is latest again = %+v err=%v, want expired", back, err)
		}
		if n := env.countEventsType(facts.TypeProposalSuperseded); n != 0 {
			t.Fatalf("proposal.superseded events = %d, want 0", n)
		}
	})

	t.Run("approved", func(t *testing.T) {
		env := newS58Env(t, s58Options{policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{ChangeDelaySeconds: intPtrAPI(600)}
			})
		}})
		prop, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.enroll", PersonID: env.admin.personID}, "")
		if err != nil || !created {
			t.Fatalf("CreateProposal = %+v created=%v err=%v", prop, created, err)
		}
		approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, prop.ProposalId, s58SignWire(t, env.admin, prop.Digest, webauthntest.Mutate{}), "")
		if err != nil || approved.Status != apigen.ProposalStatusApproved {
			t.Fatalf("ApproveProposal = %+v err=%v, want approved and waiting", approved, err)
		}
		policyB := env.policy
		policyB.Release.RequestTTLSeconds = 1800
		s58SeedPolicy(t, env.ctx, env.appPool, "acme", policyB)
		stale, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || stale.Status != apigen.ProposalStatusSuperseded {
			t.Fatalf("approved proposal under a different latest policy = %+v err=%v, want superseded", stale, err)
		}
		s58SeedPolicy(t, env.ctx, env.appPool, "acme", env.policy)
		back, err := env.svc.GetProposal(env.ctx, env.readP, prop.ProposalId)
		if err != nil || back.Status != apigen.ProposalStatusApproved {
			t.Fatalf("approved proposal after its base policy is latest again = %+v err=%v, want approved", back, err)
		}
		if n := env.countEventsType(facts.TypeProposalSuperseded); n != 0 {
			t.Fatalf("proposal.superseded events = %d, want 0", n)
		}
	})
}

// TestS455_ProposalStatusesAndTransitions covers Proposal and ProposalSummary
// statuses end to end: pending and rejected, applied and rejected are final
// across later policy changes, expired is derived from the clock and never
// stored, an expired proposal becomes superseded when its policy is replaced,
// and an approved proposal waiting for applies_at becomes superseded when a
// later policy applies.
func TestS455_ProposalStatusesAndTransitions(t *testing.T) {
	t.Run("summary, expiry and final statuses", func(t *testing.T) {
		e := newS438Env(t, 0, nil, s359Bob)
		pending := e.addPerson()
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, pending.ProposalId); got.Status != apigen.ProposalSummaryStatusPending {
			t.Errorf("pending summary = %s, want pending", got.Status)
		}
		rejected := e.reject(e.sessionP, e.admin, pending.ProposalId)
		if rejected.Status != apigen.ProposalStatusRejected || rejected.Rejection == nil {
			t.Fatalf("rejected = %+v", rejected)
		}
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, rejected.ProposalId); got.Status != apigen.ProposalSummaryStatusRejected || got.Rejection == nil {
			t.Errorf("rejected summary = %+v", got)
		}
		if items := s455ProposalList(t, e.ctx, e.svc, e.readP, "rejected"); len(items) != 1 || items[0].ProposalId != rejected.ProposalId || items[0].Status != apigen.ProposalSummaryStatusRejected {
			t.Errorf("rejected filter = %+v", items)
		}

		applied := e.propose(proposals.ActionRequest{Type: "key.enroll", PersonID: e.admin.personID})
		if v := e.approve(e.sessionP, e.admin, applied.ProposalId); v.Status != apigen.ProposalStatusApplied {
			t.Fatalf("key.enroll approval = %s, want applied", v.Status)
		}
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, applied.ProposalId); got.Status != apigen.ProposalSummaryStatusApplied {
			t.Errorf("applied summary = %s, want applied", got.Status)
		}
		applied2 := e.propose(proposals.ActionRequest{Type: "person.add", GitHubLogin: "frank", Roles: []string{facts.RoleMember}})
		if v := e.approve(e.sessionP, e.admin, applied2.ProposalId); v.Status != apigen.ProposalStatusApplied {
			t.Fatalf("person.add approval = %s, want applied", v.Status)
		}

		expiring := e.propose(proposals.ActionRequest{Type: "key.enroll", PersonID: e.admin.personID})
		if expiring.Status != apigen.ProposalStatusPending {
			t.Fatalf("new proposal = %s, want pending", expiring.Status)
		}
		e.clock.Advance(25 * time.Hour)
		expired, err := e.svc.GetProposal(e.ctx, e.readP, expiring.ProposalId)
		if err != nil || expired.Status != apigen.ProposalStatusExpired {
			t.Fatalf("proposal after expiry = %+v err=%v, want expired", expired, err)
		}
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, expiring.ProposalId); got.Status != apigen.ProposalSummaryStatusExpired {
			t.Errorf("expired summary = %s, want expired", got.Status)
		}
		if items := s455ProposalList(t, e.ctx, e.svc, e.readP, "expired"); len(items) != 1 || items[0].ProposalId != expiring.ProposalId {
			t.Errorf("expired filter = %+v", items)
		}
		var storedExpired int
		if err := e.adminPool.QueryRow(e.ctx, `SELECT count(*) FROM public.proposals WHERE org_id='acme' AND status='expired'`).Scan(&storedExpired); err != nil {
			t.Fatal(err)
		}
		if storedExpired != 0 {
			t.Errorf("stored expired rows = %d, want 0 (expired is derived)", storedExpired)
		}
		before := e.state()
		if _, err := e.svc.ApproveProposal(e.ctx, e.sessionP, expiring.ProposalId, s58SignWire(t, e.admin, expiring.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrInvalidState) {
			t.Errorf("approve an expired proposal = %v, want ErrInvalidState", err)
		}
		e.wantState("refused expired approval", before)

		// A newer policy supersedes the expired proposal's row and leaves the
		// applied and rejected ones as they were.
		if v := e.approve(e.sessionP, e.admin, e.propose(e.rules(e.admin, e.bob)).ProposalId); v.Status != apigen.ProposalStatusApplied {
			t.Fatalf("policy change = %s, want applied", v.Status)
		}
		if got := e.get(expiring.ProposalId); got.Status != apigen.ProposalStatusSuperseded {
			t.Errorf("expired proposal after its policy was replaced = %s, want superseded", got.Status)
		}
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, expiring.ProposalId); got.Status != apigen.ProposalSummaryStatusSuperseded {
			t.Errorf("superseded summary = %s, want superseded", got.Status)
		}
		if got := e.get(applied.ProposalId); got.Status != apigen.ProposalStatusApplied {
			t.Errorf("applied proposal after a later policy = %s, want applied", got.Status)
		}
		if got := e.get(rejected.ProposalId); got.Status != apigen.ProposalStatusRejected {
			t.Errorf("rejected proposal after a later policy = %s, want rejected", got.Status)
		}
	})

	t.Run("approved waiting is superseded by a later policy", func(t *testing.T) {
		e := newS438Env(t, 48*time.Hour, nil, s359Bob)
		change := e.propose(e.rules(e.admin, e.bob))
		if v := e.approve(e.sessionP, e.admin, change.ProposalId); v.Status != apigen.ProposalStatusApproved {
			t.Fatalf("policy change approval = %s, want approved and waiting", v.Status)
		}
		// An approved proposal refuses new approvals.
		before := e.state()
		if _, err := e.svc.ApproveProposal(e.ctx, e.bobP, change.ProposalId, s58SignWire(t, e.bob, change.Digest, webauthntest.Mutate{}), ""); !errors.Is(err, api.ErrInvalidState) {
			t.Errorf("approve an already approved proposal = %v, want ErrInvalidState", err)
		}
		e.wantState("refused approval while approved", before)
		waiting := e.addPerson()
		if v := e.approve(e.sessionP, e.admin, waiting.ProposalId); v.Status != apigen.ProposalStatusApproved {
			t.Fatalf("person.add approval = %s, want approved and waiting", v.Status)
		}
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, waiting.ProposalId); got.Status != apigen.ProposalSummaryStatusApproved {
			t.Errorf("approved summary = %s, want approved", got.Status)
		}
		if items := s455ProposalList(t, e.ctx, e.svc, e.readP, "approved"); len(items) != 2 {
			t.Errorf("approved filter = %d items, want 2", len(items))
		}
		// The policy change was created first, so the sweep applies it first
		// and it supersedes the waiting person.add whose base is now old.
		e.clock.Advance(48*time.Hour + time.Second)
		if got := e.get(change.ProposalId); got.Status != apigen.ProposalStatusApproved {
			t.Fatalf("approved proposal at applies_at before the sweep = %s, want approved", got.Status)
		}
		e.sweep()
		if got := e.get(change.ProposalId); got.Status != apigen.ProposalStatusApplied {
			t.Fatalf("policy change after its delay = %s, want applied", got.Status)
		}
		if got := e.get(waiting.ProposalId); got.Status != apigen.ProposalStatusSuperseded {
			t.Errorf("approved waiting proposal after a later policy = %s, want superseded", got.Status)
		}
		if got := s455ProposalSummary(t, e.ctx, e.svc, e.readP, waiting.ProposalId); got.Status != apigen.ProposalSummaryStatusSuperseded {
			t.Errorf("superseded summary = %s, want superseded", got.Status)
		}
	})
}

func s455ProposalSummary(t *testing.T, ctx context.Context, svc *api.Service, p api.Principal, id string) apigen.ProposalSummary {
	t.Helper()
	for _, item := range s455ProposalList(t, ctx, svc, p, "") {
		if item.ProposalId == id {
			return item
		}
	}
	t.Fatalf("proposal %s not in list", id)
	return apigen.ProposalSummary{}
}

func s455ProposalList(t *testing.T, ctx context.Context, svc *api.Service, p api.Principal, status string) []apigen.ProposalSummary {
	t.Helper()
	list, err := svc.ListProposals(ctx, p, api.ListProposalsParams{Limit: 100, Status: status})
	if err != nil {
		t.Fatalf("ListProposals(status=%q): %v", status, err)
	}
	return list.Items
}

// TestS455_MissingDenySupersededStaysSuperseded proves that a request whose
// overrules misses a deny stays superseded even after the policy and decision
// match it again: denies are only added.
func TestS455_MissingDenySupersededStaysSuperseded(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	req := e.request(id)
	e.deny(e.alice, id, s386Deny{})
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
		t.Fatalf("request missing the deny = %s, want superseded", got)
	}
	policyA := e.policy
	policyB := policyA
	policyB.Release.RequestTTLSeconds = 1800
	s455ApplyPolicy256(t, e, policyB)
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
		t.Errorf("missing-deny request under B = %s, want superseded", got)
	}
	s455ApplyPolicy256(t, e, policyA)
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
		t.Errorf("missing-deny request after rollback to A = %s, want superseded", got)
	}
}

func s455ApplyPolicy256(t *testing.T, e *s256Env, p engine.Policy) {
	t.Helper()
	prop, created, err := e.svc.CreateProposal(e.ctx, e.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &p}, "")
	if err != nil || !created {
		t.Fatalf("create policy.change = %+v created=%v err=%v", prop, created, err)
	}
	for _, who := range []struct {
		p api.Principal
		w keyWorld
	}{{e.aliceP, e.alice}, {e.session(e.bob), e.bob}} {
		wire := s58SignWire(t, who.w, prop.Digest, webauthntest.Mutate{})
		if _, err := e.svc.ApproveProposal(e.ctx, who.p, prop.ProposalId, wire, ""); err != nil {
			t.Fatalf("approve policy.change: %v", err)
		}
	}
	v, err := e.svc.GetProposal(e.ctx, e.readP, prop.ProposalId)
	if err != nil || v.Status != apigen.ProposalStatusApplied {
		t.Fatalf("policy.change after approvals = %+v err=%v, want applied", v, err)
	}
}

// TestS455_ReleaseRequestKeyRevocationAndExpiry pins what a release request
// reads after its signer's key is revoked or after expires_at, as the derived
// status description says: a counted release stays released after expires_at;
// after a signer's key is revoked it stays released only when the decision's
// pass was recorded before the revocation, with or without a deny on the
// commit, and otherwise the read fails closed with chain_invalid.
func TestS455_ReleaseRequestKeyRevocationAndExpiry(t *testing.T) {
	t.Run("no deny, expiry only stays released", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		req := e.request(id)
		if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
		e.clock.Advance(2 * time.Hour)
		if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
			t.Errorf("released no-deny request after expiry = %s, want released", got)
		}
	})

	t.Run("no deny, pass recorded before revocation stays released", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		req := e.request(id)
		if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
		e.revoke(e.alice.credentialID)
		if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
			t.Errorf("no-deny released request after its key was revoked = %s, want released", got)
		}
	})

	t.Run("no deny, no recorded pass, key revoked reads chain_invalid", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		req := e.request(id)
		if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
			t.Fatal(err)
		}
		e.revoke(e.alice.credentialID)
		if _, err := e.svc.GetReleaseRequest(e.ctx, e.readP, req.ReleaseRequestId); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("no-deny released request without a recorded pass after its key was revoked = %v, want ErrChainInvalid", err)
		}
	})

	t.Run("deny without a recorded pass, key revoked reads chain_invalid", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		e.deny(e.alice, id, s386Deny{})
		req := e.request(id)
		if _, err := e.approve(e.session(e.bob), e.bob, req); err != nil {
			t.Fatal(err)
		}
		e.revoke(e.bob.credentialID)
		if _, err := e.svc.GetReleaseRequest(e.ctx, e.readP, req.ReleaseRequestId); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("denied released request without a recorded pass after its key was revoked = %v, want ErrChainInvalid", err)
		}
	})

	t.Run("deny and pass recorded before revocation stays released", func(t *testing.T) {
		e := newS386Env(t, 0, nil)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		e.deny(e.alice, id, s386Deny{})
		req := e.request(id)
		if _, err := e.approve(e.session(e.bob), e.bob, req); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
		e.revoke(e.bob.credentialID)
		if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
			t.Errorf("denied released request after its signer's key was revoked = %s, want released", got)
		}
		if out := e.explain(e.readP, 1); !out.Passes {
			t.Errorf("explainHold after its signer's key was revoked = %+v, want passes", out)
		}
	})
}

// TestS455_ReleaseStopsCountingOnTheSameCommit proves that a released request
// changes back without a new commit, policy or deny: once a newer snapshot of
// the same commit names the signer as someone who worked on it, the release no
// longer counts and the request reads open, or expired when past its time.
func TestS455_ReleaseStopsCountingOnTheSameCommit(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	req := e.request(id)
	if got, err := e.approve(e.aliceP, e.alice, req); err != nil || got.Status != apigen.ReleaseRequestStatusReleased {
		t.Fatalf("approve = %s, %v, want released", got.Status, err)
	}
	e.combine(id)
	e.snapshot(1, func(s *facts.PRSnapshot) { s.Initiators = append(s.Initiators, s256Alice) })
	if got := e.get(req.ReleaseRequestId); got.Status != apigen.ReleaseRequestStatusOpen || got.Quorum.Satisfied || len(got.Approvals) != 1 {
		t.Errorf("after the signer worked on the PR = %s satisfied %v approvals %d, want open, false, 1", got.Status, got.Quorum.Satisfied, len(got.Approvals))
	}
	if d := e.decision(id); d.Passes == nil || !*d.Passes {
		t.Errorf("decision passes = %s, want the recorded true", boolText(d.Passes))
	}
	e.clock.Advance(2 * time.Hour)
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusExpired {
		t.Errorf("after expires_at = %s, want expired", got)
	}
	e.snapshot(1, func(*facts.PRSnapshot) {})
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
		t.Errorf("past expires_at, once the signer no longer counts as having worked on it = %s, want released", got)
	}
}

// TestS455_ReleasedWithoutARecordedPass proves that released does not say the
// decision passes: a request signed in time still reads released when combine
// ran only after it expired, and that combine recorded no pass.
func TestS455_ReleasedWithoutARecordedPass(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	req := e.request(id)
	if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Hour)
	e.combine(id)
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
		t.Errorf("request = %s, want released", got)
	}
	if d := e.decision(id); d.Passes == nil || *d.Passes {
		t.Errorf("decision passes = %s, want false", boolText(d.Passes))
	}
}

// TestS455_RevokedKeyFailsEveryRequestForTheDecision proves the scope of the
// chain_invalid sentence: a revoked key behind a signature on one request also
// fails reading another request for the same decision, and a pass recorded
// again after the revocation no longer protects the release it counts.
func TestS455_RevokedKeyFailsEveryRequestForTheDecision(t *testing.T) {
	t.Run("signature on an older request", func(t *testing.T) {
		e := newS386Env(t, 0, func(p *engine.Policy) { p.Release.Required = 2 })
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(2 * time.Hour)
		newer := e.request(id)
		if got := e.get(newer.ReleaseRequestId); got.Status != apigen.ReleaseRequestStatusOpen || len(got.Approvals) != 0 {
			t.Fatalf("newer request = %s with %d approvals, want open and unsigned", got.Status, len(got.Approvals))
		}
		e.revoke(e.alice.credentialID)
		if _, err := e.svc.GetReleaseRequest(e.ctx, e.readP, newer.ReleaseRequestId); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("unsigned request after the other request's key was revoked = %v, want ErrChainInvalid", err)
		}
	})

	t.Run("pass recorded again after the revocation", func(t *testing.T) {
		e := newS386Env(t, 2, nil)
		bobP, bobKey2 := e.session(e.bob), e.secondKey(e.bob, 1, false)
		id := e.seed(1, decisionSeed{InitiatorsComplete: true})
		e.deny(e.alice, id, s386Deny{})
		req := e.request(id)
		if _, err := e.approve(bobP, e.bob, req); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
		e.revoke(e.bob.credentialID)
		if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusReleased {
			t.Fatalf("after the revocation = %s, want released", got)
		}
		// Both denies together stop the commit; the one the release does not
		// list is too few alone, so the release still counts and combine records
		// the pass again.
		first := e.decision(id).RecordedSeq
		e.deny(bobKey2, id, s386Deny{})
		e.combine(id)
		if d := e.decision(id); d.Passes == nil || !*d.Passes || *d.RecordedSeq <= *first {
			t.Fatalf("decision = passes %s recorded at %d after %d, want true and recorded again", boolText(d.Passes), *d.RecordedSeq, *first)
		}
		if _, err := e.svc.GetReleaseRequest(e.ctx, e.readP, req.ReleaseRequestId); !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("after the pass was recorded again = %v, want ErrChainInvalid", err)
		}
	})
}

// TestS455_StatusCanChangeWithTheClass proves the other way a recorded status
// changes: a newer snapshot of the same commit puts the change in another
// class, whose thresholds give another outcome, while `class` stays.
func TestS455_StatusCanChangeWithTheClass(t *testing.T) {
	e := newS256Env(t, s256Opts{policy: s256TwoChecks})
	id := e.seed(1, decisionSeed{InitiatorsComplete: true, SkipRecorded: true, VerdictKind: engine.VerdictPass})
	e.verdict(id, "second", engine.VerdictGrey)
	e.snapshot(1, func(s *facts.PRSnapshot) { s.Complete = false })
	e.deny(e.alice, id, s386Deny{})
	e.combine(id)
	before := e.decision(id)
	if before.Status != apigen.DecisionStatusPending || !before.Complete {
		t.Fatalf("as privileged = %s complete %v, want a complete pending", before.Status, before.Complete)
	}
	e.snapshot(1, func(*facts.PRSnapshot) {})
	e.combine(id)
	if after := e.decision(id); after.Status != apigen.DecisionStatusApproved || after.Class != before.Class {
		t.Errorf("as ordinary = %s class %s, want approved and class %s", after.Status, after.Class, before.Class)
	}
}

// TestS455_ReleasedUntilUnlistedDeniesStopAlone proves when a later deny ends
// released: not when it stops the commit only together with a deny the request
// lists, but when the unlisted denies are enough without it.
func TestS455_ReleasedUntilUnlistedDeniesStopAlone(t *testing.T) {
	e := newS386Env(t, 2, nil)
	bobP := e.session(e.bob)
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	e.deny(e.alice, id, s386Deny{})
	req := e.request(id)
	if _, err := e.approve(bobP, e.bob, req); err != nil {
		t.Fatal(err)
	}
	e.combine(id)
	e.deny(e.bob, id, s386Deny{})
	if got, state := e.get(req.ReleaseRequestId).Status, e.decision(id).Denies.State; got != apigen.ReleaseRequestStatusReleased || state != apigen.DenyStateOverruled {
		t.Errorf("one listed and one unlisted deny of two needed = %s, denies %s, want released and overruled", got, state)
	}
	e.deny(e.alice, id, s386Deny{raw: true})
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
		t.Errorf("two unlisted denies = %s, want superseded", got)
	}
}

// TestS455_NobodyMayBeAbleToReject proves why the description of a proposal's
// status doesn't say that an admin can reject it: a change that takes away the
// only admin's own key is refused for that admin, and there is no other one.
func TestS455_NobodyMayBeAbleToReject(t *testing.T) {
	env := newS58Env(t, s58Options{policy: func(e *s58Env) engine.Policy {
		return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
			p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, ChangeDelaySeconds: intPtrAPI(600)}
		})
	}})
	change, created, err := env.svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "key.revoke", CredentialID: env.admin.credentialID}, "")
	if err != nil || !created || change.Status != apigen.ProposalStatusPending {
		t.Fatalf("CreateProposal = %+v created=%v err=%v", change, created, err)
	}
	if _, err := env.svc.BeginRejectProposal(env.ctx, env.sessionP, change.ProposalId); !errors.Is(err, api.ErrRejectOwnRemoval) {
		t.Errorf("the only admin rejects the pending change = %v, want ErrRejectOwnRemoval", err)
	}
	approved, err := env.svc.ApproveProposal(env.ctx, env.sessionP, change.ProposalId, s58SignWire(t, env.admin, change.Digest, webauthntest.Mutate{}), "")
	if err != nil || approved.Status != apigen.ProposalStatusApproved {
		t.Fatalf("ApproveProposal = %+v err=%v, want approved and waiting", approved, err)
	}
	if _, err := env.svc.BeginRejectProposal(env.ctx, env.sessionP, change.ProposalId); !errors.Is(err, api.ErrRejectOwnRemoval) {
		t.Errorf("the only admin rejects the approved change = %v, want ErrRejectOwnRemoval", err)
	}
}

// TestS455_NobodyMayBeAbleToRelease proves the same for an open release
// request: with an incomplete author list every person's signature is refused,
// so open doesn't say that the request can become released.
func TestS455_NobodyMayBeAbleToRelease(t *testing.T) {
	e := newS386Env(t, 0, nil)
	req := e.request(e.seed(1, decisionSeed{}))
	for _, who := range []struct {
		p api.Principal
		w keyWorld
	}{{e.aliceP, e.alice}, {e.session(e.bob), e.bob}} {
		if _, err := e.approve(who.p, who.w, req); !errors.Is(err, api.ErrForbidden) {
			t.Errorf("approve as %s = %v, want ErrForbidden", who.w.personID, err)
		}
	}
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusOpen {
		t.Errorf("request nobody can sign = %s, want open", got)
	}
}

// TestS455_RequestAfterAPushBack pins what a release request reads after the
// pull request went back to an earlier commit (#460): the list shows that
// commit's decision, but the request is compared with the decision getPR shows,
// so it stays superseded and can't be signed, while createReleaseRequest, which
// doesn't compare the decision, answers open.
func TestS455_RequestAfterAPushBack(t *testing.T) {
	e := newS386Env(t, 0, nil)
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	req := e.request(id)
	other := e.seed(1, decisionSeed{Head: strings.Repeat("f", 40), InitiatorsComplete: true})
	e.snapshot(1, func(*facts.PRSnapshot) {})
	if got := s366Item(t, e, 1).Decision.DecisionId; got != id {
		t.Fatalf("listPRs shows decision %s, want the current commit's %s", got, id)
	}
	if d := e.detail(1).Decision; d == nil || d.DecisionId != other {
		t.Fatalf("getPR decision = %+v, want %s", d, other)
	}
	if got := e.get(req.ReleaseRequestId).Status; got != apigen.ReleaseRequestStatusSuperseded {
		t.Errorf("getReleaseRequest = %s, want superseded", got)
	}
	if got := e.request(id); got.ReleaseRequestId != req.ReleaseRequestId || got.Status != apigen.ReleaseRequestStatusOpen {
		t.Errorf("createReleaseRequest = %s %s, want %s open", got.ReleaseRequestId, got.Status, req.ReleaseRequestId)
	}
	if _, err := e.approve(e.aliceP, e.alice, req); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("approve = %v, want ErrInvalidState", err)
	}
}
