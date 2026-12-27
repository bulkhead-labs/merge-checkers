package api_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_194_A_B_A_ReappliesPolicyKeepsLatestDecisionAndRevivesRelease(t *testing.T) {
	env := newS58Env(t, s58Options{
		policy: func(e *s58Env) engine.Policy {
			return s58Policy([]string{e.admin.personID}, func(p *engine.Policy) {
				p.Governance = &engine.Governance{Admins: []string{e.admin.personID}, AdminQuorum: intPtrAPI(1)}
				p.Release.AllowInitiators = true
			})
		},
	})
	producer, err := queue.NewProducer(env.appPool)
	if err != nil {
		t.Fatal(err)
	}
	svc := api.NewServiceWithOptions(env.appPool, api.Options{Now: env.clock.Now, Producer: producer, Blobs: testBlobs(t, env.appPool)})

	head := strings.Repeat("a", 40)
	base := strings.Repeat("b", 40)
	policyA := env.policy
	hashA := env.baseHash
	// Decision under A, held with a deny verdict.
	decisionA, _, _, _ := seedDecision(t, env.ctx, env.appPool, nil, decisionSeed{
		Org: "acme", Repo: "app", PR: 7, Head: head, Base: base,
		Policy: policyA, PolicyHash: hashA,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	// Release request and approval under A.
	reqA, created, err := svc.CreateReleaseRequest(env.ctx, env.proposeP, decisionA, "")
	if err != nil || !created || reqA.Status != "open" {
		t.Fatalf("CreateReleaseRequest A = %+v created=%v err=%v", reqA, created, err)
	}
	wireA := s58SignWire(t, env.admin, reqA.Digest, webauthntest.Mutate{})
	releasedA, err := svc.ApproveReleaseRequest(env.ctx, env.sessionP, reqA.ReleaseRequestId, wireA, "")
	if err != nil || releasedA.Status != "released" || len(releasedA.Approvals) != 1 {
		t.Fatalf("ApproveReleaseRequest A = %+v err=%v", releasedA, err)
	}

	// Apply policy B (same content except the request TTL).
	policyB := policyA
	policyB.Release.RequestTTLSeconds = 7200
	hashB := engine.HashPolicy(policyB)
	if hashB == hashA {
		t.Fatal("policy B hash equals policy A")
	}
	propB, created, err := svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &policyB}, "")
	if err != nil || !created {
		t.Fatalf("create policy B = %+v created=%v err=%v", propB, created, err)
	}
	wireB := s58SignWire(t, env.admin, propB.Digest, webauthntest.Mutate{})
	appliedB, err := svc.ApproveProposal(env.ctx, env.sessionP, propB.ProposalId, wireB, "")
	if err != nil || appliedB.Status != apigen.ProposalStatusApplied {
		t.Fatalf("approve policy B = %+v err=%v", appliedB, err)
	}
	// A decision opened while B is current.
	decisionB, _, _, _ := seedDecision(t, env.ctx, env.appPool, nil, decisionSeed{
		Org: "acme", Repo: "app", PR: 7, Head: head, Base: base,
		Policy: policyB, PolicyHash: hashB,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
	})
	if decisionB == decisionA {
		t.Fatal("decision under B reused A decision id")
	}
	superseded, err := svc.GetReleaseRequest(env.ctx, env.readP, reqA.ReleaseRequestId)
	if err != nil || superseded.Status != apigen.ReleaseRequestStatusSuperseded {
		t.Errorf("release request under B = %+v err=%v, want superseded", superseded, err)
	}
	prB, err := svc.GetPR(env.ctx, env.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 7})
	if err != nil || prB.Decision == nil || prB.Decision.DecisionId != decisionB || !prB.Current {
		t.Errorf("PR under B = decision %+v current=%v err=%v, want current decision B %s", prB.Decision, prB.Current, err, decisionB)
	}

	// Roll back to the historical policy A.
	propA, created, err := svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &policyA}, "")
	if err != nil || !created {
		t.Fatalf("create rollback policy A = %+v created=%v err=%v", propA, created, err)
	}
	if propA.BasePolicyHash != hashB {
		t.Errorf("rollback base policy hash = %s, want %s", propA.BasePolicyHash, hashB)
	}
	wireRA := s58SignWire(t, env.admin, propA.Digest, webauthntest.Mutate{})
	appliedA, err := svc.ApproveProposal(env.ctx, env.sessionP, propA.ProposalId, wireRA, "")
	if err != nil || appliedA.Status != apigen.ProposalStatusApplied {
		t.Fatalf("approve rollback policy A = %+v err=%v", appliedA, err)
	}
	if n := env.countEventsType(facts.TypePolicyVersion); n != 3 {
		t.Errorf("policy.version events = %d, want 3", n)
	}
	var aRows, rows int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.policy_versions WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&aRows); err != nil {
		t.Fatal(err)
	}
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.policy_versions WHERE org_id='acme'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 3 || aRows != 2 {
		t.Errorf("policy_versions rows = %d (A rows %d), want 3 (2)", rows, aRows)
	}
	tx, err := env.appPool.BeginTx(env.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	_, latestHash, latestSeq, err := facts.LatestPolicyWithSeq(env.ctx, tx, "acme")
	_ = tx.Rollback(env.ctx)
	if err != nil || latestHash != hashA || latestSeq < 1 {
		t.Errorf("latest policy = %s seq %d err=%v, want A %s", latestHash, latestSeq, err, hashA)
	}
	var maxSeq int64
	if err := env.adminPool.QueryRow(env.ctx, `
		SELECT max(seq) FROM public.policy_versions WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&maxSeq); err != nil {
		t.Fatal(err)
	}
	if maxSeq != latestSeq {
		t.Errorf("latest policy seq = %d, projection max A seq = %d", latestSeq, maxSeq)
	}

	// The existing decision under A is the latest again (not the stale B
	// decision), and the old approval under A verifies and revives.
	prA, err := svc.GetPR(env.ctx, env.readP, api.GetPRParams{Owner: "acme", Repo: "app", Number: 7})
	if err != nil || prA.Decision == nil || !prA.Current || prA.Decision.DecisionId != decisionA {
		t.Errorf("PR after rollback = decision %+v current=%v err=%v, want current decision A %s",
			prA.Decision, prA.Current, err, decisionA)
	}
	list, err := svc.ListPRs(env.ctx, env.readP, api.ListPRsParams{Limit: 10})
	if err != nil || len(list.Items) != 1 || list.Items[0].Decision.DecisionId != decisionA {
		t.Errorf("ListPRs after rollback = %+v err=%v, want decision A %s", list, err, decisionA)
	}
	revived, err := svc.GetReleaseRequest(env.ctx, env.readP, reqA.ReleaseRequestId)
	if err != nil || revived.Status != apigen.ReleaseRequestStatusReleased ||
		len(revived.Approvals) != 1 || revived.Approvals[0].PersonId != env.admin.personID {
		t.Errorf("release request after rollback = %+v err=%v, want released with old approval", revived, err)
	}
	if _, _, err := svc.CreateProposal(env.ctx, env.proposeP, proposals.ActionRequest{Type: "policy.change", Policy: &policyA}, ""); !errors.Is(err, api.ErrInvalidState) {
		t.Errorf("re-proposing current reinstalled A = %v, want ErrInvalidState", err)
	}
}
