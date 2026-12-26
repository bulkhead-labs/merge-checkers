package proposals_test

import (
	"slices"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_194_PolicyRollbackABASurvivesReplay(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}})
	alice := people[0]
	policyA := makePolicy(func(p *engine.Policy) {
		p.Governance = &engine.Governance{Admins: []string{alice.PersonID}, AdminQuorum: intPtr(1)}
	})
	hashA := e.seedPolicy(policyA)
	policyB := policyA
	policyB.Release.RequestTTLSeconds = 7200
	hashB := engine.HashPolicy(policyB)
	now := e.clock.Now().UTC().Truncate(time.Microsecond)
	applyPolicy := func(baseHash string, target *engine.Policy, targetHash string, at time.Time) {
		t.Helper()
		action := testProposalAction("policy.change", e.org, baseHash, "", at)
		action.PolicyHash = targetHash
		id, created := e.appendCreated(action, target, "", "", at)
		action = created.Action
		wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
		e.appendApproval(alice.Creds[0], id, action, wire, count, at)
	}
	applyPolicy(hashA, &policyB, hashB, now)
	sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("sweep A->B: %v", err)
	}
	applyPolicy(hashB, &policyA, hashA, now.Add(time.Second))
	e.clock.Advance(5 * time.Second)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("sweep B->A: %v", err)
	}
	_, latestHash, latestSeq, err := facts.LatestPolicyWithSeq(e.ctx, mustTx(t, e), e.org)
	if err != nil || latestHash != hashA || latestSeq < 1 {
		t.Fatalf("latest policy after rollback = %s seq %d err=%v, want %s", latestHash, latestSeq, err, hashA)
	}
	if n := e.countEventType(facts.TypePolicyVersion); n != 3 {
		t.Fatalf("policy.version events = %d, want 3", n)
	}

	tables := []string{
		"gate_rp", "persons", "credentials", "nonce_uses", "sessions",
		"policy_versions", "decisions", "runs", "verdicts", "release_requests",
		"proposal_approvals", "proposals",
	}
	snapshotAll := func() map[string][]string {
		out := make(map[string][]string, len(tables))
		for _, table := range tables {
			out[table] = snapshotJSON(t, e.ownerPool, `SELECT row_to_json(t)::text FROM public.`+table+` t ORDER BY 1`)
		}
		return out
	}
	before := snapshotAll()
	if len(before["policy_versions"]) != 3 || len(before["proposals"]) != 2 {
		t.Fatalf("projection snapshot before replay incomplete: policy_versions=%d proposals=%d",
			len(before["policy_versions"]), len(before["proposals"]))
	}
	if _, err := e.ownerPool.Exec(e.ctx, `TRUNCATE public.proposal_approvals, public.proposals, public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions, public.policy_versions, public.decisions, public.runs, public.verdicts, public.release_requests`); err != nil {
		t.Fatalf("truncate projections: %v", err)
	}
	tx, err := e.ownerPool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	allProjectors := append(append(append(flow.Projectors(), keys.Projectors()...), release.Projectors()...), proposals.Projectors()...)
	if err := events.Replay(e.ctx, tx, e.org, allProjectors...); err != nil {
		_ = tx.Rollback(e.ctx)
		t.Fatalf("Replay all projectors: %v", err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	after := snapshotAll()
	for _, table := range tables {
		if !slices.Equal(before[table], after[table]) {
			t.Errorf("replayed table %s differs\nbefore=%v\nafter=%v", table, before[table], after[table])
		}
	}
}
