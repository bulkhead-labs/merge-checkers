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

func TestS_202_5_StarterApprovedDelayedChangeAppliesViaSweep(t *testing.T) {
	e := newTestEnv(t)
	people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice", GitHubID: 101})
	alice := people[0]
	delay := intPtr(int(3600))
	basePolicy := makePolicy(func(p *engine.Policy) {
		p.Release.AllowInitiators = false
		p.Governance = &engine.Governance{
			Admins:             []string{alice.PersonID},
			AdminQuorum:        intPtr(1),
			ChangeDelaySeconds: delay,
		}
	})
	baseHash := e.seedPolicy(basePolicy)
	newPolicy := basePolicy
	newPolicy.Release.AllowSyncedPasskeys = true
	newHash := engine.HashPolicy(newPolicy)
	if newHash == baseHash {
		t.Fatal("new policy hash equals base")
	}
	now := e.clock.Now().UTC().Truncate(time.Microsecond)
	action := testProposalAction("policy.change", e.org, baseHash, "", now)
	action.AppliesAt = now.Unix() + 3600
	action.PolicyHash = newHash
	proposalID, created := e.appendCreated(action, &newPolicy, alice.PersonID, "", now)
	action = created.Action

	wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
	e.appendApproval(alice.Creds[0], proposalID, action, wire, count, now)

	// The verified loader accepts the starter's approval with allow_initiators
	// off, so the sweep's verification path agrees with live approval.
	v, err := e.load(proposalID)
	if err != nil {
		t.Fatalf("LoadVerified starter-approved: %v", err)
	}
	if v.Created.ProposerPersonID != alice.PersonID || v.ApprovedPeople != 1 ||
		v.QuorumRequired != 1 || v.Row.Status != "approved" || v.Applied != nil {
		t.Fatalf("verified starter-approved proposal = proposer=%q approved=%d quorum=%d status=%s applied=%v",
			v.Created.ProposerPersonID, v.ApprovedPeople, v.QuorumRequired, v.Row.Status, v.Applied)
	}

	e.clock.Advance(3599 * time.Second)
	sweeper := proposals.NewSweeperWithClock(e.appPool, e.clock.Now)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("early sweep: %v", err)
	}
	if got := e.countEventType(facts.TypePolicyVersion); got != 1 {
		t.Errorf("policy.version events before applies_at = %d, want 1", got)
	}
	e.clock.Advance(time.Second)
	if err := sweeper.RunSweep(e.ctx); err != nil {
		t.Fatalf("due sweep: %v", err)
	}
	v, err = e.load(proposalID)
	if err != nil {
		t.Fatalf("LoadVerified applied: %v", err)
	}
	if v.Applied == nil || v.Row.Status != "applied" || v.Applied.Applied.PolicyHash != newHash {
		t.Fatalf("after due sweep = row=%+v applied=%+v", v.Row, v.Applied)
	}
	if got := e.countEventType(facts.TypePolicyVersion); got != 2 {
		t.Errorf("policy.version events after apply = %d, want 2", got)
	}
}

func TestS_202_6_ExistingProposalsVerifyAndReplay(t *testing.T) {
	tables := []string{
		"gate_rp", "persons", "credentials", "nonce_uses", "sessions",
		"policy_versions", "decisions", "runs", "verdicts", "release_requests",
		"proposal_approvals", "proposals",
	}
	for _, tc := range []struct {
		name            string
		allowInitiators bool
	}{
		{name: "allow_initiators off", allowInitiators: false},
		{name: "allow_initiators on", allowInitiators: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			people := e.seedWorld(personSpec{Roles: []string{facts.RoleAdmin}, Login: "alice", GitHubID: 101})
			alice := people[0]
			basePolicy := makePolicy(func(p *engine.Policy) {
				p.Release.AllowInitiators = tc.allowInitiators
				p.Governance = &engine.Governance{
					Admins:      []string{alice.PersonID},
					AdminQuorum: intPtr(1),
				}
			})
			baseHash := e.seedPolicy(basePolicy)
			now := e.clock.Now().UTC().Truncate(time.Microsecond)
			action := testProposalAction("key.enroll", e.org, baseHash, "", now)
			action.PersonID = alice.PersonID
			proposalID, created := e.appendCreated(action, nil, alice.PersonID, "", now)
			action = created.Action
			wire, count := signProposalAction(t, alice.Creds[0], action, webauthntest.Mutate{})
			e.appendApproval(alice.Creds[0], proposalID, action, wire, count, now)

			v, err := e.load(proposalID)
			if err != nil {
				t.Fatalf("LoadVerified: %v", err)
			}
			if v.Created.ProposerPersonID != alice.PersonID || v.ApprovedPeople != 1 ||
				v.QuorumRequired != 1 || v.Row.Status != "approved" || len(v.Approvals) != 1 {
				t.Fatalf("verified = proposer=%q approved=%d quorum=%d status=%s approvals=%d",
					v.Created.ProposerPersonID, v.ApprovedPeople, v.QuorumRequired, v.Row.Status, len(v.Approvals))
			}

			snapshotAll := func() map[string][]string {
				out := make(map[string][]string, len(tables))
				for _, table := range tables {
					out[table] = snapshotJSON(t, e.ownerPool, `SELECT row_to_json(t)::text FROM public.`+table+` t ORDER BY 1`)
				}
				return out
			}
			before := snapshotAll()
			if len(before["proposals"]) != 1 || len(before["proposal_approvals"]) != 1 {
				t.Fatalf("projection snapshot incomplete: %v", before)
			}
			truncate := `TRUNCATE public.proposal_approvals, public.proposals, public.gate_rp, public.persons, public.credentials, public.nonce_uses, public.sessions, public.policy_versions, public.decisions, public.runs, public.verdicts, public.release_requests`
			if _, err := e.ownerPool.Exec(e.ctx, truncate); err != nil {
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
			// The rebuilt proposal still verifies after replay.
			if _, err := e.load(proposalID); err != nil {
				t.Fatalf("LoadVerified after replay: %v", err)
			}
		})
	}
}
