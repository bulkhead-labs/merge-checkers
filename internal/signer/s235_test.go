package signer

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// TestS_235_9_SettledHeadGuardOrgScoped covers the hand-written SQL in
// existingCurrentSettlement: a later signer.settled event on the same
// repo/head under another policy hash in a different org must not make this
// org's current settlement look superseded and re-post its check.
func TestS_235_9_SettledHeadGuardOrgScoped(t *testing.T) {
	env := newTestEnv(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedDecision(k, id, 1)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, 100))
	first, apiErr := env.httpClient.Settle(ctx, settleReq(k, id, 1))
	if apiErr != nil {
		t.Fatalf("first settle: %v", apiErr)
	}
	if first.Conclusion != "failure" {
		t.Fatalf("first settle conclusion = %q, want failure", first.Conclusion)
	}

	// Beta has a decision on the same repo/head under a different policy hash,
	// with a signer.settled event at a higher sequence than acme's settlement.
	pB := basePolicy()
	pB.Release.Approvers = []string{"alice", "bob"}
	betaKey := engine.Key{
		Org: "beta", Repo: "app", Head: env.head, Base: env.base,
		PolicyHash: engine.HashPolicy(pB),
	}
	betaID := engine.DecisionID(betaKey)
	if betaID == "" || betaID == id {
		t.Fatalf("beta decision id = %q, want distinct from %q", betaID, id)
	}
	if _, err := env.adminPool.Exec(ctx, `
		INSERT INTO public.decisions (
			org_id, decision_id, repo, pr, head_sha, base_sha, policy_hash,
			class, snapshot_seq, input_hash, opened_seq
		) VALUES ('beta', $1, 'app', 1, $2, $3, $4, 'ordinary', 1, $5, 1)`,
		betaID, env.head, env.base, betaKey.PolicyHash, fmt.Sprintf("%064d", 1)); err != nil {
		t.Fatalf("seed beta decision: %v", err)
	}
	// Raise beta's head sequence past acme's settled seq, then append beta's
	// signer.settled event.
	for i := 0; i < 12; i++ {
		tx, err := env.appPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		log := events.NewLog()
		_, err = log.Append(ctx, tx, "beta", events.Draft{
			Type: "fixture.added", Actor: "tester", Subject: "beta-filler",
			Payload: map[string]any{"i": i},
		})
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("append beta filler: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	betaTx, err := env.signerPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	betaSettled := facts.SettledFact{
		DecisionID: betaID,
		Key:        betaKey,
		Class:      engine.ClassOrdinary,
		Outcome:    engine.OutcomeHeld,
		Passes:     false,
		Conclusion: "failure",
		CheckRunID: 999,
		Reasons:    []engine.Reason{{Code: "deny_threshold"}},
	}
	if _, err := events.NewLog().Append(ctx, betaTx, "beta", events.Draft{
		Type: facts.TypeSignerSettled, Actor: "signer", Subject: betaID, Payload: betaSettled,
	}); err != nil {
		_ = betaTx.Rollback(ctx)
		t.Fatalf("append beta signer.settled: %v", err)
	}
	if err := betaTx.Commit(ctx); err != nil {
		t.Fatalf("commit beta signer.settled: %v", err)
	}

	runsBefore := len(env.runs(env.head, true))
	eventsBefore := s57EventCount(t, env, facts.TypeSignerSettled)
	second, apiErr := env.httpClient.Settle(ctx, settleReq(k, id, 1))
	if apiErr != nil {
		t.Fatalf("second settle: %v", apiErr)
	}
	if second.CheckRunID != first.CheckRunID || second.Conclusion != first.Conclusion {
		t.Errorf("second settle = %+v, want existing settlement %+v", second, first)
	}
	if runs := len(env.runs(env.head, true)); runs != runsBefore {
		t.Errorf("check runs after second settle = %d, want %d (beta org event caused re-post)", runs, runsBefore)
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != eventsBefore {
		t.Errorf("acme signer.settled events after second settle = %d, want %d", got, eventsBefore)
	}
}
