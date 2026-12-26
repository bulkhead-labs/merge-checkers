package flow_test

import (
	"context"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func TestS_194_PolicyRollbackRequeuesSettleOnSameHead(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "rollback resettle")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open A: %v", err)
	}
	decisionA := decisionIDForPR(t, e, pr)
	stop := startChecksOnly(t, e, 20*time.Millisecond)
	e.waitUntil("verdict recorded", func() bool {
		return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, decisionA) > 0
	})
	stop()
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionA}); err != nil {
		t.Fatalf("Combine A: %v", err)
	}
	discardPending := func(decisionID string) {
		t.Helper()
		var id int64
		if err := e.adminPool.QueryRow(ctx, `
			SELECT id FROM public.river_job
			WHERE kind=$1 AND args->>'decision_id'=$2 AND state::text = ANY($3::text[])
			ORDER BY id DESC LIMIT 1`, flow.KindSettle, decisionID, pendingStateStrings()).Scan(&id); err != nil {
			t.Fatalf("pending settle job for %s: %v", decisionID, err)
		}
		discardRiverJob(t, e, id)
	}
	discardPending(decisionA)
	appendSettled := func(decisionID string, passes bool, conclusion string) {
		t.Helper()
		tx, err := e.signerPool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := events.NewLog().Append(ctx, tx, e.org, events.Draft{
			Type: facts.TypeSignerSettled, Actor: "signer", Subject: decisionID,
			Payload: map[string]any{
				"decision_id": decisionID,
				"key":         map[string]any{"repo": e.repo, "head": head},
				"passes":      passes,
				"conclusion":  conclusion,
			},
		}); err != nil {
			t.Fatalf("append signer.settled: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	appendSettled(decisionA, true, "success")

	// Apply a different policy B, re-ingest and open a second decision on the
	// same head.
	e.appendPolicy(policyWithApprovers("alice", "bob"))
	if err := e.ingestSvc.IngestPR(ctx, "acme/app", int64(pr)); err != nil {
		t.Fatalf("ingest under B: %v", err)
	}
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open B: %v", err)
	}
	decisionB := decisionIDForPR(t, e, pr)
	if decisionB == decisionA {
		t.Fatal("decision under B reused decision A")
	}
	// B's settlement posted after A's on the same head.
	appendSettled(decisionB, false, "failure")

	// Reinstall the historical policy A: the existing decision A is current
	// again, but B settled the head after it, so settle must be re-enqueued.
	hashA := e.appendPolicy(policyWithApprovers("alice"))
	if got := loadFlowDecision(t, e, decisionA).PolicyHash; hashA != got {
		t.Fatalf("reinstalled policy hash = %s, want decision A policy %s", hashA, got)
	}
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("sweep after rollback: %v", err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionA); got != 1 {
		t.Fatalf("active settle jobs for current decision A = %d, want 1", got)
	}
	// The signer re-posts A's success check for the shared head.
	d := loadFlowDecision(t, e, decisionA)
	beforeSettled := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionA)
	beforeRuns := len(e.runs(head, true))
	if _, err := e.signerClient.Settle(ctx, signer.SettleRequest{
		Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base,
		PolicyHash: d.PolicyHash, DecisionID: d.ID,
	}); err != nil {
		t.Fatalf("settle restored decision A: %v", err)
	}
	if got := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, decisionA); got != beforeSettled+1 {
		t.Errorf("signer.settled for A after rollback settle = %d, want %d", got, beforeSettled+1)
	}
	if got := len(e.runs(head, true)); got != beforeRuns+1 {
		t.Errorf("check runs for head after rollback settle = %d, want %d", got, beforeRuns+1)
	}
	// After the fresh A settlement, recovery is quiet again.
	discardPending(decisionA)
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("second sweep after rollback: %v", err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionA); got != 0 {
		t.Errorf("active settle jobs after fresh settlement = %d, want 0", got)
	}
}
