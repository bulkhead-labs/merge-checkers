package flow_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
)

func discardPendingSettles(t *testing.T, e *flowEnv, decisionID string) int {
	t.Helper()
	ctx := context.Background()
	rows, err := e.adminPool.Query(ctx, `
		SELECT id FROM public.river_job
		WHERE kind=$1 AND args->>'decision_id'=$2 AND state::text = ANY($3::text[])
		ORDER BY id`, flow.KindSettle, decisionID, pendingStateStrings())
	if err != nil {
		t.Fatalf("pending settle jobs for %s: %v", decisionID, err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatalf("scan pending settle job: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("read pending settle jobs: %v", err)
	}
	rows.Close()
	for _, id := range ids {
		discardRiverJob(t, e, id)
	}
	return len(ids)
}

func discardPendingOpensForPR(t *testing.T, e *flowEnv, pr int) int {
	t.Helper()
	ctx := context.Background()
	rows, err := e.adminPool.Query(ctx, `
		SELECT id FROM public.river_job
		WHERE kind=$1 AND args->>'org'=$2 AND args->>'repo'=$3
		  AND (args->>'pr')::bigint=$4 AND state::text = ANY($5::text[])
		ORDER BY id`, flow.KindDecisionOpen, e.org, e.repo, int64(pr), pendingStateStrings())
	if err != nil {
		t.Fatalf("pending decision.open jobs for PR %d: %v", pr, err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			t.Fatalf("scan pending decision.open job: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatalf("read pending decision.open jobs: %v", err)
	}
	rows.Close()
	for _, id := range ids {
		discardRiverJob(t, e, id)
	}
	return len(ids)
}

func settleDecision(t *testing.T, e *flowEnv, decisionID string) signer.SettleResponse {
	t.Helper()
	d := loadFlowDecision(t, e, decisionID)
	resp, apiErr := e.signerClient.Settle(context.Background(), signer.SettleRequest{
		Org: d.Org, Repo: d.Repo, PR: d.PR, Head: d.Head, Base: d.Base, BaseRef: d.BaseRef,
		PolicyHash: d.PolicyHash, DecisionID: d.ID,
	})
	if apiErr != nil {
		t.Fatalf("settle decision %s: %v", decisionID, apiErr)
	}
	return resp
}

func recordedPasses(t *testing.T, e *flowEnv, decisionID string) bool {
	t.Helper()
	var passes bool
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT (convert_from(body, 'UTF8')::jsonb -> 'payload' ->> 'passes')::boolean
		FROM public.events
		WHERE org_id=$1 AND type=$2 AND subject=$3
		ORDER BY seq DESC LIMIT 1`, e.org, facts.TypeDecisionRecorded, decisionID).Scan(&passes); err != nil {
		t.Fatalf("recorded passes for %s: %v", decisionID, err)
	}
	return passes
}

func settledCount(t *testing.T, e *flowEnv, decisionID string) int {
	t.Helper()
	return e.count(`SELECT count(*) FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3`,
		e.org, facts.TypeSignerSettled, decisionID)
}

func checksAndCombine(t *testing.T, e *flowEnv, decisionIDs ...string) {
	t.Helper()
	ctx := context.Background()
	stop := startChecksOnly(t, e, 20*time.Millisecond)
	for _, id := range decisionIDs {
		id := id
		e.waitUntil("verdict recorded "+id, func() bool {
			return e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeVerdictRecorded, id) > 0
		})
	}
	stop()
	for _, id := range decisionIDs {
		if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: id}); err != nil {
			t.Fatalf("Combine %s: %v", id, err)
		}
	}
}

func TestS_194_PolicyRollbackRequeuesSettleOnSameHead(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "rollback resettle")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open A: %v", err)
	}
	decisionA := decisionIDForPR(t, e, pr)
	checksAndCombine(t, e, decisionA)
	if !recordedPasses(t, e, decisionA) {
		t.Fatal("decision A recorded held, want approved for a docs PR")
	}
	discardPendingSettles(t, e, decisionA)
	if resp := settleDecision(t, e, decisionA); resp.Conclusion != "success" {
		t.Fatalf("settle A conclusion = %q, want success", resp.Conclusion)
	}
	if runs := len(e.runs(head, true)); runs != 1 {
		t.Fatalf("check runs after settle A = %d, want 1", runs)
	}

	// Apply a different policy B, re-ingest and open a second decision on the
	// same head.
	e.appendPolicy(policyWithApprovers("alice", "bob"))
	if err := e.ingestSvc.IngestPR(ctx, "acme/app", int64(pr)); err != nil {
		t.Fatalf("ingest under B: %v", err)
	}
	discardPendingOpensForPR(t, e, pr)
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open B: %v", err)
	}
	decisionB := decisionIDForPR(t, e, pr)
	if decisionB == decisionA {
		t.Fatal("decision under B reused decision A")
	}
	checksAndCombine(t, e, decisionB)
	if !recordedPasses(t, e, decisionB) {
		t.Fatal("decision B recorded held, want approved for a docs PR")
	}
	discardPendingSettles(t, e, decisionB)
	// B's real signer settlement posted after A's on the same head.
	if resp := settleDecision(t, e, decisionB); resp.Conclusion != "success" {
		t.Fatalf("settle B conclusion = %q, want success", resp.Conclusion)
	}
	if runs := len(e.runs(head, true)); runs != 2 {
		t.Fatalf("check runs after settle B = %d, want 2", runs)
	}

	// Reinstall the historical policy A: the existing decision A is current
	// again, but B settled the head after it under another policy hash, so
	// settle must be re-enqueued.
	hashA := e.appendPolicy(policyWithApprovers("alice"))
	if got := loadFlowDecision(t, e, decisionA).PolicyHash; hashA != got {
		t.Fatalf("reinstalled policy hash = %s, want decision A policy %s", hashA, got)
	}
	if err := e.ingestSvc.IngestPR(ctx, "acme/app", int64(pr)); err != nil {
		t.Fatalf("re-ingest under reinstalled A: %v", err)
	}
	discardPendingOpensForPR(t, e, pr)
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open reinstated A: %v", err)
	}
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("sweep after rollback: %v", err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, decisionA); got != 1 {
		t.Fatalf("active settle jobs for current decision A = %d, want 1", got)
	}
	// The signer re-posts A's success check for the shared head.
	beforeSettled := settledCount(t, e, decisionA)
	beforeRuns := len(e.runs(head, true))
	if resp := settleDecision(t, e, decisionA); resp.Conclusion != "success" {
		t.Fatalf("settle restored decision A conclusion = %q, want success", resp.Conclusion)
	}
	if got := settledCount(t, e, decisionA); got != beforeSettled+1 {
		t.Errorf("signer.settled for A after rollback settle = %d, want %d", got, beforeSettled+1)
	}
	if got := len(e.runs(head, true)); got != beforeRuns+1 {
		t.Errorf("check runs for head after rollback settle = %d, want %d", got, beforeRuns+1)
	}
	// After the fresh A settlement, recovery is quiet again.
	discardPendingSettles(t, e, decisionA)
	settledAfter := settledCount(t, e, decisionA)
	runsAfter := len(e.runs(head, true))
	for i := 0; i < 3; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d after rollback: %v", i+1, err)
		}
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionA); got != 0 {
		t.Errorf("active settle jobs after fresh settlement = %d, want 0", got)
	}
	if got := settledCount(t, e, decisionA); got != settledAfter {
		t.Errorf("signer.settled for A after repeated sweeps = %d, want %d", got, settledAfter)
	}
	if got := len(e.runs(head, true)); got != runsAfter {
		t.Errorf("check runs after repeated sweeps = %d, want %d", got, runsAfter)
	}
}

// TestS_194_RollbackPostsHeldResultOverEarlierPolicySuccess covers B2: after
// a rollback to A, a later settlement from a more lenient policy B must not
// suppress A's held result just because A's recorded pass came from a release
// that has since expired. The head ends on failure, then sweeps stay quiet.
func TestS_194_RollbackPostsHeldResultOverEarlierPolicySuccess(t *testing.T) {
	ctx := context.Background()
	defaultReg := checks.DefaultRegistry()
	pathRunner, ok := defaultReg.Lookup(engine.Check{ID: pathrule.CheckName}, engine.Policy{})
	if !ok {
		t.Fatal("default registry is missing the pathrule runner")
	}
	registry := checks.NewRegistry(map[string]checks.Runner{
		pathrule.CheckName: pathRunner,
		"rollback-lenient": funcRunner(func(context.Context, facts.PRSnapshot) (checks.RunResult, error) {
			return checks.RunResult{Outcome: pathrule.Pass, Output: []byte(`{"outcome":"pass"}`)}, nil
		}),
	})
	e := newEnv(t, flowOptions{startQueues: false, registry: registry})
	people := seedFlowKeyPeople(t, e, 1)
	policyA := flowSeedPersonPolicy(t, e, people, nil)
	pr, head, _ := createWorkflowPR(t, e, "rollback expired release")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open A: %v", err)
	}
	decisionA := decisionIDForPR(t, e, pr)
	checksAndCombine(t, e, decisionA)
	if recordedPasses(t, e, decisionA) {
		t.Fatal("workflow PR recorded passes under A before release")
	}
	discardPendingSettles(t, e, decisionA)
	if resp := settleDecision(t, e, decisionA); resp.Conclusion != "failure" {
		t.Fatalf("held settle A conclusion = %q, want failure", resp.Conclusion)
	}

	// Under A the PR is released on a short-lived release, then the release
	// expires before the settle job runs.
	now := time.Now().UTC()
	signedAt := time.Unix(now.Unix(), 0).UTC()
	nonce, err := release.NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	expires := signedAt.Unix() + 2
	_, action := seedFlowReleaseRequest(t, e, loadFlowDecision(t, e, decisionA), nonce, expires, now)
	seedFlowReleaseApproval(t, e, people[0], action, signedAt)
	if err := e.flowSvc.Combine(ctx, flow.DecisionCombineArgs{Org: e.org, DecisionID: decisionA}); err != nil {
		t.Fatalf("release Combine: %v", err)
	}
	if !recordedPasses(t, e, decisionA) {
		t.Fatal("decision A did not record passes after release")
	}
	discardPendingSettles(t, e, decisionA)
	if wait := time.Until(time.Unix(expires+1, 0)); wait > 0 {
		time.Sleep(wait)
	}
	// A late settle now recomputes held and posts failure for the still
	// passes=true decision.recorded.
	if resp := settleDecision(t, e, decisionA); resp.Conclusion != "failure" {
		t.Fatalf("late settle A conclusion = %q, want failure", resp.Conclusion)
	}
	if got := settledCount(t, e, decisionA); got != 2 {
		t.Fatalf("signer.settled for A = %d, want 2 (held + late held)", got)
	}
	if latest := e.runs(head, true); len(latest) == 0 || latest[len(latest)-1].GetConclusion() != "failure" {
		t.Fatalf("latest check after expired release = %v, want failure", latest[len(latest)-1].GetConclusion())
	}

	// Apply a more lenient policy B (a different required check) that approves
	// the same workflow PR and posts success on the shared head.
	pB := checks.M1Policy([]string{people[0].PersonID}, []string{"acme/app"})
	pB.Checks = []engine.Check{{ID: "rollback-lenient", Mode: engine.ModeRequired, Weight: 1}}
	e.appendPolicy(pB)
	if err := e.ingestSvc.IngestPR(ctx, "acme/app", int64(pr)); err != nil {
		t.Fatalf("ingest under B: %v", err)
	}
	discardPendingOpensForPR(t, e, pr)
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open B: %v", err)
	}
	decisionB := decisionIDForPR(t, e, pr)
	if decisionB == decisionA {
		t.Fatal("decision under B reused decision A")
	}
	checksAndCombine(t, e, decisionB)
	if !recordedPasses(t, e, decisionB) {
		t.Fatal("decision B recorded held, want approved under lenient policy")
	}
	discardPendingSettles(t, e, decisionB)
	if resp := settleDecision(t, e, decisionB); resp.Conclusion != "success" {
		t.Fatalf("settle B conclusion = %q, want success", resp.Conclusion)
	}
	if latest := e.runs(head, true); len(latest) == 0 || latest[len(latest)-1].GetConclusion() != "success" {
		t.Fatalf("latest check under B = %v, want success", latest[len(latest)-1].GetConclusion())
	}

	// Roll back to A. A's recorded pass is no longer recomputable (the
	// release expired), but B settled the head after A under another policy
	// hash, so the sweep must still enqueue settle for A and A's held result
	// must replace B's success.
	if got := e.appendPolicy(policyA); got != loadFlowDecision(t, e, decisionA).PolicyHash {
		t.Fatalf("reinstalled policy hash = %s, want decision A policy", got)
	}
	if err := e.ingestSvc.IngestPR(ctx, "acme/app", int64(pr)); err != nil {
		t.Fatalf("re-ingest under A: %v", err)
	}
	discardPendingOpensForPR(t, e, pr)
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open reinstated A: %v", err)
	}
	discardPendingSettles(t, e, decisionA)
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("sweep after rollback: %v", err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionA); got != 1 {
		t.Fatalf("active settle jobs for A after rollback sweep = %d, want 1", got)
	}
	respA := settleDecision(t, e, decisionA)
	if respA.Conclusion != "failure" {
		t.Fatalf("re-posted settle A conclusion = %q, want failure", respA.Conclusion)
	}
	if latest := e.runs(head, true); len(latest) == 0 || latest[len(latest)-1].GetConclusion() != "failure" {
		t.Fatalf("latest check after rollback settle A = %v, want failure", latest[len(latest)-1].GetConclusion())
	}
	discardPendingSettles(t, e, decisionA)

	// After the fresh A failure, recovery is quiet: no new settle jobs,
	// signer.settled events or check runs across repeated sweeps.
	settledA := settledCount(t, e, decisionA)
	runsAfter := len(e.runs(head, true))
	for i := 0; i < 3; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d after rollback settle: %v", i+1, err)
		}
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, decisionA); got != 0 {
		t.Errorf("active settle jobs for A after repeated sweeps = %d, want 0", got)
	}
	if got := settledCount(t, e, decisionA); got != settledA {
		t.Errorf("signer.settled for A after repeated sweeps = %d, want %d", got, settledA)
	}
	if got := len(e.runs(head, true)); got != runsAfter {
		t.Errorf("check runs after repeated sweeps = %d, want %d", got, runsAfter)
	}
	if latest := e.runs(head, true); len(latest) == 0 || latest[len(latest)-1].GetConclusion() != "failure" {
		t.Errorf("latest check after repeated sweeps = %v, want failure", latest[len(latest)-1].GetConclusion())
	}
}

// TestS_194_TwoOpenPRsSharedHeadDifferentBasesNoSweepChurn covers B1: two open
// PRs from one branch to different bases share a head SHA, and under one
// current policy their decisions have opposite outcomes. Repeated sweeps and
// signer retries must add no settle jobs, events or check runs and must not
// flip the head's check (the shared-head last-writer-wins weakness is #187).
func TestS_194_TwoOpenPRsSharedHeadDifferentBasesNoSweepChurn(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	workflow := map[string]any{".github/workflows/ci.yml": "name: evil\non: push\njobs: {}\n"}
	// feature starts on main with a workflow edit; release is the same commit;
	// then feature gets a docs commit so its head is one commit ahead of
	// release while still containing the workflow edit relative to main.
	e.fake.Push(t, "alice", "acme", "app", "feature", workflow, "feature workflow")
	if out := e.fake.PushExisting(t, "alice", "acme", "app", "feature", "release", false); out.Rejected || out.Err != nil {
		t.Fatalf("create release base branch: rejected=%v err=%v output=%s", out.Rejected, out.Err, out.Output)
	}
	head := e.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"docs/a.md": "a\n"}, "feature docs")
	prDenied := e.fake.CreatePR(t, "alice", "acme", "app", "denied PR", "", "feature", "main")
	prPassing := e.fake.CreatePR(t, "alice", "acme", "app", "passing PR", "", "feature", "release")
	wantInputs := map[string]bool{
		fmt.Sprintf("%s#%d", e.repo, prDenied):  true,
		fmt.Sprintf("%s#%d", e.repo, prPassing): true,
	}
	e.waitEvents("shared-head pr inputs", func(evs []eventRow) bool {
		seen := map[string]bool{}
		for _, ev := range evs {
			if ev.Type == facts.TypePRInput && wantInputs[ev.Subject] {
				seen[ev.Subject] = true
			}
		}
		return len(seen) == len(wantInputs)
	})
	for _, pr := range []int{prDenied, prPassing} {
		if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
			t.Fatalf("Open PR %d: %v", pr, err)
		}
	}
	denied := decisionIDForPR(t, e, prDenied)
	passing := decisionIDForPR(t, e, prPassing)
	if denied == passing {
		t.Fatal("PRs with different bases share one decision id")
	}
	checksAndCombine(t, e, denied, passing)
	if recordedPasses(t, e, denied) {
		t.Fatal("workflow-edit PR under main recorded passes, want held")
	}
	if !recordedPasses(t, e, passing) {
		t.Fatal("docs-only PR under release recorded held, want approved")
	}
	discardPendingSettles(t, e, denied)
	discardPendingSettles(t, e, passing)
	if resp := settleDecision(t, e, denied); resp.Conclusion != "failure" {
		t.Fatalf("settle denied PR conclusion = %q, want failure", resp.Conclusion)
	}
	if resp := settleDecision(t, e, passing); resp.Conclusion != "success" {
		t.Fatalf("settle passing PR conclusion = %q, want success", resp.Conclusion)
	}
	if runs := e.runs(head, true); len(runs) != 2 {
		t.Fatalf("check runs after both settles = %d, want 2", len(runs))
	}
	latest := e.runs(head, true)
	if got := latest[len(latest)-1].GetConclusion(); got != "success" {
		t.Fatalf("latest check on shared head = %q, want success", got)
	}
	eventsBefore := len(e.events())
	settledBefore := settledCount(t, e, denied) + settledCount(t, e, passing)

	for i := 0; i < 8; i++ {
		if err := e.flowSvc.RunSweep(ctx); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, denied); got != 0 {
		t.Errorf("active settle jobs for denied PR = %d, want 0", got)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1`, passing); got != 0 {
		t.Errorf("active settle jobs for passing PR = %d, want 0", got)
	}
	if got := len(e.events()); got != eventsBefore {
		t.Errorf("events after 8 sweeps = %d, want %d (no growth)", got, eventsBefore)
	}
	if got := settledCount(t, e, denied) + settledCount(t, e, passing); got != settledBefore {
		t.Errorf("signer.settled after 8 sweeps = %d, want %d", got, settledBefore)
	}
	if runs := e.runs(head, true); len(runs) != 2 {
		t.Errorf("check runs after 8 sweeps = %d, want 2", len(runs))
	}
	if latest := e.runs(head, true); latest[len(latest)-1].GetConclusion() != "success" {
		t.Errorf("latest check after 8 sweeps = %q, want success", latest[len(latest)-1].GetConclusion())
	}

	// A signer retry for either decision returns its existing settlement and
	// does not alternate the head's check.
	for _, id := range []string{denied, passing} {
		if resp := settleDecision(t, e, id); resp.Conclusion == "" {
			t.Errorf("retry settle %s returned empty conclusion", id)
		}
	}
	if got := settledCount(t, e, denied) + settledCount(t, e, passing); got != settledBefore {
		t.Errorf("signer.settled after signer retries = %d, want %d", got, settledBefore)
	}
	if runs := e.runs(head, true); len(runs) != 2 {
		t.Errorf("check runs after signer retries = %d, want 2", len(runs))
	}
	if latest := e.runs(head, true); latest[len(latest)-1].GetConclusion() != "success" {
		t.Errorf("latest check after signer retries = %q, want success", latest[len(latest)-1].GetConclusion())
	}
}

// TestS_194_FastPolicyRollbackRecoversDecisionOpen covers N1: if A->B->A
// happens before the decision for A opens, the A-built input is older than the
// reinstalled A policy.version, but its manifest still matches the current A
// policy hash, so the recovery sweep must enqueue decision.open again.
func TestS_194_FastPolicyRollbackRecoversDecisionOpen(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "fast rollback open")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if got := discardPendingOpensForPR(t, e, pr); got == 0 {
		t.Fatal("expected the ingest decision.open job to discard")
	}
	e.appendPolicy(policyWithApprovers("alice", "bob"))
	// decision.open while B is current on the A-built input is a no-op.
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open under B: %v", err)
	}
	if got := e.count(`SELECT count(*) FROM public.decisions WHERE repo=$1 AND pr=$2`, e.repo, pr); got != 0 {
		t.Fatalf("decisions after Open under B = %d, want 0", got)
	}
	hashA := e.appendPolicy(policyWithApprovers("alice"))
	discardPendingOpensForPR(t, e, pr)
	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("sweep after fast rollback: %v", err)
	}
	if got := activeJobs(t, e, flow.KindDecisionOpen,
		`args->>'org'=$1 AND args->>'repo'=$2 AND (args->>'pr')::bigint=$3`, e.org, e.repo, int64(pr)); got != 1 {
		t.Fatalf("active decision.open jobs after fast rollback sweep = %d, want 1", got)
	}
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open after rollback: %v", err)
	}
	decisionID := decisionIDForPR(t, e, pr)
	d := loadFlowDecision(t, e, decisionID)
	if d.PolicyHash != hashA {
		t.Errorf("decision policy hash = %s, want reinstated A %s", d.PolicyHash, hashA)
	}
	if d.Head != head {
		t.Errorf("decision head = %s, want %s", d.Head, head)
	}
}

// TestS_194_SettleRecoveryScalesWithManySettledDecisions covers B3 from review
// 6512556887: settle recovery must stay bounded when an org has thousands of
// healthy settled decisions under the current policy. Each seed row needs only
// the events the recovery query and row re-check read (latest pr.snapshot,
// decision.recorded and matching signer.settled), so a lost settle at the end
// must still be recovered inside a small settle phase budget. The old
// correlated event scan over the org's signer.settled JSON exceeded the budget
// and returned no candidate; the decisions-index lookup recovers the lost
// decision quickly.
func TestS_194_SettleRecoveryScalesWithManySettledDecisions(t *testing.T) {
	ctx := context.Background()
	const seededPRs = 3000
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true, sweepPhaseTimeout: 2 * time.Second})

	// One real lost settle: a docs PR is approved and recorded, but its settle
	// job is discarded before the signer ever settles it.
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "lost settle at scale")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: e.org, Repo: e.repo, PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	lostDecision := decisionIDForPR(t, e, pr)
	checksAndCombine(t, e, lostDecision)
	if !recordedPasses(t, e, lostDecision) {
		t.Fatal("lost decision recorded held, want approved for a docs PR")
	}
	if got := discardPendingSettles(t, e, lostDecision); got == 0 {
		t.Fatal("expected the approved decision's settle job to discard")
	}
	if got := settledCount(t, e, lostDecision); got != 0 {
		t.Fatalf("signer.settled for lost decision = %d, want 0", got)
	}

	var policyHash string
	if err := e.adminPool.QueryRow(ctx, `
		SELECT subject FROM public.events
		WHERE org_id = $1 AND type = $2
		ORDER BY seq DESC LIMIT 1`, e.org, facts.TypePolicyVersion).Scan(&policyHash); err != nil {
		t.Fatalf("current policy hash: %v", err)
	}
	seedSyntheticSettledDecisions(t, e, policyHash, seededPRs)

	if err := e.flowSvc.RunSweep(ctx); err != nil {
		t.Fatalf("RunSweep over %d settled decisions: %v", seededPRs, err)
	}
	if got := activeJobs(t, e, flow.KindSettle, `args->>'decision_id'=$1 AND args->>'passes'='true'`, lostDecision); got != 1 {
		t.Fatalf("active settle jobs for lost decision = %d, want 1", got)
	}
	if got := activeJobs(t, e, flow.KindSettle, ""); got != 1 {
		t.Fatalf("total active settle jobs after sweep = %d, want 1 (only the lost decision)", got)
	}
}

// seedSyntheticSettledDecisions appends healthy, already-settled decisions
// (pr.snapshot, decision.recorded, matching signer.settled and a decisions row)
// for seededPRs distinct high-numbered PRs under policyHash. It uses the real
// event log writer so each signer.settled has writer mc_signer and each app
// event has writer mc_app, and the decisions unique index is populated exactly
// as a normal flow would.
func seedSyntheticSettledDecisions(t *testing.T, e *flowEnv, policyHash string, count int) {
	t.Helper()
	ctx := context.Background()
	const batch = 500
	type seeded struct {
		pr          int64
		head        string
		decisionID  string
		inputHash   string
		snapshotSeq int64
		recordedSeq int64
	}
	recs := make([]seeded, 0, count)
	for start := 0; start < count; start += batch {
		end := start + batch
		if end > count {
			end = count
		}
		drafts := make([]events.Draft, 0, (end-start)*2)
		meta := make([]seeded, 0, end-start)
		for i := start; i < end; i++ {
			pr := int64(100000 + i)
			head := fmt.Sprintf("%040x", i+1)
			inputHash := fmt.Sprintf("%064d", i+1)
			key := engine.Key{Org: e.org, Repo: e.repo, Head: head, Base: e.baseSHA, BaseRef: "main", PolicyHash: policyHash}
			decisionID := engine.DecisionID(key)
			if decisionID == "" {
				t.Fatalf("DecisionID for synthetic head %s", head)
			}
			drafts = append(drafts,
				events.Draft{
					Type:    facts.TypePRSnapshot,
					Actor:   "ingest",
					Subject: fmt.Sprintf("%s#%d", e.repo, pr),
					Payload: facts.PRSnapshot{Repo: e.repo, PR: pr, Head: head, Base: e.baseSHA, BaseRef: "main"},
				},
				events.Draft{
					Type:    facts.TypeDecisionRecorded,
					Actor:   "worker",
					Subject: decisionID,
					Payload: facts.DecisionRecorded{
						DecisionID: decisionID,
						Class:      engine.ChangeClass("ordinary"),
						Outcome:    engine.OutcomeHeld,
						Valid:      true,
						Complete:   true,
						Passes:     false,
						Reasons:    []engine.Reason{},
					},
				},
			)
			meta = append(meta, seeded{pr: pr, head: head, decisionID: decisionID, inputHash: inputHash})
		}
		tx, err := e.appPool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin synthetic app events: %v", err)
		}
		evs, err := events.NewLog().Append(ctx, tx, e.org, drafts...)
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("append synthetic app events: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit synthetic app events: %v", err)
		}
		for j := range meta {
			meta[j].snapshotSeq = evs[j*2].Seq
			meta[j].recordedSeq = evs[j*2+1].Seq
		}
		recs = append(recs, meta...)
	}

	for start := 0; start < len(recs); start += batch {
		end := start + batch
		if end > len(recs) {
			end = len(recs)
		}
		drafts := make([]events.Draft, 0, end-start)
		for _, r := range recs[start:end] {
			drafts = append(drafts, events.Draft{
				Type:    facts.TypeSignerSettled,
				Actor:   "signer",
				Subject: r.decisionID,
				Payload: facts.SettledFact{
					DecisionID: r.decisionID,
					Key: engine.Key{
						Org: e.org, Repo: e.repo, Head: r.head, Base: e.baseSHA, BaseRef: "main",
						PolicyHash: policyHash,
					},
					Class:      engine.ChangeClass("ordinary"),
					Outcome:    engine.OutcomeHeld,
					Passes:     false,
					Conclusion: "failure",
					Reasons:    []engine.Reason{},
				},
			})
		}
		tx, err := e.signerPool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin synthetic signer events: %v", err)
		}
		if _, err := events.NewLog().Append(ctx, tx, e.org, drafts...); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("append synthetic signer events: %v", err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit synthetic signer events: %v", err)
		}
	}

	rows := make([][]any, 0, len(recs))
	for _, r := range recs {
		rows = append(rows, []any{
			e.org, r.decisionID, e.repo, r.pr, r.head, e.baseSHA, policyHash,
			"ordinary", r.snapshotSeq, r.inputHash, r.snapshotSeq, "held",
			true, true, r.recordedSeq,
		})
	}
	if _, err := e.adminPool.CopyFrom(ctx, pgx.Identifier{"public", "decisions"}, []string{
		"org_id", "decision_id", "repo", "pr", "head_sha", "base_sha", "policy_hash",
		"class", "snapshot_seq", "input_hash", "opened_seq", "outcome",
		"complete", "valid", "recorded_seq",
	}, pgx.CopyFromRows(rows)); err != nil {
		t.Fatalf("insert synthetic decisions: %v", err)
	}
	// Keep planner statistics in line with the seeded rows, as autovacuum would
	// on an org that grew through the normal flow; otherwise the planner
	// underestimates decisions and may choose a join order that hides the
	// index lookup this test guards.
	for _, stmt := range []string{`ANALYZE public.decisions`, `ANALYZE public.events`} {
		if _, err := e.adminPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
}
