package signer

import (
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_181_SettleIsIdempotentForCurrentFacts(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))
	req := settleReq(k, id, 1)
	beforeEvents := s57EventCount(t, env, facts.TypeSignerSettled)
	first, apiErr := env.httpClient.Settle(context.Background(), req)
	if apiErr != nil {
		t.Fatalf("first settle: %v", apiErr)
	}
	second, apiErr := env.httpClient.Settle(context.Background(), req)
	if apiErr != nil {
		t.Fatalf("second settle: %v", apiErr)
	}
	if second.CheckRunID != first.CheckRunID || second.Conclusion != first.Conclusion ||
		len(second.Reasons) != len(first.Reasons) {
		t.Errorf("second settle = %+v, want existing settlement %+v", second, first)
	}
	if runs := env.runs(env.head, true); len(runs) != 1 {
		t.Errorf("check runs = %d, want 1 (no duplicate post)", len(runs))
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != beforeEvents+1 {
		t.Errorf("signer.settled events = %d, want %d", got, beforeEvents+1)
	}
}

func TestS_181_SettleRepostsWhenAnotherDecisionSettledSameHeadLater(t *testing.T) {
	env := newTestEnv(t, nil)
	pA := basePolicy()
	pB := basePolicy()
	pB.Release.Approvers = []string{"alice", "bob"}
	env.seedPolicy(pA)
	// Decision A under policy A: same head, base env.base, held (failure).
	keyA, idA := decisionFor(pA, "app", 1, env.head, env.base)
	env.seedDecision(keyA, idA, 1)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(idA, makeVerdict(idA, "review", engine.VerdictDeny, 100))
	respA, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyA, idA, 1))
	if apiErr != nil {
		t.Fatalf("settle A: %v", apiErr)
	}
	if respA.Conclusion != "failure" {
		t.Fatalf("settle A conclusion = %q, want failure", respA.Conclusion)
	}
	// Policy B is applied. Decision B: same head, other base, approved
	// (success) on the same head SHA under the other policy hash.
	env.seedPolicy(pB)
	baseB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	keyB, idB := decisionFor(pB, "app", 2, env.head, baseB)
	env.seedDecision(keyB, idB, 2)
	env.seedSnapshot(defaultSnapshot("app", 2, env.head, baseB))
	env.seedVerdicts(idB, makeVerdict(idB, "review", engine.VerdictPass, 100))
	respB, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyB, idB, 2))
	if apiErr != nil {
		t.Fatalf("settle B: %v", apiErr)
	}
	if respB.Conclusion != "success" {
		t.Fatalf("settle B conclusion = %q, want success", respB.Conclusion)
	}
	if runs := env.runs(env.head, true); len(runs) != 2 {
		t.Fatalf("check runs after A and B = %d, want 2", len(runs))
	}
	// Roll back to policy A. A's own latest settlement matches, but B settled
	// the same head after it under a different policy hash, so the signer must
	// post A's failure again instead of leaving GitHub showing B's success.
	env.seedPolicy(pA)
	respA2, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyA, idA, 1))
	if apiErr != nil {
		t.Fatalf("second settle A: %v", apiErr)
	}
	if respA2.Conclusion != "failure" || respA2.CheckRunID == respA.CheckRunID {
		t.Errorf("second settle A = %+v, want new failure post (first id %d)", respA2, respA.CheckRunID)
	}
	runs := env.runs(env.head, true)
	if len(runs) != 3 {
		t.Fatalf("check runs after second A settle = %d, want 3", len(runs))
	}
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" {
		t.Errorf("latest check conclusion = %q, want failure", latest.GetConclusion())
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != 3 {
		t.Errorf("signer.settled events = %d, want 3", got)
	}
}

// TestS_194_SettleDoesNotRepostForSamePolicyOtherBaseSameHead covers B1: two
// current decisions on one head under the same policy hash (two open PRs from
// one branch to different bases) must not make the signer alternate the head's
// check on every settle. The shared-head last-writer-wins weakness is tracked
// in #187.
func TestS_194_SettleDoesNotRepostForSamePolicyOtherBaseSameHead(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	keyA, idA := decisionFor(p, "app", 1, env.head, env.base)
	env.seedDecision(keyA, idA, 1)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(idA, makeVerdict(idA, "review", engine.VerdictDeny, 100))
	respA, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyA, idA, 1))
	if apiErr != nil || respA.Conclusion != "failure" {
		t.Fatalf("settle A = %+v, %v; want failure", respA, apiErr)
	}
	baseB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	keyB, idB := decisionFor(p, "app", 2, env.head, baseB)
	env.seedDecision(keyB, idB, 2)
	env.seedSnapshot(defaultSnapshot("app", 2, env.head, baseB))
	env.seedVerdicts(idB, makeVerdict(idB, "review", engine.VerdictPass, 100))
	respB, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyB, idB, 2))
	if apiErr != nil || respB.Conclusion != "success" {
		t.Fatalf("settle B = %+v, %v; want success", respB, apiErr)
	}
	if runs := env.runs(env.head, true); len(runs) != 2 {
		t.Fatalf("check runs after A and B = %d, want 2", len(runs))
	}
	// Neither decision may re-post: same policy hash means the later
	// settlement on the head is not a rollback.
	respA2, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyA, idA, 1))
	if apiErr != nil {
		t.Fatalf("second settle A: %v", apiErr)
	}
	if respA2.CheckRunID != respA.CheckRunID || respA2.Conclusion != "failure" {
		t.Errorf("second settle A = %+v, want existing settlement %+v", respA2, respA)
	}
	respB2, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyB, idB, 2))
	if apiErr != nil {
		t.Fatalf("second settle B: %v", apiErr)
	}
	if respB2.CheckRunID != respB.CheckRunID || respB2.Conclusion != "success" {
		t.Errorf("second settle B = %+v, want existing settlement %+v", respB2, respB)
	}
	if runs := env.runs(env.head, true); len(runs) != 2 {
		t.Errorf("check runs after repeated settles = %d, want 2", len(runs))
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != 2 {
		t.Errorf("signer.settled events = %d, want 2", got)
	}
}

func TestS_181_FailClosedSettleIsIdempotentForCurrentFacts(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))
	action := engine.ReleaseAction{
		Action: "release", Org: k.Org, Repo: k.Repo, PR: 1,
		Head: k.Head, Base: k.Base, BaseRef: k.BaseRef, Decision: id, PolicyHash: k.PolicyHash,
		Nonce: "nonce-1", Expires: time.Now().Add(time.Hour).Unix(),
	}
	env.seedRelease(id, facts.ReleaseRecord{
		Action:     action,
		Assertions: []json.RawMessage{json.RawMessage(`{"opaque":true}`)},
	})
	req := settleReq(k, id, 1)
	beforeEvents := s57EventCount(t, env, facts.TypeSignerSettled)
	for i := 0; i < 2; i++ {
		_, err := env.httpClient.Settle(context.Background(), req)
		apiErr := asAPIError(t, err)
		if apiErr.Code != "recompute_error" {
			t.Fatalf("settle %d error = %v, want recompute_error", i+1, apiErr)
		}
	}
	if runs := env.runs(env.head, true); len(runs) != 1 {
		t.Errorf("check runs = %d, want 1 failure run (no duplicate error post)", len(runs))
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != beforeEvents+1 {
		t.Errorf("signer.settled events = %d, want %d", got, beforeEvents+1)
	}
}

type failOnceVerifier struct {
	fail atomic.Bool
}

func (v *failOnceVerifier) VerifyReleases(ctx context.Context, tx pgx.Tx, org, decisionID string, records []facts.ReleaseRecord) ([]engine.Release, error) {
	if v.fail.CompareAndSwap(true, false) {
		return nil, errors.New("injected verification failure")
	}
	return WebAuthnVerifier{}.VerifyReleases(ctx, tx, org, decisionID, records)
}

// TestS_181_UnrecordedPostRepostsOnNextSettle covers N2: if a fail-closed
// settle posts a failure check run but recording signer.settled also fails,
// the next settle must not trust the older matching success settlement and
// leave GitHub showing failure; it re-posts success and records it.
func TestS_181_UnrecordedPostRepostsOnNextSettle(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))
	req := settleReq(k, id, 1)
	ctx := context.Background()

	first, apiErr := env.httpClient.Settle(ctx, req)
	if apiErr != nil {
		t.Fatalf("first settle: %v", apiErr)
	}
	if first.Conclusion != "success" {
		t.Fatalf("first settle conclusion = %q, want success", first.Conclusion)
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != 1 {
		t.Fatalf("signer.settled events = %d, want 1", got)
	}
	if runs := env.runs(env.head, true); len(runs) != 1 || runs[0].GetConclusion() != "success" {
		t.Fatalf("check runs = %d, want 1 success", len(runs))
	}

	// A one-off verification failure triggers the fail-closed failure post.
	v := &failOnceVerifier{}
	v.fail.Store(true)
	env.service.verifier = v
	if _, err := env.adminPool.Exec(ctx, `REVOKE INSERT ON TABLE public.events FROM mc_signer`); err != nil {
		t.Fatalf("revoke signer insert: %v", err)
	}
	t.Cleanup(func() {
		_, _ = env.adminPool.Exec(context.Background(), `GRANT SELECT, INSERT ON TABLE public.events TO mc_signer`)
	})
	if _, err := env.httpClient.Settle(ctx, req); err == nil {
		t.Fatal("fail-closed settle succeeded, want recompute_error")
	} else if apiErr := asAPIError(t, err); apiErr.Code != "recompute_error" {
		t.Fatalf("fail-closed settle error = %v, want recompute_error", apiErr)
	}
	runs := env.runs(env.head, true)
	if len(runs) != 2 || env.latestRun(env.head).GetConclusion() != "failure" {
		t.Fatalf("check runs after unrecorded failure post = %d (latest %v), want 2 with latest failure", len(runs), env.latestRun(env.head).GetConclusion())
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != 1 {
		t.Fatalf("signer.settled events after failed append = %d, want 1 (failure post was not recorded)", got)
	}

	if _, err := env.adminPool.Exec(ctx, `GRANT SELECT, INSERT ON TABLE public.events TO mc_signer`); err != nil {
		t.Fatalf("restore signer insert: %v", err)
	}
	third, apiErr := env.httpClient.Settle(ctx, req)
	if apiErr != nil {
		t.Fatalf("settle after recording restored: %v", apiErr)
	}
	if third.Conclusion != "success" {
		t.Fatalf("settle after recording restored conclusion = %q, want success", third.Conclusion)
	}
	runs = env.runs(env.head, true)
	if len(runs) != 3 || env.latestRun(env.head).GetConclusion() != "success" {
		t.Fatalf("check runs after re-post = %d (latest %v), want 3 with latest success", len(runs), env.latestRun(env.head).GetConclusion())
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != 2 {
		t.Fatalf("signer.settled events after re-post = %d, want 2", got)
	}

	// Once the post is recorded again, the idempotency guard resumes.
	fourth, apiErr := env.httpClient.Settle(ctx, req)
	if apiErr != nil {
		t.Fatalf("follow-up settle: %v", apiErr)
	}
	if fourth.CheckRunID != third.CheckRunID {
		t.Errorf("follow-up settle check_run_id = %d, want %d", fourth.CheckRunID, third.CheckRunID)
	}
	if runs := env.runs(env.head, true); len(runs) != 3 {
		t.Errorf("check runs after idempotent follow-up = %d, want 3", len(runs))
	}
	if got := s57EventCount(t, env, facts.TypeSignerSettled); got != 2 {
		t.Errorf("signer.settled events after idempotent follow-up = %d, want 2", got)
	}
}
