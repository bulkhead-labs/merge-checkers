package signer

import (
	"context"
	"encoding/json"
	"testing"
	"time"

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
	p := basePolicy()
	env.seedPolicy(p)
	// Decision A: same head, base env.base, held (failure).
	keyA, idA := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(idA, makeVerdict(idA, "review", engine.VerdictDeny, 100))
	respA, apiErr := env.httpClient.Settle(context.Background(), settleReq(keyA, idA, 1))
	if apiErr != nil {
		t.Fatalf("settle A: %v", apiErr)
	}
	if respA.Conclusion != "failure" {
		t.Fatalf("settle A conclusion = %q, want failure", respA.Conclusion)
	}
	// Decision B: same head, other base, approved (success) on the same head SHA.
	baseB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	keyB, idB := decisionFor(p, "app", 2, env.head, baseB)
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
	// A is settled again. A's own latest settlement matches, but B settled the
	// same head after it, so the signer must post A's failure again instead of
	// leaving GitHub showing B's success.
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

func TestS_181_FailClosedSettleIsIdempotentForCurrentFacts(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))
	action := engine.ReleaseAction{
		Action: "release", Org: k.Org, Repo: k.Repo, PR: 1,
		Head: k.Head, Base: k.Base, Decision: id, PolicyHash: k.PolicyHash,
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
