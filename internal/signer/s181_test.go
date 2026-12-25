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
