package signer

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/storetest"
)

func asAPIError(t *testing.T, err error) *APIError {
	t.Helper()
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error %v is not *APIError", err)
	}
	return apiErr
}

func TestS_14_3_BadRequestsNeverPost(t *testing.T) {
	env := newTestEnv(t, nil)
	key := engine.Key{Org: "acme", Repo: "app", Head: env.head, Base: env.base, BaseRef: "main", PolicyHash: strings.Repeat("a", 64)}
	id := engine.DecisionID(key)
	valid, _ := json.Marshal(SettleRequest{Org: key.Org, Repo: key.Repo, PR: 1, Head: key.Head, Base: key.Base, BaseRef: key.BaseRef, PolicyHash: key.PolicyHash, DecisionID: id})
	unknown := []byte(strings.TrimSuffix(string(valid), "}") + `,"conclusion":"success"}`)
	badID := map[string]any{"org": key.Org, "repo": key.Repo, "pr": 1, "head": key.Head, "base": key.Base, "base_ref": "main", "policy_hash": key.PolicyHash, "decision_id": strings.Repeat("0", 64)}
	badIDBody, _ := json.Marshal(badID)

	cases := []struct {
		name string
		ct   string
		body []byte
		want int
	}{
		{"unknown field", "application/json", unknown, 400},
		{"malformed JSON", "application/json", []byte(`{"org":`), 400},
		{"oversized body", "application/json", append([]byte(`{"x":"`), append([]byte(strings.Repeat("a", 70*1024)), []byte(`"}`)...)...), 413},
		{"decision id mismatch", "application/json", badIDBody, 400},
		{"wrong content type", "text/plain", valid, 415},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, data := env.postRaw("/internal/v1/settle", tc.ct, tc.body)
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, data, tc.want)
			}
			if !strings.Contains(resp.Header.Get("Content-Type"), "application/problem+json") {
				t.Errorf("content type = %q", resp.Header.Get("Content-Type"))
			}
			var pb struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(data, &pb); err != nil || pb.Code != "invalid_request" {
				t.Errorf("problem = %s (err %v), want invalid_request", data, err)
			}
		})
	}
	if runs := env.runs(env.head, true); len(runs) != 0 {
		t.Errorf("bad requests posted %d check runs", len(runs))
	}
}

func TestS_14_3_MovedBaseReplayRefused(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	base1 := env.base
	k1, id1 := decisionFor(p, "app", 1, env.head, base1)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, base1))
	env.seedVerdicts(id1, makeVerdict(id1, "review", engine.VerdictPass, 100))
	if _, apiErr := env.httpClient.Settle(context.Background(), settleReq(k1, id1, 1)); apiErr != nil {
		t.Fatalf("first settle: %v", apiErr)
	}

	// Base moves to B2 and the new decision is held.
	base2 := env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "second base\n"}, "move base")
	if base2 == base1 {
		t.Fatal("base did not move")
	}
	k2, id2 := decisionFor(p, "app", 1, env.head, base2)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, base2))
	env.seedVerdicts(id2, makeVerdict(id2, "review", engine.VerdictDeny, 100))
	resp2, err2 := env.httpClient.Settle(context.Background(), settleReq(k2, id2, 1))
	if err2 != nil || resp2.Conclusion != "failure" {
		t.Fatalf("B2 settle = %+v, %v; want failure", resp2, err2)
	}
	if env.latestRun(env.head).GetConclusion() != "failure" {
		t.Fatal("latest check is not failure after B2 settle")
	}
	before := len(env.runs(env.head, true))

	// Replaying the B1 settle must be stale and post nothing.
	_, err := env.httpClient.Settle(context.Background(), settleReq(k1, id1, 1))
	apiErr := asAPIError(t, err)
	if apiErr.Status != 409 || apiErr.Code != "stale" {
		t.Errorf("replay error = %d %s, want 409 stale", apiErr.Status, apiErr.Code)
	}
	afterRuns := env.runs(env.head, true)
	if len(afterRuns) != before {
		t.Errorf("stale replay posted a check run: %d -> %d", before, len(afterRuns))
	}
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" {
		t.Errorf("latest check after replay = %q, want failure", latest.GetConclusion())
	}
}

func TestS_14_3_StalePolicyHashRefused(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	other := p
	other.Checks = []engine.Check{{ID: "other", Mode: engine.ModeRequired}}
	k, id := decisionFor(other, "app", 1, env.head, env.base)
	_, err := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	apiErr := asAPIError(t, err)
	if apiErr.Status != 409 || apiErr.Code != "stale" {
		t.Errorf("error = %d %s, want 409 stale", apiErr.Status, apiErr.Code)
	}
	if runs := env.runs(env.head, true); len(runs) != 0 {
		t.Errorf("stale policy settle posted %d check runs", len(runs))
	}
}

func TestS_14_3_PolicyPayloadHashMismatchFailsClosed(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	other := p
	other.Checks = []engine.Check{{ID: "other", Mode: engine.ModeRequired}}
	wrongSubject := engine.HashPolicy(other)
	if wrongSubject == engine.HashPolicy(p) {
		t.Fatal("policy hashes unexpectedly equal")
	}
	// Append a policy.version whose payload hashes to a different subject.
	env.appendDrafts(events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "ingest",
		Subject: wrongSubject,
		Payload: facts.PolicyVersion{Policy: p},
	})
	k := engine.Key{Org: "acme", Repo: "app", Head: env.head, Base: env.base, BaseRef: "main", PolicyHash: wrongSubject}
	id := engine.DecisionID(k)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))

	_, err := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	apiErr := asAPIError(t, err)
	if apiErr.Code != "recompute_error" {
		t.Errorf("error = %d %s, want recompute_error", apiErr.Status, apiErr.Code)
	}
	env.assertNoSuccessEver(env.head)
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" || !titleMatches(latest.GetOutput().GetTitle(), "Error") {
		t.Errorf("latest check = %q/%q, want failure/Error", latest.GetConclusion(), latest.GetOutput().GetTitle())
	}
}

func TestS_14_3_VerdictForAnotherDecisionCannotPass(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	otherID := strings.Repeat("a", 64)
	env.seedVerdicts(id, makeVerdict(otherID, "review", engine.VerdictPass, 100))

	resp, err := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	if err != nil {
		t.Fatalf("settle returned transport error: %v", err)
	}
	if resp.Conclusion == "success" {
		t.Fatalf("settle with a foreign verdict returned success: %+v", resp)
	}
	env.assertNoSuccessEver(env.head)
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" || !titleMatches(latest.GetOutput().GetTitle(), "Error") {
		t.Errorf("latest check = %q/%q, want failure/Error", latest.GetConclusion(), latest.GetOutput().GetTitle())
	}
}

func TestS_14_3_UnexpectedWriterFailsClosed(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	ph := engine.HashPolicy(p)
	// The database refuses a policy.version written by mc_signer, so forge the
	// row as the owner with triggers disabled to keep the signer's loader check
	// covered.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := storetest.AppendForged(ctx, env.adminPool, env.org, facts.WriterSigner, events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "ingest",
		Subject: ph,
		Payload: facts.PolicyVersion{Policy: p},
	}); err != nil {
		t.Fatalf("forge signer policy: %v", err)
	}
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))

	_, err := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	if err == nil {
		t.Fatal("settle succeeded with a signer-written policy")
	}
	env.assertNoSuccessEver(env.head)
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" {
		t.Errorf("latest check = %q, want failure", latest.GetConclusion())
	}
}

func TestS_14_3_TamperedEventRowFailsHashCheck(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictPass, 100))

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// The superuser drops the guards and tampers a stored row.
	if _, err := env.adminPool.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
	var seq int64
	var body []byte
	if err := env.adminPool.QueryRow(ctx, `
		SELECT seq, body FROM public.events
		WHERE org_id = $1 AND type = 'verdict.recorded'
		ORDER BY seq DESC LIMIT 1`, env.org).Scan(&seq, &body); err != nil {
		t.Fatalf("read verdict row: %v", err)
	}
	tampered := append([]byte(nil), body...)
	tampered[0] = '['
	if string(tampered) == string(body) {
		t.Fatal("tamper did not change body")
	}
	if _, err := env.adminPool.Exec(ctx, `UPDATE public.events SET body = $1 WHERE org_id = $2 AND seq = $3`, tampered, env.org, seq); err != nil {
		t.Fatalf("tamper row: %v", err)
	}

	_, err := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	apiErr := asAPIError(t, err)
	if apiErr.Code != "recompute_error" {
		t.Errorf("error code = %s, want recompute_error", apiErr.Code)
	}
	env.assertNoSuccessEver(env.head)
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" || !titleMatches(latest.GetOutput().GetTitle(), "Error") {
		t.Errorf("latest check = %q/%q, want failure/Error", latest.GetConclusion(), latest.GetOutput().GetTitle())
	}
}

func TestS_14_3_ReleaseSignaturesInEventCannotPass(t *testing.T) {
	env := newTestEnv(t, nil)
	p := basePolicy()
	env.seedPolicy(p)
	env.appendDrafts(events.Draft{
		Type:    facts.TypeGateRPConfigured,
		Actor:   "init",
		Subject: "gate.example.com",
		Payload: facts.GateRPConfigured{RPID: "gate.example.com", Origin: "https://gate.example.com"},
	})
	k, id := decisionFor(p, "app", 1, env.head, env.base)
	env.seedSnapshot(defaultSnapshot("app", 1, env.head, env.base))
	env.seedVerdicts(id, makeVerdict(id, "review", engine.VerdictDeny, 100))
	action := engine.ReleaseAction{
		Action: "release", Org: k.Org, Repo: k.Repo, PR: 1,
		Head: k.Head, Base: k.Base, BaseRef: k.BaseRef, Decision: id, PolicyHash: k.PolicyHash,
		Nonce: "nonce-1", Expires: 1000,
	}
	assertion := json.RawMessage(`{"signature":"fake","person":"alice","credential":"cred","digest":"0000000000000000000000000000000000000000000000000000000000000000","user_verified":true,"backup_eligible":false,"aaguid":"test","usable_after":0,"signed_at":200}`)
	env.seedRelease(id, facts.ReleaseRecord{Action: action, Assertions: []json.RawMessage{assertion}})

	_, err := env.httpClient.Settle(context.Background(), settleReq(k, id, 1))
	apiErr := asAPIError(t, err)
	if apiErr.Code != "recompute_error" {
		t.Fatalf("settle error = %v, want recompute_error", apiErr)
	}
	env.assertNoSuccessEver(env.head)
	if latest := env.latestRun(env.head); latest.GetConclusion() != "failure" || !titleMatches(latest.GetOutput().GetTitle(), "Error") {
		t.Errorf("latest check = %q/%q, want failure/Error", latest.GetConclusion(), latest.GetOutput().GetTitle())
	}
}
