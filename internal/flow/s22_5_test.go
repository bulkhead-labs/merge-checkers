package flow_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/signer"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func structFieldTags(t reflect.Type) []string {
	var out []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		out = append(out, f.Tag.Get("json"))
	}
	return out
}

func decisionForTest(t *testing.T, e *flowEnv, decisionID string) (signer.SettleRequest, engine.Key) {
	t.Helper()
	var org, repo, head, base, baseRef, policyHash string
	var pr int64
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT org_id, repo, pr, head_sha, base_sha, base_ref, policy_hash
		FROM public.decisions WHERE org_id='acme' AND decision_id=$1`, decisionID).
		Scan(&org, &repo, &pr, &head, &base, &baseRef, &policyHash); err != nil {
		t.Fatalf("load decision row: %v", err)
	}
	key := engine.Key{Org: org, Repo: repo, Head: head, Base: base, BaseRef: "main", PolicyHash: policyHash}
	req := signer.SettleRequest{
		Org: org, Repo: repo, PR: pr, Head: head, Base: base, BaseRef: "main",
		PolicyHash: policyHash, DecisionID: decisionID,
	}
	return req, key
}

func TestS_22_5_SettleIdentifiersOnly(t *testing.T) {
	wantTags := []string{"org", "repo", "pr", "head", "base", "base_ref", "policy_hash", "decision_id"}
	if got := structFieldTags(reflect.TypeOf(flow.SettleTarget{})); !reflect.DeepEqual(got, wantTags) {
		t.Errorf("SettleTarget fields = %v, want exactly %v", got, wantTags)
	}
	if got := structFieldTags(reflect.TypeOf(signer.SettleRequest{})); !reflect.DeepEqual(got, wantTags) {
		t.Errorf("SettleRequest fields = %v, want exactly %v", got, wantTags)
	}
	wantArgs := []string{"org", "repo", "pr", "head", "base", "base_ref", "policy_hash", "decision_id", "passes", "trigger,omitempty"}
	if got := structFieldTags(reflect.TypeOf(flow.SettleArgs{})); !reflect.DeepEqual(got, wantArgs) {
		t.Errorf("SettleArgs fields = %v, want exactly %v", got, wantArgs)
	}

	// Tampering with the app's decision row and forging decision.recorded
	// cannot make the signer post a pass: it recomputes from the log.
	e := newEnv(t, flowOptions{startQueues: true})
	_, head, _ := e.createPR(map[string]any{".github/workflows/ci.yml": "name: x\n"}, "tamper")
	evs := e.waitEvents("held settlement", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	decisionID := findEvent(evs, facts.TypeDecisionOpened).Subject
	req, _ := decisionForTest(t, e, decisionID)
	ownerPool := e.db.PoolAs(t, store.RoleOwner)
	ctx := context.Background()
	if _, err := ownerPool.Exec(ctx, `
		UPDATE public.decisions SET outcome='approved', complete=true, valid=true
		WHERE org_id='acme' AND decision_id=$1`, decisionID); err != nil {
		t.Fatalf("tamper decision row: %v", err)
	}
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, e.org, events.Draft{
		Type: facts.TypeDecisionRecorded, Actor: "app", Subject: decisionID,
		Payload: facts.DecisionRecorded{
			DecisionID: decisionID, Class: engine.ClassPrivileged,
			Outcome: engine.OutcomeApproved, Valid: true, Complete: true,
			Passes: true, Reasons: []engine.Reason{{Code: "pass_threshold"}},
		},
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("append forged decision.recorded: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	resp, err := e.signerClient.Settle(ctx, req)
	if err != nil {
		t.Fatalf("signer settle after tamper: %v", err)
	}
	if resp.Conclusion != "failure" {
		t.Errorf("signer conclusion after tamper = %q, want failure", resp.Conclusion)
	}
	for _, run := range e.runs(head, true) {
		if run.GetConclusion() == "success" {
			t.Errorf("success check run after tamper: id=%d", run.GetID())
		}
		if run.GetConclusion() == "neutral" {
			t.Errorf("neutral check run after tamper: id=%d", run.GetID())
		}
	}

	// A mismatched decision_id is refused and posts nothing.
	runsBefore := len(e.runs(head, true))
	bad := req
	bad.DecisionID = strings.Repeat("0", 64)
	if _, err := e.signerClient.Settle(ctx, bad); err == nil {
		t.Fatal("settle accepted mismatched decision_id")
	} else {
		var apiErr *signer.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest {
			t.Errorf("mismatched decision_id error = %v, want 400", err)
		}
	}
	if got := len(e.runs(head, true)); got != runsBefore {
		t.Errorf("check runs after mismatched id = %d, want %d", got, runsBefore)
	}

	// An extra field on the request is refused and posts nothing.
	body, err := json.Marshal(map[string]any{
		"org": req.Org, "repo": req.Repo, "pr": req.PR, "head": req.Head,
		"base": req.Base, "policy_hash": req.PolicyHash, "decision_id": req.DecisionID,
		"outcome": "approved",
	})
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, e.signerURL+"/internal/v1/settle", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpResp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusBadRequest {
		t.Errorf("extra field status = %d, want 400", httpResp.StatusCode)
	}
	if got := len(e.runs(head, true)); got != runsBefore {
		t.Errorf("check runs after extra field = %d, want %d", got, runsBefore)
	}
}

func TestS_22_5_StaleRequestsPostNothing(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	pr, head, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "stale")
	e.waitEvents("pr input", func(evs []eventRow) bool { return hasEvent(evs, facts.TypePRInput) })
	ctx := context.Background()
	if err := e.flowSvc.Open(ctx, flow.DecisionOpenArgs{Org: "acme", Repo: "app", PR: int64(pr)}); err != nil {
		t.Fatalf("Open: %v", err)
	}
	evs := e.events()
	decisionID := findEvent(evs, facts.TypeDecisionOpened).Subject
	req, _ := decisionForTest(t, e, decisionID)

	// New policy version makes the old policy_hash stale.
	newHash := e.appendPolicy(policyWithApprovers("alice", "bob"))
	_, err := e.signerClient.Settle(ctx, req)
	var apiErr *signer.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
		t.Fatalf("stale policy settle error = %v, want 409", err)
	}
	if runs := e.runs(head, true); len(runs) != 0 {
		t.Fatalf("stale policy posted %d check runs", len(runs))
	}

	// A moved head on the latest snapshot makes a request with the new policy
	// hash stale too.
	newHead := strings.Repeat("f", 40)
	snap := facts.PRSnapshot{
		Repo: "app", PR: int64(pr), Head: newHead, Base: e.baseSHA, BaseRef: "main",
		Entries:            []facts.SnapshotEntry{{Status: "added", Path: "docs/a.md"}},
		Links:              []facts.SnapshotLink{},
		Complete:           true,
		Initiators:         []int64{1},
		InitiatorsComplete: true,
	}
	tx, err := e.appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, e.org, events.Draft{
		Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#" + itoa64(int64(pr)), Payload: snap,
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	key := engine.Key{Org: "acme", Repo: "app", Head: head, Base: e.baseSHA, BaseRef: "main", PolicyHash: newHash}
	moved := signer.SettleRequest{
		Org: "acme", Repo: "app", PR: int64(pr), Head: head, Base: e.baseSHA, BaseRef: "main",
		PolicyHash: newHash, DecisionID: engine.DecisionID(key),
	}
	_, err = e.signerClient.Settle(ctx, moved)
	apiErr = nil
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict {
		t.Fatalf("moved head settle error = %v, want 409", err)
	}
	if runs := e.runs(head, true); len(runs) != 0 {
		t.Fatalf("moved head posted %d check runs", len(runs))
	}
}

func itoa64(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestS_22_5_SignerClassFromPolicyAndSnapshot(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	pr, _, _ := e.createPR(map[string]any{"docs/a.md": "a\n"}, "class change")
	evs := e.waitEvents("ordinary settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeDecisionRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	firstID := findEvent(evs, facts.TypeDecisionOpened).Subject
	var firstClass string
	for _, ev := range evs {
		if ev.Type == facts.TypeSignerSettled && ev.Subject == firstID {
			firstClass, _ = ev.Payload["class"].(string)
		}
	}
	if firstClass != string(engine.ClassOrdinary) {
		t.Fatalf("first signer class = %q, want ordinary", firstClass)
	}

	// New policy declares docs/ privileged; re-ingest produces a new decision
	// and the signer derives the class from the new class_paths and snapshot.
	p := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	p.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"docs"}}
	e.appendPolicy(p)
	if err := e.ingestSvc.IngestPR(context.Background(), "acme/app", int64(pr)); err != nil {
		t.Fatalf("re-ingest after policy change: %v", err)
	}
	var secondID, secondClass string
	e.waitUntil("second signed decision with privileged class", func() bool {
		for _, ev := range e.events() {
			if ev.Type == facts.TypeDecisionOpened && ev.Subject != firstID {
				secondID = ev.Subject
			}
			if ev.Type == facts.TypeSignerSettled && secondID != "" && ev.Subject == secondID {
				secondClass, _ = ev.Payload["class"].(string)
				return secondClass == string(engine.ClassPrivileged)
			}
		}
		return false
	})
	if secondClass != string(engine.ClassPrivileged) {
		t.Errorf("second signer class = %q, want privileged", secondClass)
	}
	// The class was also recorded in the app's decision.recorded event.
	found := false
	for _, ev := range e.events() {
		if ev.Type == facts.TypeDecisionRecorded && ev.Subject == secondID && ev.Payload["class"] == "privileged" {
			found = true
		}
	}
	if !found {
		t.Error("second decision.recorded did not carry privileged class")
	}
	_ = time.Second
}
