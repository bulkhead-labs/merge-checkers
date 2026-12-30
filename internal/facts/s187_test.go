package facts_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func TestS1879_OldEventsReplayAndVerifyButNeverPass(t *testing.T) {
	db := pgtest.NewDB(t)
	appPool := db.PoolAs(t, store.RoleApp)
	adminPool := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	p := testPolicy()
	ph := engine.HashPolicy(p)
	oldKey := engine.Key{Org: org, Repo: repo, Head: head, Base: base, PolicyHash: ph}
	oldID := engine.DecisionID(oldKey)
	if len(oldID) != 64 {
		t.Fatalf("old decision id malformed: %q", oldID)
	}
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	at := time.Now().UTC().Truncate(time.Microsecond)
	action := engine.ReleaseAction{
		Action: "release", Org: org, Repo: repo, PR: 1, Head: head, Base: base,
		Decision: oldID, PolicyHash: ph, Nonce: nonce, Expires: at.Add(time.Hour).Unix(),
	}
	reqID := "rrq_" + strings.Repeat("a", 32)

	// Pre-#187 payloads omit base_ref entirely: exact old field sets and keys.
	oldSnap := map[string]any{
		"repo": repo, "pr": 1, "head": head, "base": base,
		"entries": []any{}, "links": []any{},
		"complete": true, "initiators": []any{101}, "initiators_complete": true,
	}
	oldInput := map[string]any{
		"repo": repo, "pr": 1, "head": head, "base": base,
		"input_hash": strings.Repeat("a", 64), "complete": true, "readable": true, "reasons": []any{},
	}
	oldOpened := map[string]any{
		"decision_id": oldID,
		"key": map[string]any{
			"org": org, "repo": repo, "head": head, "base": base, "policy_hash": ph,
		},
		"pr": 1, "class": "ordinary", "snapshot_seq": 2,
		"input_hash": strings.Repeat("a", 64), "checks": []any{"review"},
	}

	tx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	log := events.NewLog()
	evs, err := log.Append(ctx, tx, org,
		policyDraft(p),
		events.Draft{Type: facts.TypePRSnapshot, Actor: "ingest", Subject: "app#1", Payload: oldSnap},
		events.Draft{Type: facts.TypePRInput, Actor: "ingest", Subject: "app#1", Payload: oldInput},
		events.Draft{Type: facts.TypeDecisionOpened, Actor: "app", Subject: oldID, Payload: oldOpened},
		events.Draft{Type: facts.TypeReleaseRequested, Actor: "app", Subject: reqID, Payload: map[string]any{
			"release_request_id": reqID,
			"action": map[string]any{
				"action": "release", "org": org, "repo": repo, "pr": 1,
				"head": head, "base": base, "decision": oldID,
				"policy_hash": ph, "nonce": nonce, "expires": action.Expires,
			},
		}, At: at},
		events.Draft{Type: facts.TypeReleaseRecorded, Actor: "app", Subject: oldID, Payload: facts.ReleaseRecorded{Action: action, Assertions: []json.RawMessage{}}, At: at},
	)
	if err != nil {
		t.Fatalf("append old events: %v", err)
	}
	// Replay old events through the shared projectors verifies and rebuilds.
	if err := events.Replay(ctx, tx, org, append(flow.Projectors(), release.Projectors()...)...); err != nil {
		t.Fatalf("replay old events: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	rtx, err := appPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rtx.Rollback(context.Background())
	snap, err := facts.LatestSnapshot(ctx, rtx, org, repo, 1)
	if err != nil {
		t.Fatalf("load old snapshot: %v", err)
	}
	if snap.BaseRef != "" {
		t.Errorf("old snapshot base_ref = %q, want empty legacy", snap.BaseRef)
	}
	in, err := facts.LatestInput(ctx, rtx, org, repo, 1)
	if err != nil {
		t.Fatalf("load old input: %v", err)
	}
	if in.BaseRef != "" {
		t.Errorf("old input base_ref = %q, want empty legacy", in.BaseRef)
	}
	opened, err := facts.DecisionOpenedAt(ctx, rtx, org, 4, oldID)
	if err != nil {
		t.Fatalf("load old decision.opened: %v", err)
	}
	if opened.Key.BaseRef != "" || engine.DecisionID(opened.Key) != oldID {
		t.Errorf("old decision key = %+v id=%s", opened.Key, engine.DecisionID(opened.Key))
	}
	// Old decisions never pass.
	subj := facts.NewSubject(oldKey, 1, engine.ClassOrdinary, snap, []engine.Deny{})
	v := engine.Verdict{Check: "review", Decision: oldID, Kind: engine.VerdictPass, At: 1, Run: "run"}
	d := engine.Decide(p, []engine.Verdict{v}, nil, subj)
	if d.Valid || d.Passes() {
		t.Fatalf("old decision valid=%v passes=%v, want invalid non-passing", d.Valid, d.Passes())
	}
	// Old release action round-trips and validates (digest/omitempty preserved).
	raw, err := json.Marshal(action)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "base_ref") {
		t.Errorf("legacy release action JSON mentions base_ref: %s", raw)
	}
	last := evs[len(evs)-1]
	if last.Type != facts.TypeReleaseRecorded {
		t.Fatalf("last appended event type = %q", last.Type)
	}
	if _, err := facts.DecodeReleaseRecorded(last.Body); err != nil {
		t.Fatalf("decode legacy release.recorded: %v", err)
	}
	// The legacy release request projected with empty base_ref.
	var baseRef string
	if err := adminPool.QueryRow(ctx, `SELECT base_ref FROM public.release_requests WHERE org_id=$1 AND release_request_id=$2`, org, reqID).Scan(&baseRef); err != nil {
		t.Fatalf("projected legacy release request: %v", err)
	}
	if baseRef != "" {
		t.Errorf("projected legacy release request base_ref = %q, want empty", baseRef)
	}
}
