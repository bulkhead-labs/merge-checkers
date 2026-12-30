package flow_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func payloadReasonsContain(payload map[string]any, want string) bool {
	raw, ok := payload["reasons"].([]any)
	if !ok {
		return false
	}
	for _, r := range raw {
		if s, _ := r.(string); s == want {
			return true
		}
	}
	return false
}

func snapshotEventsForPR(evs []eventRow, pr int) []eventRow {
	var out []eventRow
	for _, ev := range evs {
		if ev.Type != facts.TypePRSnapshot {
			continue
		}
		if n, ok := ev.Payload["pr"].(float64); ok && int(n) == pr {
			out = append(out, ev)
		}
	}
	return out
}

func inputEventForPR(evs []eventRow, pr int) *eventRow {
	var out *eventRow
	for i := range evs {
		if evs[i].Type == facts.TypePRInput && evs[i].Subject == "app#"+itoa64(int64(pr)) {
			out = &evs[i]
		}
	}
	return out
}

func decisionOpenedForPR(evs []eventRow, pr int) []eventRow {
	var out []eventRow
	for _, ev := range evs {
		if ev.Type != facts.TypeDecisionOpened {
			continue
		}
		if n, ok := ev.Payload["pr"].(float64); ok && int(n) == pr {
			out = append(out, ev)
		}
	}
	return out
}

func decisionRecordedFor(evs []eventRow, decisionID string) *eventRow {
	for i := range evs {
		if evs[i].Type == facts.TypeDecisionRecorded && evs[i].Subject == decisionID {
			return &evs[i]
		}
	}
	return nil
}

func signerSettledFor(evs []eventRow, decisionID string) *eventRow {
	for i := range evs {
		if evs[i].Type == facts.TypeSignerSettled && evs[i].Subject == decisionID {
			return &evs[i]
		}
	}
	return nil
}

func compareDecisionRecordedWithoutID(a, b map[string]any) bool {
	ac := make(map[string]any, len(a))
	bc := make(map[string]any, len(b))
	for k, v := range a {
		if k != "decision_id" {
			ac[k] = v
		}
	}
	for k, v := range b {
		if k != "decision_id" {
			bc[k] = v
		}
	}
	return reflect.DeepEqual(ac, bc)
}

func TestS_49_3_OrdinaryDecisionRecordedSameEitherFlag(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, maxCommits: 1})

	pr1, _, _ := e.createPR(map[string]any{"docs/one.md": "one\n"}, "one commit")
	evs := e.waitEvents("first decision recorded", func(evs []eventRow) bool {
		if len(decisionOpenedForPR(evs, pr1)) < 1 {
			return false
		}
		id := decisionOpenedForPR(evs, pr1)[0].Subject
		return decisionRecordedFor(evs, id) != nil && signerSettledFor(evs, id) != nil
	})
	opened1 := decisionOpenedForPR(evs, pr1)[0]
	id1 := opened1.Subject
	rec1 := decisionRecordedFor(evs, id1)
	if rec1 == nil {
		t.Fatal("missing decision.recorded for first PR")
	}
	if rec1.Payload["outcome"] != "approved" || rec1.Payload["passes"] != true {
		t.Fatalf("first decision.recorded = %v, want approved/passes", rec1.Payload)
	}
	snaps1 := snapshotEventsForPR(evs, pr1)
	if len(snaps1) == 0 || snaps1[len(snaps1)-1].Payload["initiators_complete"] != true {
		t.Fatalf("first PR snapshot = %v, want initiators_complete=true", snaps1)
	}

	// Second PR is past the one-commit cap, so its snapshot is incomplete.
	e.fake.Push(t, "alice", "acme", "app", "many-commits", map[string]any{"docs/two.md": "two\n"}, "first")
	e.fake.Push(t, "alice", "acme", "app", "many-commits", map[string]any{"docs/three.md": "three\n"}, "second")
	pr2 := e.fake.CreatePR(t, "alice", "acme", "app", "two commits", "", "many-commits", "main")
	evs = e.waitEvents("second decision recorded", func(evs []eventRow) bool {
		opened := decisionOpenedForPR(evs, pr2)
		if len(opened) < 1 {
			return false
		}
		id := opened[len(opened)-1].Subject
		return decisionRecordedFor(evs, id) != nil && signerSettledFor(evs, id) != nil &&
			len(snapshotEventsForPR(evs, pr2)) > 0
	})
	opened2 := decisionOpenedForPR(evs, pr2)
	id2 := opened2[len(opened2)-1].Subject
	rec2 := decisionRecordedFor(evs, id2)
	if rec2 == nil {
		t.Fatal("missing decision.recorded for second PR")
	}
	if rec2.Payload["outcome"] != "approved" || rec2.Payload["passes"] != true {
		t.Fatalf("second decision.recorded = %v, want approved/passes", rec2.Payload)
	}
	snaps2 := snapshotEventsForPR(evs, pr2)
	if len(snaps2) == 0 || snaps2[len(snaps2)-1].Payload["initiators_complete"] != false {
		t.Fatalf("second PR snapshot = %v, want initiators_complete=false", snaps2)
	}
	if !compareDecisionRecordedWithoutID(rec1.Payload, rec2.Payload) {
		t.Errorf("decision.recorded differs with initiators_complete:\ncomplete:   %v\nincomplete: %v", rec1.Payload, rec2.Payload)
	}
	settled2 := signerSettledFor(evs, id2)
	if settled2 == nil || settled2.Payload["conclusion"] != "success" || settled2.Payload["passes"] != true {
		t.Errorf("second signer.settled = %v, want success/passes=true", settled2)
	}
}

func TestS_49_3_NewPushPastInitiatorCap(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, maxCommits: 1})
	pr, headA, branch := e.createPR(map[string]any{"docs/a.md": "a\n"}, "first head")
	evs := e.waitEvents("head A settled", func(evs []eventRow) bool {
		opened := decisionOpenedForPR(evs, pr)
		if len(opened) < 1 {
			return false
		}
		id := opened[0].Subject
		return len(snapshotEventsForPR(evs, pr)) >= 1 &&
			decisionRecordedFor(evs, id) != nil && signerSettledFor(evs, id) != nil
	})
	idA := decisionOpenedForPR(evs, pr)[0].Subject
	snaps := snapshotEventsForPR(evs, pr)
	if snaps[len(snaps)-1].Payload["initiators_complete"] != true {
		t.Fatalf("head A snapshot initiators_complete = %v, want true", snaps[len(snaps)-1].Payload["initiators_complete"])
	}
	if snaps[len(snaps)-1].Payload["head"] != headA {
		t.Errorf("head A snapshot head = %v, want %s", snaps[len(snaps)-1].Payload["head"], headA)
	}
	inA := inputEventForPR(evs, pr)
	if inA == nil {
		t.Fatal("missing pr.input for head A")
	}
	if payloadReasonsContain(inA.Payload, facts.ReasonInitiatorsTruncated) {
		t.Errorf("head A pr.input reasons = %v, want no initiators_truncated", inA.Payload["reasons"])
	}

	// Push past the one-commit cap: same PR, new head, flag false.
	headB := e.fake.Push(t, "alice", "acme", "app", branch, map[string]any{"docs/b.md": "b\n"}, "second push")
	evs = e.waitEvents("head B settled", func(evs []eventRow) bool {
		opened := decisionOpenedForPR(evs, pr)
		if len(opened) < 2 || len(snapshotEventsForPR(evs, pr)) < 2 {
			return false
		}
		var idB string
		for _, ev := range opened {
			if ev.Subject != idA {
				idB = ev.Subject
			}
		}
		return idB != "" && decisionRecordedFor(evs, idB) != nil && signerSettledFor(evs, idB) != nil
	})
	opened := decisionOpenedForPR(evs, pr)
	var idB string
	for _, ev := range opened {
		if ev.Subject != idA {
			idB = ev.Subject
		}
	}
	if idB == "" {
		t.Fatal("new push did not create a new decision id")
	}
	if idB == idA {
		t.Fatalf("new push reused decision id %s", idA)
	}
	snaps = snapshotEventsForPR(evs, pr)
	lastSnap := snaps[len(snaps)-1]
	if lastSnap.Payload["initiators_complete"] != false {
		t.Fatalf("head B snapshot initiators_complete = %v, want false", lastSnap.Payload["initiators_complete"])
	}
	if lastSnap.Payload["head"] != headB {
		t.Errorf("head B snapshot head = %v, want %s", lastSnap.Payload["head"], headB)
	}
	inB := inputEventForPR(evs, pr)
	if inB == nil || !payloadReasonsContain(inB.Payload, facts.ReasonInitiatorsTruncated) {
		t.Errorf("head B pr.input = %v, want initiators_truncated reason", inB)
	}
	recB := decisionRecordedFor(evs, idB)
	if recB == nil || recB.Payload["outcome"] != "approved" || recB.Payload["passes"] != true {
		t.Errorf("head B decision.recorded = %v, want approved/passes=true", recB)
	}

	// The loaded snapshot feeds facts.NewSubject with the incomplete flag.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := e.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	snap, err := facts.LatestSnapshot(ctx, tx, e.org, e.repo, int64(pr))
	if err != nil {
		t.Fatalf("LatestSnapshot: %v", err)
	}
	if snap.Head != headB || snap.InitiatorsComplete {
		t.Errorf("latest snapshot head=%s initiators_complete=%v, want %s and false", snap.Head, snap.InitiatorsComplete, headB)
	}
	policy, policyHash, err := facts.LatestPolicy(ctx, tx, e.org)
	if err != nil {
		t.Fatalf("LatestPolicy: %v", err)
	}
	keyB := engine.Key{Org: e.org, Repo: e.repo, Head: headB, Base: e.baseSHA, BaseRef: "main", PolicyHash: policyHash}
	if keyB.PolicyHash != engine.HashPolicy(policy) || engine.DecisionID(keyB) != idB {
		t.Errorf("decision key for head B does not match decision.opened subject")
	}
	subj := facts.NewSubject(keyB, int64(pr), engine.ClassOrdinary, snap, []engine.Deny{})
	if subj.InitiatorsComplete {
		t.Error("subject built from head B snapshot has InitiatorsComplete=true, want false")
	}
}
