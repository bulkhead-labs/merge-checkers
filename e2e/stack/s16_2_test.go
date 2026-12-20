//go:build e2e

package stack

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func decisionKeyTuple(ev apigen.EventRecord) string {
	repo, head, base, policy := openedKey(ev)
	return fmt.Sprintf("%s|%s|%s|%s", repo, head, base, policy)
}

func TestS_16_2_APIEventsMatchGhfakeCheckRuns(t *testing.T) {
	fx := newFixture(t, startM1Stack(t))
	sse := fx.startSSE()

	ciHead := fx.git.push("ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow")
	docsHead := fx.git.push("docs-edit", map[string]string{
		"README.md": "docs edit\n",
	}, "edit docs")
	ciPR := fx.openPR(t, "ci-edit", "workflow change")
	docsPR := fx.openPR(t, "docs-edit", "docs change")
	_ = ciPR
	_ = docsPR

	// Wait for one decision.opened, then disconnect and resume with
	// Last-Event-ID mid-stream.
	sse.Wait(t, "first decision.opened for mid-stream reconnect", 60*time.Second, func(evs []apigen.EventRecord) bool {
		return decisionOpenedForHead(evs, ciHead) != nil || decisionOpenedForHead(evs, docsHead) != nil
	})
	sse.Detach(t)
	if sse.Cursor() <= 0 {
		t.Fatal("cursor is not positive before mid-stream reconnect")
	}
	sse.Resume(t, fx.sf.App.URL, fx.httpClient)
	if !sse.ResumedWithLastEventID() {
		t.Fatal("stream was not resumed with Last-Event-ID")
	}

	evs := sse.Wait(t, "both decisions settled", 90*time.Second, func(evs []apigen.EventRecord) bool {
		return waitHeldSettled(evs, ciHead) &&
			decisionOpenedForHead(evs, docsHead) != nil &&
			waitHeldSettled(evs, docsHead)
	})
	if err := sse.Err(); err != nil {
		t.Fatalf("event stream error: %v", err)
	}

	// The stream is contiguous from seq 1, strictly increasing, with no gaps
	// and no duplicates across the reconnect.
	if len(evs) == 0 {
		t.Fatal("no events collected from GET /v1/events")
	}
	for i, ev := range evs {
		if want := int64(i + 1); ev.Seq != want {
			t.Fatalf("event[%d] seq = %d, want %d (strictly increasing, no gap/duplicate)", i, ev.Seq, want)
		}
	}
	if sse.Cursor() != int64(len(evs)) {
		t.Errorf("cursor = %d, collected %d events", sse.Cursor(), len(evs))
	}

	// Exactly one decision.opened per (repo, head, base, policy_hash).
	openedByID := map[string]apigen.EventRecord{}
	openedCount := map[string]int{}
	for _, ev := range evs {
		if ev.Type != "decision.opened" {
			continue
		}
		tuple := decisionKeyTuple(ev)
		openedCount[tuple]++
		id := ev.Subject
		if id == "" {
			id = payloadString(ev, "decision_id")
		}
		if id == "" {
			t.Fatalf("decision.opened missing decision id: %+v", ev)
		}
		openedByID[id] = ev
	}
	for tuple, n := range openedCount {
		if n != 1 {
			t.Errorf("decision.opened count for key %s = %d, want exactly 1", tuple, n)
		}
	}
	if len(openedByID) != 2 {
		t.Fatalf("decisions opened = %d, want 2", len(openedByID))
	}

	// Decisions recorded from the API stream.
	recordedOutcome := map[string]string{}
	latestDecisionByHead := map[string]string{}
	latestDecisionIDByHead := map[string]string{}
	latestDecisionSeq := map[string]int64{}
	for _, ev := range evs {
		if ev.Type != "decision.recorded" {
			continue
		}
		id := ev.Subject
		if id == "" {
			id = payloadString(ev, "decision_id")
		}
		if _, dup := recordedOutcome[id]; dup {
			t.Errorf("duplicate decision.recorded for %s", id)
		}
		outcome := payloadString(ev, "outcome")
		recordedOutcome[id] = outcome
		open, ok := openedByID[id]
		if !ok {
			t.Errorf("decision.recorded %s has no decision.opened", id)
			continue
		}
		head := openedHead(open)
		if ev.Seq > latestDecisionSeq[head] {
			latestDecisionSeq[head] = ev.Seq
			latestDecisionByHead[head] = outcome
			latestDecisionIDByHead[head] = id
		}
	}

	// Settled decisions from the API stream.
	settledEvents := map[string][]apigen.EventRecord{}
	for _, ev := range evs {
		if ev.Type != "signer.settled" {
			continue
		}
		id := payloadString(ev, "decision_id")
		if id == "" {
			id = ev.Subject
		}
		settledEvents[id] = append(settledEvents[id], ev)
		if got := payloadString(ev, "conclusion"); got == "neutral" {
			t.Errorf("signer.settled %s conclusion = neutral", id)
		}
	}

	// Check runs in ghfake REST for both PR heads.
	runsByHead := map[string][]*github.CheckRun{}
	for _, head := range []string{ciHead, docsHead} {
		all := fx.waitCheckRun(t, head, func(runs []*github.CheckRun) bool {
			return len(runs) > 0
		}, 20*time.Second)
		runsByHead[head] = all
	}
	runExternalIDs := map[string]string{} // decision id -> conclusion
	for head, runs := range runsByHead {
		for _, run := range runs {
			if run.GetConclusion() == "neutral" {
				t.Errorf("merge-checkers run %d for %s has neutral conclusion", run.GetID(), head)
			}
			ext := run.GetExternalID()
			if ext == "" {
				t.Errorf("merge-checkers run %d for %s has empty external_id", run.GetID(), head)
				continue
			}
			if prev, ok := runExternalIDs[ext]; ok && prev != run.GetConclusion() {
				t.Errorf("merge-checkers run for decision %s has contradicting conclusions %q and %q", ext, prev, run.GetConclusion())
			}
			runExternalIDs[ext] = run.GetConclusion()
			if run.GetHeadSHA() != head {
				t.Errorf("merge-checkers run %d head = %q, want %q", run.GetID(), run.GetHeadSHA(), head)
			}
			if run.GetStatus() != "completed" {
				t.Errorf("merge-checkers run %d status = %q, want completed", run.GetID(), run.GetStatus())
			}
		}
	}

	// Every signer.settled maps to a ghfake check run with the same
	// external_id, head SHA and conclusion.
	for id, sets := range settledEvents {
		if len(sets) == 0 {
			continue
		}
		conclusion := payloadString(sets[0], "conclusion")
		for _, set := range sets[1:] {
			if got := payloadString(set, "conclusion"); got != conclusion {
				t.Errorf("signer.settled %s contradicting conclusions %q and %q", id, conclusion, got)
			}
		}
		head := settledHead(sets[0])
		matched := false
		for _, run := range runsByHead[head] {
			if run.GetExternalID() == id && run.GetHeadSHA() == head && run.GetConclusion() == conclusion {
				matched = true
			}
		}
		if !matched {
			t.Errorf("signer.settled %s (head %s, %s) has no matching ghfake check run", id, head, conclusion)
		}
		if got := runExternalIDs[id]; got != conclusion {
			t.Errorf("signer.settled %s conclusion %q != ghfake run conclusion %q", id, conclusion, got)
		}
	}

	// Every merge-checkers run in ghfake maps back to a settled decision.
	for ext, conclusion := range runExternalIDs {
		sets, ok := settledEvents[ext]
		if !ok || len(sets) == 0 {
			t.Errorf("ghfake merge-checkers run external_id %s has no signer.settled", ext)
			continue
		}
		if got := payloadString(sets[0], "conclusion"); got != conclusion {
			t.Errorf("ghfake run %s conclusion %q != signer.settled %q", ext, conclusion, got)
		}
	}

	// Approved maps to success and held maps to failure; never neutral.
	for id, outcome := range recordedOutcome {
		want := expectedConclusion(outcome)
		if want == "unknown" {
			t.Errorf("decision %s has unexpected outcome %q", id, outcome)
			continue
		}
		sets := settledEvents[id]
		if len(sets) == 0 {
			t.Errorf("decision %s outcome %q has no signer.settled", id, outcome)
			continue
		}
		if got := payloadString(sets[0], "conclusion"); got != want {
			t.Errorf("decision %s outcome %q settled %q, want %q", id, outcome, got, want)
		}
		if got := runExternalIDs[id]; got != want {
			t.Errorf("decision %s outcome %q check run %q, want %q", id, outcome, got, want)
		}
	}

	// The latest run per head matches the latest decision for that head.
	for head, outcome := range latestDecisionByHead {
		want := expectedConclusion(outcome)
		var latest *github.CheckRun
		for _, run := range runsByHead[head] {
			if latest == nil || run.GetID() > latest.GetID() {
				latest = run
			}
		}
		if latest == nil {
			t.Errorf("no ghfake check run for head %s", head)
			continue
		}
		if latest.GetConclusion() != want {
			t.Errorf("latest run for %s conclusion = %q, want %q", head, latest.GetConclusion(), want)
		}
		if wantID := latestDecisionIDByHead[head]; wantID != "" && latest.GetExternalID() != wantID {
			t.Errorf("latest run for %s external_id = %q, want latest decision %q", head, latest.GetExternalID(), wantID)
		}
	}
}
