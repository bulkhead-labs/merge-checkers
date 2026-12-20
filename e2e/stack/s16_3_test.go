//go:build e2e

package stack

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func countEventsForDecision(evs []apigen.EventRecord, typ, id string) int {
	n := 0
	for _, ev := range evs {
		if ev.Type != typ {
			continue
		}
		if ev.Subject == id || payloadString(ev, "decision_id") == id {
			n++
		}
	}
	return n
}

func countOpenForHead(evs []apigen.EventRecord, head string) int {
	n := 0
	for _, ev := range evs {
		if ev.Type == "decision.opened" && openedHead(ev) == head {
			n++
		}
	}
	return n
}

func assertSettledFailureOnce(t *testing.T, evs []apigen.EventRecord, head, decisionID string) {
	t.Helper()
	if got := countOpenForHead(evs, head); got != 1 {
		t.Errorf("decision.opened for head %s = %d, want 1", head, got)
	}
	if got := countEventsForDecision(evs, "decision.recorded", decisionID); got != 1 {
		t.Errorf("decision.recorded for %s = %d, want 1", decisionID, got)
	}
	if got := countEventsForDecision(evs, "signer.settled", decisionID); got != 1 {
		t.Errorf("signer.settled for %s = %d, want 1", decisionID, got)
	}
	requireSettledRecorded(t, evs, decisionID, "held", "failure")
	for _, ev := range eventsOfType(evs, "run.recorded") {
		if payloadString(ev, "error") == "run_lost" {
			t.Errorf("run.recorded for %s has run_lost", ev.Subject)
		}
	}
}

func assertFailureCheckRun(t *testing.T, fx *fixture, head, decisionID string) {
	t.Helper()
	runs := fx.waitCheckRun(t, head, func(runs []*github.CheckRun) bool {
		for _, run := range runs {
			if run.GetExternalID() == decisionID && run.GetStatus() == "completed" && run.GetConclusion() == "failure" {
				return true
			}
		}
		return false
	}, 20*time.Second)
	for _, run := range runs {
		if run.GetConclusion() == "neutral" {
			t.Errorf("check run for %s posted neutral", head)
		}
		if run.GetExternalID() == decisionID && (run.GetHeadSHA() != head || run.GetConclusion() != "failure") {
			t.Errorf("run %d head=%q conclusion=%q, want %q/failure", run.GetID(), run.GetHeadSHA(), run.GetConclusion(), head)
		}
	}
}

func TestS_16_3_RestartAfterSIGKILLNoDuplicateNoStranding(t *testing.T) {
	fx := newFixture(t, startM1Stack(t))
	sse := fx.startSSE()

	// Start with the workflow PR held and settled.
	head1 := fx.git.push("ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow 1")
	pr := fx.openPR(t, "ci-edit", "workflow change")
	evs := sse.Wait(t, "initial held settlement", 60*time.Second, func(evs []apigen.EventRecord) bool {
		return waitHeldSettled(evs, head1)
	})
	dec1 := decisionOpenedForHead(evs, head1).Subject
	assertSettledFailureOnce(t, evs, head1, dec1)
	assertFailureCheckRun(t, fx, head1, dec1)
	mainStart := fx.mainSHA(t)
	assertMergeRefused(t, fx, pr, mainStart)

	killAndRestart := func(t *testing.T, desc string, detach bool, beforeKill func()) {
		t.Helper()
		t.Logf("kill point %s: cursor=%d events=%v", desc, sse.Cursor(), eventTypes(sse.Snapshot()))
		if detach {
			sse.Detach(t)
		}
		pids := stackPIDs(t, fx.stack.File().StackDir)
		if beforeKill != nil {
			beforeKill()
		}
		fx.stack.Kill9()
		assertNoPIDsSurvive(t, pids)
		fx.stack.Restart(t)
		fx.refresh(t)
		sse.Resume(t, fx.sf.App.URL, fx.httpClient)
	}

	// (a) Idle restart: reconciler sees the unchanged open PR and emits
	// nothing new for it.
	killAndRestart(t, "a-idle", true, nil)
	sse.WaitQuiet(t, 3*time.Second, 10*time.Second)
	evs = sse.Snapshot()
	assertSettledFailureOnce(t, evs, head1, dec1)
	if got := countEventsForDecision(evs, "decision.opened", dec1); got != 1 {
		t.Errorf("idle restart decision.opened for %s = %d, want 1", dec1, got)
	}
	assertMergeRefused(t, fx, pr, mainStart)

	// (b) Lost webhook: drop the App deliveries for this push to guarantee
	// the webhook is lost, push the new commit and kill immediately after the
	// push returns. On restart the reconciler ingests the new head.
	sse.Detach(t) // detach before push; resume from cursor after restart
	dropData := fx.control(http.MethodPost, "/webhooks/drop", map[string]any{
		"app_id": fx.appID, "count": 2,
	}, http.StatusOK)
	var dropResp struct {
		Staged int `json:"staged"`
	}
	if err := json.Unmarshal(dropData, &dropResp); err != nil {
		t.Fatalf("drop response: %v %s", err, dropData)
	}
	if dropResp.Staged != 2 {
		t.Fatalf("staged lost webhooks = %d, want 2", dropResp.Staged)
	}
	pidsB := stackPIDs(t, fx.stack.File().StackDir)
	head2 := fx.git.push("ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {} # 2\n",
	}, "edit workflow 2")
	t.Logf("kill point b-lost-webhook: head=%s cursor=%d events=%v", head2, sse.Cursor(), eventTypes(sse.Snapshot()))
	fx.stack.Kill9()
	assertNoPIDsSurvive(t, pidsB)
	fx.stack.Restart(t)
	fx.refresh(t)
	sse.Resume(t, fx.sf.App.URL, fx.httpClient)

	evs = sse.Wait(t, "new head settled after lost webhook", 90*time.Second, func(evs []apigen.EventRecord) bool {
		open := decisionOpenedForHead(evs, head2)
		if open == nil {
			return false
		}
		id := open.Subject
		return len(decisionsRecordedForID(evs, id)) > 0 && len(signerSettledForID(evs, id)) > 0
	})
	dec2 := decisionOpenedForHead(evs, head2).Subject
	assertSettledFailureOnce(t, evs, head2, dec2)
	if dec2 == dec1 {
		t.Errorf("new head reused old decision id %s", dec2)
	}
	// The old decision is not settled again.
	assertSettledFailureOnce(t, evs, head1, dec1)
	assertFailureCheckRun(t, fx, head2, dec2)
	assertMergeRefused(t, fx, pr, mainStart)

	// (c) Mid-flow: push again, wait on SSE for decision.opened (or
	// pr.snapshot) for the new head, then kill. Timing-dependent by nature, so
	// the assertions below are invariants that hold wherever the kill lands.
	head3 := fx.git.push("ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {} # 3\n",
	}, "edit workflow 3")
	sse.Wait(t, "new head decision.opened before mid-flow kill", 30*time.Second, func(evs []apigen.EventRecord) bool {
		return decisionOpenedForHead(evs, head3) != nil
	})
	t.Logf("kill point c-mid-flow: head=%s cursor=%d events=%v", head3, sse.Cursor(), eventTypes(sse.Snapshot()))
	sse.Detach(t)
	pidsC := stackPIDs(t, fx.stack.File().StackDir)
	fx.stack.Kill9()
	assertNoPIDsSurvive(t, pidsC)
	fx.stack.Restart(t)
	fx.refresh(t)
	sse.Resume(t, fx.sf.App.URL, fx.httpClient)

	evs = sse.Wait(t, "mid-flow head settled after restart within 4 minutes", 4*time.Minute, func(evs []apigen.EventRecord) bool {
		open := decisionOpenedForHead(evs, head3)
		if open == nil {
			return false
		}
		id := open.Subject
		return len(decisionsRecordedForID(evs, id)) > 0 && len(signerSettledForID(evs, id)) > 0
	})
	dec3 := decisionOpenedForHead(evs, head3).Subject
	assertSettledFailureOnce(t, evs, head3, dec3)
	assertSettledFailureOnce(t, evs, head1, dec1)
	assertSettledFailureOnce(t, evs, head2, dec2)
	assertFailureCheckRun(t, fx, head3, dec3)
	assertMergeRefused(t, fx, pr, mainStart)
}
