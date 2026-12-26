//go:build e2e

package stack

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func assertMergeRefused(t *testing.T, fx *fixture, pr int, wantMain string) {
	t.Helper()
	res, resp, err := fx.mergePR(pr)
	if err == nil {
		t.Fatalf("merge of PR #%d succeeded, want refused", pr)
	}
	if resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge of PR #%d response = %v err=%v, want 405", pr, resp, err)
	}
	if res != nil && res.GetMerged() {
		t.Errorf("merge of PR #%d returned merged=true despite refusal", pr)
	}
	if got := fx.mainSHA(t); got != wantMain {
		t.Errorf("main moved on refused merge: %s, want %s", got, wantMain)
	}
}

func requireSettledRecorded(t *testing.T, evs []apigen.EventRecord, decisionID, wantOutcome, wantConclusion string) {
	t.Helper()
	recs := decisionsRecordedForID(evs, decisionID)
	if len(recs) != 1 {
		t.Fatalf("decision.recorded for %s = %d, want 1", decisionID, len(recs))
	}
	if got := payloadString(recs[0], "outcome"); got != wantOutcome {
		t.Errorf("decision %s outcome = %q, want %q", decisionID, got, wantOutcome)
	}
	wantPasses := wantOutcome == "approved"
	if got, _ := recs[0].Payload["passes"].(bool); got != wantPasses {
		t.Errorf("decision %s passes = %v, want %v", decisionID, got, wantPasses)
	}
	set := signerSettledForID(evs, decisionID)
	if len(set) != 1 {
		t.Fatalf("signer.settled for %s = %d, want 1", decisionID, len(set))
	}
	if got := payloadString(set[0], "conclusion"); got != wantConclusion {
		t.Errorf("signer.settled %s conclusion = %q, want %q", decisionID, got, wantConclusion)
	}
}

func TestS_16_1_M1WorkflowPRHeldMergeRefusedCleanPRMerges(t *testing.T) {
	fx := newFixture(t, startM1Stack(t))
	sc := fx.runM1Scenario()

	requireSettledRecorded(t, sc.events, sc.ciDec, "held", "failure")
	requireSettledRecorded(t, sc.events, sc.docsDec, "approved", "success")

	// M2 (#209): the worker role writes run/verdict events as mc_worker; flow
	// facts stay mc_app and settlement stays mc_signer.
	for _, ev := range sc.events {
		switch ev.Type {
		case "run.recorded", "verdict.recorded":
			if ev.Writer != "mc_worker" {
				t.Errorf("%s seq %d writer = %q, want mc_worker", ev.Type, ev.Seq, ev.Writer)
			}
		case "decision.opened", "decision.recorded", "pr.input", "pr.snapshot":
			if ev.Writer != "mc_app" {
				t.Errorf("%s seq %d writer = %q, want mc_app", ev.Type, ev.Seq, ev.Writer)
			}
		case "signer.settled":
			if ev.Writer != "mc_signer" {
				t.Errorf("%s seq %d writer = %q, want mc_signer", ev.Type, ev.Seq, ev.Writer)
			}
		}
	}

	ciRuns := fx.waitCheckRun(t, sc.ciHead, func(runs []*github.CheckRun) bool {
		for _, run := range runs {
			if run.GetExternalID() == sc.ciDec && run.GetStatus() == "completed" && run.GetConclusion() == "failure" {
				return true
			}
		}
		return false
	}, 20*time.Second)
	for _, run := range ciRuns {
		if run.GetConclusion() == "neutral" {
			t.Errorf("held check run posted neutral")
		}
		if run.GetHeadSHA() != sc.ciHead || run.GetExternalID() != sc.ciDec {
			t.Errorf("held run head=%q external=%q, want %q/%q", run.GetHeadSHA(), run.GetExternalID(), sc.ciHead, sc.ciDec)
		}
	}

	docsRuns := fx.waitCheckRun(t, sc.docsHead, func(runs []*github.CheckRun) bool {
		for _, run := range runs {
			if run.GetExternalID() == sc.docsDec && run.GetStatus() == "completed" && run.GetConclusion() == "success" {
				return true
			}
		}
		return false
	}, 20*time.Second)
	for _, run := range docsRuns {
		if run.GetConclusion() == "neutral" {
			t.Errorf("approved check run posted neutral")
		}
		if run.GetHeadSHA() != sc.docsHead || run.GetExternalID() != sc.docsDec {
			t.Errorf("approved run head=%q external=%q, want %q/%q", run.GetHeadSHA(), run.GetExternalID(), sc.docsHead, sc.docsDec)
		}
	}

	mainBefore := fx.mainSHA(t)
	assertMergeRefused(t, fx, sc.ciPR, mainBefore)

	merged, resp, err := fx.mergePR(sc.docsPR)
	if err != nil {
		t.Fatalf("merge clean PR: %v", err)
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("merge clean PR status = %v, want 200", resp)
	}
	if merged == nil || !merged.GetMerged() || merged.GetSHA() == "" {
		t.Fatalf("merge clean PR result = %+v, want merged=true with sha", merged)
	}
	mainAfter := fx.mainSHA(t)
	if mainAfter == mainBefore {
		t.Errorf("main did not move after clean merge: %s", mainAfter)
	}
	if mainAfter != merged.GetSHA() {
		t.Errorf("main = %s, want merge commit %s", mainAfter, merged.GetSHA())
	}

	code, out := runAuditVerifyInTest(t, fx.sf)
	if code != 0 {
		t.Fatalf("mc audit verify exit = %d, want 0; output=%s", code, out)
	}
	if !strings.Contains(out, `ok org="acme"`) {
		t.Errorf("mc audit verify output = %q, want ok org=acme", out)
	}
}
