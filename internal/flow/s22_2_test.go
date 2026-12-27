package flow_test

import (
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"testing"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_22_2_OrdinaryPathPassesMergeAllowed(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	pr, head, _ := e.createPR(map[string]any{
		"docs/readme.md": "hello docs\n",
	}, "docs only")
	evs := e.waitEvents("ordinary decision settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeVerdictRecorded) &&
			hasEvent(evs, facts.TypeDecisionRecorded) &&
			hasEvent(evs, facts.TypeSignerSettled)
	})
	verdict := findEvent(evs, facts.TypeVerdictRecorded)
	if verdict.Payload["kind"] != "pass" {
		t.Errorf("verdict kind = %v, want pass", verdict.Payload["kind"])
	}
	opened := findEvent(evs, facts.TypeDecisionOpened)
	decisionID := opened.Subject
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded.Payload["outcome"] != "approved" || recorded.Payload["passes"] != true {
		t.Errorf("decision.recorded = %v, want approved/true", recorded.Payload)
	}
	settled := findEvent(evs, facts.TypeSignerSettled)
	if settled.Payload["conclusion"] != "success" {
		t.Errorf("signer.settled conclusion = %v, want success", settled.Payload["conclusion"])
	}
	runs := e.waitRun("approved check run", head, func(runs []*gogithub.CheckRun) bool {
		for _, r := range runs {
			if r.GetName() == checkname.ContextFor("main") && r.GetStatus() == "completed" {
				return true
			}
		}
		return false
	})
	foundApproved := false
	for _, r := range runs {
		if r.GetConclusion() == "neutral" {
			t.Errorf("check run posted neutral")
		}
		if r.GetName() == checkname.ContextFor("main") && r.GetConclusion() == "success" &&
			r.GetExternalID() == decisionID && titleMatches(r.GetOutput().GetTitle(), "Approved") {
			foundApproved = true
		}
	}
	if !foundApproved {
		t.Fatalf("no completed success Approved check run with external_id %s", decisionID)
	}
	if _, _, err := e.merge("alice", pr); err != nil {
		t.Fatalf("merge after approved check refused: %v", err)
	}
}
