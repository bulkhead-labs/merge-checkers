package flow_test

import (
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"os"
	"path/filepath"
	"testing"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func (e *flowEnv) assertHeldWithFailingCheck(pr int, head, decisionID string) {
	e.t.Helper()
	runs := e.waitRun("held check run", head, func(runs []*gogithub.CheckRun) bool {
		for _, r := range runs {
			if r.GetName() == checkname.ContextFor("main") && r.GetStatus() == "completed" {
				return true
			}
		}
		return false
	})
	foundHeld := false
	for _, r := range runs {
		if r.GetConclusion() == "neutral" {
			e.t.Errorf("check run posted neutral")
		}
		if r.GetName() != checkname.ContextFor("main") {
			continue
		}
		if r.GetConclusion() == "failure" && r.GetExternalID() == decisionID &&
			titleMatches(r.GetOutput().GetTitle(), "Held") {
			foundHeld = true
		}
	}
	if !foundHeld {
		e.t.Fatalf("no completed failure Held check run with external_id %s; runs=%d", decisionID, len(runs))
	}
	if _, _, err := e.merge("alice", pr); err == nil {
		e.t.Fatal("merge succeeded despite held decision")
	}
}

func (e *flowEnv) createSymlinkPR(branch, title string) (int, string) {
	e.t.Helper()
	head := e.fake.PushWith(e.t, "alice", "acme", "app", branch, title, func(dir string) {
		if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
			e.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "scripts", "x.yml"), []byte("name: sneaky\n"), 0o644); err != nil {
			e.t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, ".github", "workflows"), 0o755); err != nil {
			e.t.Fatal(err)
		}
		if err := os.Symlink("../../scripts/x.yml", filepath.Join(dir, ".github", "workflows", "x.yml")); err != nil {
			e.t.Fatal(err)
		}
	})
	num := e.fake.CreatePR(e.t, "alice", "acme", "app", title, "", branch, "main")
	return num, head
}

func TestS_22_1_WorkflowEditHeldMergeRefused(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true})
	pr, head, _ := e.createPR(map[string]any{
		".github/workflows/ci.yml": "name: evil\non: push\njobs: {}\n",
	}, "touch workflow")
	evs := e.waitEvents("workflow decision events", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypePRSnapshot) &&
			hasEvent(evs, facts.TypePRInput) &&
			hasEvent(evs, facts.TypeDecisionOpened) &&
			hasEvent(evs, facts.TypeRunRecorded) &&
			hasEvent(evs, facts.TypeVerdictRecorded) &&
			hasEvent(evs, facts.TypeDecisionRecorded) &&
			hasEvent(evs, facts.TypeSignerSettled)
	})
	opened := findEvent(evs, facts.TypeDecisionOpened)
	if opened == nil {
		t.Fatal("missing decision.opened")
	}
	decisionID := opened.Subject
	gotTypes := make([]string, 0, len(evs))
	for _, ev := range evs {
		if ev.Subject == decisionID || ev.Type == facts.TypePRSnapshot || ev.Type == facts.TypePRInput {
			gotTypes = append(gotTypes, ev.Type)
		}
	}
	wantOrder := []string{
		facts.TypePRSnapshot,
		facts.TypePRInput,
		facts.TypeDecisionOpened,
		facts.TypeRunRecorded,
		facts.TypeVerdictRecorded,
		facts.TypeDecisionRecorded,
		facts.TypeSignerSettled,
	}
	idx := 0
	for _, typ := range gotTypes {
		if idx < len(wantOrder) && typ == wantOrder[idx] {
			idx++
		}
	}
	if idx != len(wantOrder) {
		t.Fatalf("event order = %v, want sequence %v", gotTypes, wantOrder)
	}
	verdict := findEvent(evs, facts.TypeVerdictRecorded)
	if verdict.Payload["kind"] != "deny" {
		t.Errorf("verdict kind = %v, want deny", verdict.Payload["kind"])
	}
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded.Payload["outcome"] != "held" || recorded.Payload["passes"] != false {
		t.Errorf("decision.recorded = %v, want held/false", recorded.Payload)
	}
	settled := findEvent(evs, facts.TypeSignerSettled)
	if settled.Payload["conclusion"] != "failure" {
		t.Errorf("signer.settled conclusion = %v, want failure", settled.Payload["conclusion"])
	}
	if settled.Payload["decision_id"] != decisionID {
		t.Errorf("signer.settled decision_id = %v, want %s", settled.Payload["decision_id"], decisionID)
	}
	e.assertHeldWithFailingCheck(pr, head, decisionID)

	// Variant: a symlink under .github/workflows reaching a changed ordinary
	// path is also held.
	pr2, head2 := e.createSymlinkPR("feature-symlink", "symlink workflow")
	evs2 := e.waitEvents("symlink decision settled", func(evs []eventRow) bool {
		opened, recorded, settled := 0, 0, 0
		for _, ev := range evs {
			switch ev.Type {
			case facts.TypeDecisionOpened:
				opened++
			case facts.TypeDecisionRecorded:
				recorded++
			case facts.TypeSignerSettled:
				settled++
			}
		}
		return opened >= 2 && recorded >= 2 && settled >= 2
	})
	var symDecision string
	var openedSubjects []string
	for _, ev := range evs2 {
		if ev.Type == facts.TypeDecisionOpened {
			openedSubjects = append(openedSubjects, ev.Subject)
		}
	}
	for _, id := range openedSubjects {
		if id != decisionID {
			symDecision = id
		}
	}
	if symDecision == "" {
		t.Fatalf("symlink PR decision id = %q, want a new decision (opened=%v)", symDecision, openedSubjects)
	}
	// The second decision must also be held.
	heldSecond := false
	for _, ev := range evs2 {
		if ev.Subject == symDecision && ev.Type == facts.TypeDecisionRecorded && ev.Payload["outcome"] == "held" {
			heldSecond = true
		}
	}
	if !heldSecond {
		t.Fatalf("symlink decision %s was not held", symDecision)
	}
	e.assertHeldWithFailingCheck(pr2, head2, symDecision)
}
