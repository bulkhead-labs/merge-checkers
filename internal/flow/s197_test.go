package flow_test

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// TestS_197_2_CheckrunDispatchesRuleByType proves checkrun resolves a rule
// check by its rule type and reads protected paths from the policy instead of
// requiring the legacy ci-workflow-edits check id.
func TestS_197_2_CheckrunDispatchesRuleByType(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: false, noRuleset: true})
	p := engine.DefaultPolicy([]engine.Check{{
		ID:   "deploy-paths",
		Mode: engine.ModeRequired,
		Rule: &engine.RuleCheck{
			Type:    engine.RuleTypeProtectedPaths,
			Classes: []engine.ChangeClass{engine.ClassPrivileged},
		},
	}})
	p.Release.Approvers = []string{"alice"}
	p.Repos = []string{"acme/app"}
	p.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: {"deploy"}}
	if err := checks.ValidateNewPolicy(p); err != nil {
		t.Fatalf("policy invalid: %v", err)
	}
	e.appendPolicy(p)
	e.startQueues(time.Now)
	_, head, _ := e.createPR(map[string]any{"deploy/app.yaml": "env: prod\n"}, "deploy edit")
	evs := e.waitEvents("deploy rule settled", func(evs []eventRow) bool {
		return hasEvent(evs, facts.TypeRunRecorded) && hasEvent(evs, facts.TypeSignerSettled)
	})
	var run *eventRow
	for i := range evs {
		if evs[i].Type == facts.TypeRunRecorded && evs[i].Payload["check"] == "deploy-paths" {
			run = &evs[i]
		}
	}
	if run == nil {
		t.Fatal("missing run.recorded for deploy-paths")
	}
	if run.Payload["outcome"] != "deny" || run.Payload["error"] != "" {
		t.Errorf("run outcome/error = %v/%v, want deny/empty", run.Payload["outcome"], run.Payload["error"])
	}
	recorded := findEvent(evs, facts.TypeDecisionRecorded)
	if recorded == nil || recorded.Payload["outcome"] != "held" || recorded.Payload["class"] != "privileged" {
		t.Errorf("decision = %+v, want held/privileged", recorded)
	}
	_ = head
}
