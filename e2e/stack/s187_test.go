//go:build e2e

package stack

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
)

func s187E2ECreateRuleset(t *testing.T, fx *fixture, branch string) {
	t.Helper()
	contextName := checkname.ContextFor(branch)
	target := github.RulesetTargetBranch
	rule := github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks: []*github.RuleStatusCheck{
				{Context: contextName, IntegrationID: github.Int64(fx.appID)},
			},
			StrictRequiredStatusChecksPolicy: false,
		},
	}
	body := github.RepositoryRuleset{
		Name:        contextName,
		Target:      &target,
		Enforcement: github.RulesetEnforcementActive,
		Conditions: &github.RepositoryRulesetConditions{
			RefName: &github.RepositoryRulesetRefConditionParameters{
				Include: []string{"refs/heads/" + branch},
				Exclude: []string{},
			},
		},
		BypassActors: []*github.BypassActor{},
		Rules:        &rule,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, _, err := fx.aliceClient.Repositories.CreateRuleset(ctx, testOrg, testRepo, body); err != nil {
		t.Fatalf("create %s ruleset: %v", contextName, err)
	}
}

func TestS18711_SameHeadDevSuccessDoesNotPassMainOnRealStack(t *testing.T) {
	fx := newFixture(t, startM1Stack(t))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Create a dev branch at the workflow commit W.
	wHead := fx.git.push("s187-feature", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "workflow edit")
	if _, _, err := fx.aliceClient.Git.CreateRef(ctx, testOrg, testRepo, github.CreateRef{
		Ref: "refs/heads/dev",
		SHA: wHead,
	}); err != nil {
		t.Fatalf("create dev ref at workflow commit: %v", err)
	}
	// X = W + docs: same head for both PRs, docs-only diff into dev.
	head := fx.git.push("s187-feature", map[string]string{
		"docs/a.md": "a\n",
	}, "docs")
	s187E2ECreateRuleset(t, fx, "main")
	s187E2ECreateRuleset(t, fx, "dev")

	sse := fx.startSSE()
	prA := func() int {
		pr, _, err := fx.aliceClient.PullRequests.Create(ctx, testOrg, testRepo, github.CreatePullRequest{
			Title: github.String("held into main"), Head: "s187-feature", Base: "main",
		})
		if err != nil {
			t.Fatalf("create main PR: %v", err)
		}
		return pr.GetNumber()
	}()
	prB := func() int {
		pr, _, err := fx.aliceClient.PullRequests.Create(ctx, testOrg, testRepo, github.CreatePullRequest{
			Title: github.String("approved into dev"), Head: "s187-feature", Base: "dev",
		})
		if err != nil {
			t.Fatalf("create dev PR: %v", err)
		}
		return pr.GetNumber()
	}()

	evs := sse.Wait(t, "both same-head PRs settled", 90*time.Second, func(evs []apigen.EventRecord) bool {
		var mainOpen, devOpen *apigen.EventRecord
		for i := range evs {
			if evs[i].Type != "decision.opened" {
				continue
			}
			key, _ := evs[i].Payload["key"].(map[string]any)
			baseRef, _ := key["base_ref"].(string)
			headRef, _ := key["head"].(string)
			if headRef != head {
				continue
			}
			ev := evs[i]
			switch baseRef {
			case "main":
				mainOpen = &ev
			case "dev":
				devOpen = &ev
			}
		}
		if mainOpen == nil || devOpen == nil {
			return false
		}
		settled := func(id string) bool {
			return len(decisionsRecordedForID(evs, id)) > 0 && len(signerSettledForID(evs, id)) > 0
		}
		return settled(mainOpen.Subject) && settled(devOpen.Subject)
	})
	var mainID, devID string
	for _, ev := range evs {
		if ev.Type != "decision.opened" {
			continue
		}
		key, _ := ev.Payload["key"].(map[string]any)
		if key["head"] != head {
			continue
		}
		if key["base_ref"] == "main" {
			mainID = ev.Subject
		}
		if key["base_ref"] == "dev" {
			devID = ev.Subject
		}
	}
	if mainID == "" || devID == "" || mainID == devID {
		t.Fatalf("decision ids main=%q dev=%q, want distinct non-empty", mainID, devID)
	}
	requireSettledRecorded(t, evs, mainID, "held", "failure")
	requireSettledRecorded(t, evs, devID, "approved", "success")

	// Wait for both per-base check runs on the shared head.
	waitNamedCheck := func(name, decisionID, conclusion string) *github.CheckRun {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			for _, r := range fx.checkRuns(t, head) {
				if r.GetName() == name && r.GetExternalID() == decisionID && r.GetStatus() == "completed" {
					if r.GetConclusion() != conclusion {
						t.Fatalf("%s check conclusion = %q, want %q", name, r.GetConclusion(), conclusion)
					}
					return r
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s check run on %s", name, head)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	mainRun := waitNamedCheck(checkname.ContextFor("main"), mainID, "failure")
	waitNamedCheck(checkname.ContextFor("dev"), devID, "success")
	shortBase := fx.baseSHA
	if len(shortBase) > 7 {
		shortBase = shortBase[:7]
	}
	if title := mainRun.GetOutput().GetTitle(); !strings.Contains(title, "(base "+shortBase+")") {
		t.Errorf("main check title = %q, want base hash %s", title, shortBase)
	}

	// A stays refused even though dev passed on the same head.
	mainBefore := fx.mainSHA(t)
	assertMergeRefused(t, fx, prA, mainBefore)
	// B merges into dev with its own success check.
	merged, resp, err := fx.mergePR(prB)
	if err != nil || resp == nil || resp.StatusCode != http.StatusOK || merged == nil || !merged.GetMerged() {
		t.Fatalf("merge dev PR = %+v resp=%v err=%v, want merged 200", merged, resp, err)
	}
	// A is still refused after B merged; main is unchanged.
	assertMergeRefused(t, fx, prA, mainBefore)
	if got := fx.mainSHA(t); got != mainBefore {
		t.Errorf("main moved: %s -> %s", mainBefore, got)
	}
}
