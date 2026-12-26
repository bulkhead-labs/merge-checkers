package flow_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	gogithub "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func s187CreateBranchRuleset(t *testing.T, e *flowEnv, branch string) {
	t.Helper()
	context := checkname.ContextFor(branch)
	if context == "" {
		t.Fatalf("bad branch context for %q", branch)
	}
	target := gogithub.RulesetTargetBranch
	rule := gogithub.RepositoryRulesetRules{
		RequiredStatusChecks: &gogithub.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks: []*gogithub.RuleStatusCheck{
				{Context: context, IntegrationID: gogithub.Int64(e.ghApp.ID)},
			},
			StrictRequiredStatusChecksPolicy: false,
		},
	}
	body := gogithub.RepositoryRuleset{
		Name:        context,
		Target:      &target,
		Enforcement: gogithub.RulesetEnforcementActive,
		Conditions: &gogithub.RepositoryRulesetConditions{
			RefName: &gogithub.RepositoryRulesetRefConditionParameters{
				Include: []string{"refs/heads/" + branch},
				Exclude: []string{},
			},
		},
		BypassActors: []*gogithub.BypassActor{},
		Rules:        &rule,
	}
	e.fake.CreateRuleset(t, "alice", "acme", "app", body)
}

func (e *flowEnv) s187Client() *gogithub.Client {
	return e.fake.Client(e.t, e.fake.Token(e.t, "alice"))
}

func s187WaitSettled(t *testing.T, e *flowEnv, pr int, baseRef string, wantPasses bool) string {
	t.Helper()
	var found string
	e.waitEvents(fmt.Sprintf("PR #%d settled base_ref=%s passes=%v", pr, baseRef, wantPasses), func(evs []eventRow) bool {
		for _, opened := range evs {
			if opened.Type != facts.TypeDecisionOpened {
				continue
			}
			if p, _ := opened.Payload["pr"].(float64); int(p) != pr {
				continue
			}
			key, _ := opened.Payload["key"].(map[string]any)
			if key == nil || key["base_ref"] != baseRef {
				continue
			}
			id := opened.Subject
			recorded, settled := false, false
			for _, ev := range evs {
				if ev.Subject != id {
					continue
				}
				if ev.Type == facts.TypeDecisionRecorded {
					if p, ok := ev.Payload["passes"].(bool); ok && p == wantPasses {
						recorded = true
					} else {
						recorded = false
					}
				}
				if ev.Type == facts.TypeSignerSettled {
					settled = true
				}
			}
			if recorded && settled {
				found = id
				return true
			}
		}
		return false
	})
	return found
}

func s187WaitSnapshot(t *testing.T, e *flowEnv, pr int, baseRef string) eventRow {
	t.Helper()
	var found eventRow
	e.waitEvents(fmt.Sprintf("PR #%d snapshot base_ref=%s", pr, baseRef), func(evs []eventRow) bool {
		for i := len(evs) - 1; i >= 0; i-- {
			ev := evs[i]
			if ev.Type != facts.TypePRSnapshot || ev.Subject != fmt.Sprintf("app#%d", pr) {
				continue
			}
			if p, _ := ev.Payload["pr"].(float64); int(p) != pr {
				continue
			}
			if ev.Payload["base_ref"] == baseRef {
				found = ev
				return true
			}
			return false
		}
		return false
	})
	return found
}

func (e *flowEnv) s187StopQueues() {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if e.serveQueue != nil {
		_ = e.serveQueue.Stop(ctx)
	}
	if e.workerQueue != nil {
		_ = e.workerQueue.Stop(ctx)
	}
}

func s187ABSetup(t *testing.T, e *flowEnv) (prMain, prDev int, head string, mainSHA string) {
	t.Helper()
	mainSHA = e.baseSHA
	workflow := map[string]any{".github/workflows/ci.yml": "name: evil\non: push\njobs: {}\n"}
	e.fake.Push(t, "alice", "acme", "app", "feature-ab", workflow, "workflow edit")
	if out := e.fake.PushExisting(t, "alice", "acme", "app", "feature-ab", "dev", false); out.Rejected || out.Err != nil {
		t.Fatalf("create dev at workflow commit: rejected=%v err=%v output=%s", out.Rejected, out.Err, out.Output)
	}
	head = e.fake.Push(t, "alice", "acme", "app", "feature-ab", map[string]any{"docs/a.md": "a\n"}, "docs")
	prMain = e.fake.CreatePR(t, "alice", "acme", "app", "held into main", "", "feature-ab", "main")
	prDev = e.fake.CreatePR(t, "alice", "acme", "app", "approved into dev", "", "feature-ab", "dev")
	return
}

func s187RunsByName(runs []*gogithub.CheckRun) map[string][]string {
	out := map[string][]string{}
	for _, r := range runs {
		c := ""
		if r.GetConclusion() != "" {
			c = r.GetConclusion()
		}
		out[r.GetName()] = append(out[r.GetName()], c)
	}
	return out
}

func TestS1871_HeldMainStaysRefusedDespiteApprovedDevOnSharedHead(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
	prMain, prDev, head, mainSHA := s187ABSetup(t, e)
	s187CreateBranchRuleset(t, e, "main")
	s187CreateBranchRuleset(t, e, "dev")
	idMain := s187WaitSettled(t, e, prMain, "main", false)
	idDev := s187WaitSettled(t, e, prDev, "dev", true)
	if idMain == idDev {
		t.Fatal("main and dev decisions share an id")
	}
	runs := e.waitRun("per-base checks", head, func(runs []*gogithub.CheckRun) bool {
		by := s187RunsByName(runs)
		return len(by[checkname.ContextFor("main")]) == 1 && len(by[checkname.ContextFor("dev")]) == 1
	})
	by := s187RunsByName(runs)
	if by[checkname.ContextFor("main")][0] != "failure" {
		t.Errorf("main check = %v, want failure", by[checkname.ContextFor("main")])
	}
	if by[checkname.ContextFor("dev")][0] != "success" {
		t.Errorf("dev check = %v, want success", by[checkname.ContextFor("dev")])
	}
	if _, plain := by["merge-checkers"]; plain {
		t.Errorf("plain merge-checkers check was posted: %v", by)
	}
	// A is refused while held even though B posted success on the shared head.
	if _, resp, err := e.merge("alice", prMain); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge held main PR = err %v resp %v, want 405", err, resp)
	}
	// B can still merge into dev using its own check.
	if _, resp, err := e.merge("alice", prDev); err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("merge dev PR = err %v resp %v, want 200", err, resp)
	}
	// After B merges, A is still refused; main was not moved by B.
	if _, resp, err := e.merge("alice", prMain); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge held main PR after B merged = err %v resp %v, want 405", err, resp)
	}
	// main SHA unchanged: read branch ref through ghfake client.
	ref, _, err := e.fake.Client(t, e.fake.Token(t, "alice")).Repositories.GetBranch(context.Background(), "acme", "app", "main", 1)
	if err != nil {
		t.Fatal(err)
	}
	if ref.GetCommit().GetSHA() != mainSHA {
		t.Errorf("main moved after B merged into dev: %s -> %s", mainSHA, ref.GetCommit().GetSHA())
	}
}

func TestS1872_ApprovedThenClosedDevPRDoesNotPassMain(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
	workflow := map[string]any{".github/workflows/ci.yml": "name: evil\non: push\njobs: {}\n"}
	e.fake.Push(t, "alice", "acme", "app", "feature-ab", workflow, "workflow edit")
	if out := e.fake.PushExisting(t, "alice", "acme", "app", "feature-ab", "dev", false); out.Rejected || out.Err != nil {
		t.Fatalf("create dev at workflow commit: rejected=%v err=%v output=%s", out.Rejected, out.Err, out.Output)
	}
	head := e.fake.Push(t, "alice", "acme", "app", "feature-ab", map[string]any{"docs/a.md": "a\n"}, "docs")
	prDev := e.fake.CreatePR(t, "alice", "acme", "app", "approved into dev", "", "feature-ab", "dev")
	s187WaitSettled(t, e, prDev, "dev", true)
	e.s187StopQueues()
	client := e.s187Client()
	closed := "closed"
	if _, _, err := client.PullRequests.Edit(context.Background(), "acme", "app", prDev, &gogithub.PullRequest{State: &closed}); err != nil {
		t.Fatalf("close dev PR: %v", err)
	}
	// Open the main PR only after the approved dev PR is closed, with checks stopped.
	prMain := e.fake.CreatePR(t, "alice", "acme", "app", "held into main", "", "feature-ab", "main")
	s187CreateBranchRuleset(t, e, "main")
	s187CreateBranchRuleset(t, e, "dev")
	e.waitEvents("main PR input", func(evs []eventRow) bool {
		for _, ev := range evs {
			if ev.Type == facts.TypePRInput && ev.Subject == fmt.Sprintf("app#%d", prMain) {
				return true
			}
		}
		return false
	})
	s187WaitSnapshot(t, e, prMain, "main")
	runs := s187RunsByName(e.runs(head, true))
	if _, ok := runs[checkname.ContextFor("main")]; ok {
		t.Fatalf("main check unexpectedly posted with queues stopped: %v", runs)
	}
	if len(runs[checkname.ContextFor("dev")]) == 0 {
		t.Fatalf("dev success missing from closed PR: %v", runs)
	}
	if _, resp, err := e.merge("alice", prMain); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge main after closed approved dev PR = err %v resp %v, want 405", err, resp)
	}
}

func TestS1873_RetargetSameSHADevToMainAndBack(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
	// main and dev point at the identical base commit.
	if out := e.fake.PushExisting(t, "alice", "acme", "app", "main", "dev", false); out.Rejected || out.Err != nil {
		t.Fatalf("create dev at main SHA: rejected=%v err=%v output=%s", out.Rejected, out.Err, out.Output)
	}
	s187CreateBranchRuleset(t, e, "main")
	s187CreateBranchRuleset(t, e, "dev")
	head := e.fake.Push(t, "alice", "acme", "app", "retarget-feature", map[string]any{"docs/a.md": "a\n"}, "docs")
	pr := e.fake.CreatePR(t, "alice", "acme", "app", "retarget", "", "retarget-feature", "dev")
	s187WaitSettled(t, e, pr, "dev", true)
	e.s187StopQueues()
	client := e.s187Client()
	if _, _, err := client.PullRequests.Edit(context.Background(), "acme", "app", pr, &gogithub.PullRequest{
		Base: &gogithub.PullRequestBranch{Ref: gogithub.String("main")},
	}); err != nil {
		t.Fatalf("retarget to main: %v", err)
	}
	s187WaitSnapshot(t, e, pr, "main")
	if got := s187RunsByName(e.runs(head, true)); len(got[checkname.ContextFor("main")]) != 0 {
		t.Fatalf("main check exists before judging retarget: %v", got)
	}
	// Refused while main has no check, even though dev's check passed.
	if _, resp, err := e.merge("alice", pr); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("merge retargeted PR before judging = err %v resp %v, want 405", err, resp)
	}
	// Restart queues and judge main.
	e.startQueues(nil)
	s187WaitSettled(t, e, pr, "main", true)
	e.waitRun("main success check", head, func(runs []*gogithub.CheckRun) bool {
		by := s187RunsByName(runs)
		return len(by[checkname.ContextFor("main")]) == 1 && by[checkname.ContextFor("main")][0] == "success"
	})
	// Retarget back to dev: the existing dev decision aligns again.
	if _, _, err := client.PullRequests.Edit(context.Background(), "acme", "app", pr, &gogithub.PullRequest{
		Base: &gogithub.PullRequestBranch{Ref: gogithub.String("dev")},
	}); err != nil {
		t.Fatalf("retarget back to dev: %v", err)
	}
	s187WaitSnapshot(t, e, pr, "dev")
	if _, resp, err := e.merge("alice", pr); err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("merge retargeted back to dev = err %v resp %v, want 200", err, resp)
	}
}

func TestS1874_BothBranchesProtectedEachAcceptsOnlyOwnCheck(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
	prMain, prDev, head, _ := s187ABSetup(t, e)
	s187CreateBranchRuleset(t, e, "main")
	s187CreateBranchRuleset(t, e, "dev")
	s187WaitSettled(t, e, prMain, "main", false)
	s187WaitSettled(t, e, prDev, "dev", true)
	runs := s187RunsByName(e.waitRun("both checks", head, func(runs []*gogithub.CheckRun) bool {
		by := s187RunsByName(runs)
		return len(by[checkname.ContextFor("main")]) == 1 && len(by[checkname.ContextFor("dev")]) == 1
	}))
	if got := runs[checkname.ContextFor("main")]; len(got) != 1 || got[0] != "failure" {
		t.Errorf("main ruleset check = %v, want failure", got)
	}
	if got := runs[checkname.ContextFor("dev")]; len(got) != 1 || got[0] != "success" {
		t.Errorf("dev ruleset check = %v, want success", got)
	}
	if _, resp, err := e.merge("alice", prMain); err == nil || resp == nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("main merge with only dev success = err %v resp %v, want 405", err, resp)
	}
	if _, resp, err := e.merge("alice", prDev); err != nil || resp == nil || resp.StatusCode != http.StatusOK {
		t.Errorf("dev merge with dev success = err %v resp %v, want 200", err, resp)
	}
}

func TestS1876_SecondPRSameHeadAndBaseMakesNoNewDecisionOrModelRun(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
	s187CreateBranchRuleset(t, e, "main")
	head := e.fake.Push(t, "alice", "acme", "app", "same-key", map[string]any{"docs/a.md": "a\n"}, "docs")
	pr1 := e.fake.CreatePR(t, "alice", "acme", "app", "first", "", "same-key", "main")
	id1 := s187WaitSettled(t, e, pr1, "main", true)
	decisionOpened := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeDecisionOpened)
	runRecorded := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeRunRecorded)
	decisions := e.count(`SELECT count(*) FROM public.decisions`)
	runsBefore := len(e.runs(head, true))
	if decisions != 1 || decisionOpened != 1 || runRecorded != 1 || runsBefore != 1 {
		t.Fatalf("baseline counts decisions=%d opened=%d runs=%d checks=%d, want all 1", decisions, decisionOpened, runRecorded, runsBefore)
	}
	closed := "closed"
	if _, _, err := e.s187Client().PullRequests.Edit(context.Background(), "acme", "app", pr1, &gogithub.PullRequest{State: &closed}); err != nil {
		t.Fatalf("close first PR: %v", err)
	}
	pr2 := e.fake.CreatePR(t, "alice", "acme", "app", "second", "", "same-key", "main")
	e.waitEvents("second PR input", func(evs []eventRow) bool {
		for _, ev := range evs {
			if ev.Type == facts.TypePRInput && ev.Subject == fmt.Sprintf("app#%d", pr2) {
				return true
			}
		}
		return false
	})
	e.waitUntil("second PR decision.open job completed", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'pr'=$2 AND state::text='completed'`, "decision.open", fmt.Sprint(pr2)) > 0
	})
	if got := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeDecisionOpened); got != 1 {
		t.Errorf("decision.opened events = %d, want 1", got)
	}
	if got := e.count(`SELECT count(*) FROM public.events WHERE type=$1`, facts.TypeRunRecorded); got != 1 {
		t.Errorf("run.recorded events = %d, want 1 (no reroll)", got)
	}
	if got := e.count(`SELECT count(*) FROM public.decisions`); got != 1 {
		t.Errorf("decisions rows = %d, want 1", got)
	}
	if got := len(e.runs(head, true)); got != 1 {
		t.Errorf("check runs = %d, want 1", got)
	}
	if id1 == "" {
		t.Fatal("first decision id is empty")
	}
	// The second PR snapshot carries the base_ref and reuses the same decision.
	var snapBaseRef string
	if err := e.adminPool.QueryRow(context.Background(), `
		SELECT convert_from(body,'UTF8')::jsonb -> 'payload' ->> 'base_ref'
		FROM public.events WHERE type=$1 AND subject=$2 ORDER BY seq DESC LIMIT 1`,
		facts.TypePRSnapshot, fmt.Sprintf("app#%d", pr2)).Scan(&snapBaseRef); err != nil {
		t.Fatal(err)
	}
	if snapBaseRef != "main" {
		t.Errorf("second PR snapshot base_ref = %q, want main", snapBaseRef)
	}
	if len(strings.TrimSpace(id1)) != 64 {
		t.Errorf("decision id %q is not 64 hex chars", id1)
	}
}

func TestS18710_UnencodableBaseBranchStaysHeldWithReasonAndDoesNotLoopSettle(t *testing.T) {
	e := newEnv(t, flowOptions{startQueues: true, noRuleset: true})
	longBase := strings.Repeat("b", 90)
	if checkname.ContextFor(longBase) != "" {
		t.Fatal("test base branch is not over the check-name limit")
	}
	if out := e.fake.PushExisting(t, "alice", "acme", "app", "main", longBase, false); out.Rejected || out.Err != nil {
		t.Fatalf("create long base branch: rejected=%v err=%v out=%s", out.Rejected, out.Err, out.Output)
	}
	head := e.fake.Push(t, "alice", "acme", "app", "feature-long", map[string]any{"docs/a.md": "a\n"}, "docs")
	pr := e.fake.CreatePR(t, "alice", "acme", "app", "long base branch", "", "feature-long", longBase)

	var id string
	evs := e.waitEvents("long base decision recorded", func(evs []eventRow) bool {
		for _, ev := range evs {
			if ev.Type != facts.TypeDecisionOpened {
				continue
			}
			key, _ := ev.Payload["key"].(map[string]any)
			if key != nil && key["base_ref"] == longBase {
				id = ev.Subject
			}
		}
		if id == "" {
			return false
		}
		for _, ev := range evs {
			if ev.Type == facts.TypeDecisionRecorded && ev.Subject == id {
				return true
			}
		}
		return false
	})
	var found bool
	for _, ev := range evs {
		if ev.Type != facts.TypeDecisionRecorded || ev.Subject != id {
			continue
		}
		if p, _ := ev.Payload["passes"].(bool); p {
			t.Fatal("unencodable base_ref decision passed")
		}
		reasons, _ := ev.Payload["reasons"].([]any)
		for _, r := range reasons {
			if m, ok := r.(map[string]any); ok && m["code"] == "base_ref_unencodable" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("decision.recorded reasons missing base_ref_unencodable: %+v", evs)
	}
	e.waitUntil("combine job completed", func() bool {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2 AND state::text='completed'`, "decision.combine", id) > 0
	})
	settleJobs := func() int {
		return e.count(`SELECT count(*) FROM public.river_job WHERE kind=$1 AND args->>'decision_id'=$2`, "settle", id)
	}
	if n := settleJobs(); n != 0 {
		t.Fatalf("settle jobs for unencodable base_ref = %d, want 0", n)
	}
	e.s187StopQueues()
	if err := e.flowSvc.RunSweep(context.Background()); err != nil {
		t.Fatalf("recovery sweep: %v", err)
	}
	if n := settleJobs(); n != 0 {
		t.Fatalf("recovery sweep enqueued %d settle job(s) for unencodable base_ref", n)
	}
	if n := e.count(`SELECT count(*) FROM public.events WHERE type=$1 AND subject=$2`, facts.TypeSignerSettled, id); n != 0 {
		t.Fatalf("signer.settled events for unencodable base_ref = %d, want 0", n)
	}
	if runs := e.runs(head, true); len(runs) != 0 {
		t.Fatalf("check runs for unencodable base_ref = %d, want 0", len(runs))
	}
	if got := len(e.decisionEventsByID(id)); got == 0 {
		t.Fatal("missing decision events")
	}
	_ = pr
}
