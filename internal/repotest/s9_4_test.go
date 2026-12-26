package repotest

import (
	"regexp"
	"strings"
	"testing"
)

func TestS_9_4_CIWorkflowIsOneCheapCheckJob(t *testing.T) {
	doc := ciWorkflow(t)

	triggersRaw, ok := doc["on"]
	if !ok {
		t.Fatalf("workflow missing on trigger; keys: %v", mapKeys(doc))
	}
	triggers := stringMap(t, triggersRaw, "on")
	if len(triggers) != 2 {
		t.Errorf("triggers = %v, want only pull_request and push", mapKeys(triggers))
	}
	for _, name := range []string{"pull_request", "push"} {
		raw, ok := triggers[name]
		if !ok {
			t.Errorf("workflow missing trigger %q", name)
			continue
		}
		config := stringMap(t, raw, "on."+name)
		branchesRaw, ok := config["branches"]
		if !ok {
			t.Errorf("on.%s missing branches", name)
			continue
		}
		branches := stringList(t, branchesRaw, "on."+name+".branches")
		if len(branches) != 1 || branches[0] != "main" {
			t.Errorf("on.%s.branches = %v, want [main]", name, branches)
		}
		for key := range config {
			if key != "branches" {
				t.Errorf("on.%s has unexpected key %q (no path filters or other triggers)", name, key)
			}
		}
	}
	for _, forbidden := range []string{"schedule", "workflow_dispatch"} {
		if _, ok := triggers[forbidden]; ok {
			t.Errorf("workflow must not have trigger %q", forbidden)
		}
	}

	permissionsRaw, ok := doc["permissions"]
	if !ok {
		t.Fatal("workflow missing top-level permissions")
	}
	permissions := stringMap(t, permissionsRaw, "permissions")
	if len(permissions) != 1 || permissions["contents"] != "read" {
		t.Errorf("permissions = %v, want exactly {contents: read}", permissions)
	}

	concurrencyRaw, ok := doc["concurrency"]
	if !ok {
		t.Fatal("workflow missing concurrency")
	}
	concurrency := stringMap(t, concurrencyRaw, "concurrency")
	group, ok := concurrency["group"].(string)
	if !ok {
		t.Fatalf("concurrency.group = %v, want a string", concurrency["group"])
	}
	if !strings.Contains(group, "github.event.pull_request.number") || !strings.Contains(group, "github.ref") {
		t.Errorf("concurrency.group = %q, want to key on the PR number or ref", group)
	}
	if cancel, ok := concurrency["cancel-in-progress"].(bool); !ok || !cancel {
		t.Errorf("concurrency.cancel-in-progress = %v, want true", concurrency["cancel-in-progress"])
	}

	jobsRaw, ok := doc["jobs"]
	if !ok {
		t.Fatal("workflow missing jobs")
	}
	jobs := stringMap(t, jobsRaw, "jobs")
	if len(jobs) != 1 {
		t.Fatalf("jobs = %v, want exactly one job", mapKeys(jobs))
	}
	if _, ok := jobs["check"]; !ok {
		t.Fatalf("jobs = %v, want job id check", mapKeys(jobs))
	}
	job, steps := ciCheckJob(t)
	if _, hasName := job["name"]; hasName {
		t.Error("job check must not set name, so its check context is check")
	}
	if runsOn, ok := job["runs-on"].(string); !ok || runsOn != "ubuntu-latest" {
		t.Errorf("jobs.check.runs-on = %v, want ubuntu-latest", job["runs-on"])
	}
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 30 {
		t.Errorf("jobs.check.timeout-minutes = %v, want 30", job["timeout-minutes"])
	}
	if _, hasStrategy := job["strategy"]; hasStrategy {
		t.Error("jobs.check must not have a strategy or matrix")
	}
	if _, hasMatrix := job["matrix"]; hasMatrix {
		t.Error("jobs.check must not have a matrix")
	}

	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	foundCheckout := false
	foundSetupGo := false
	for i, step := range steps {
		uses, hasUses := step["uses"].(string)
		if !hasUses {
			continue
		}
		if _, hasIf := step["if"]; hasIf && !isBootstrapGoCacheStep(step) && !isGoCacheSaveStep(step) {
			t.Errorf("uses step %d must not have an if, so it runs on both PRs and main pushes (except the Go cache bootstrap/save conditions)", i)
		}
		if !pinned.MatchString(uses) {
			t.Errorf("step %d uses %q, want a 40-character commit SHA pin", i, uses)
		}
		action := strings.SplitN(uses, "@", 2)[0]
		with := map[string]any{}
		if raw, ok := step["with"]; ok {
			with = stringMap(t, raw, "jobs.check.steps.with")
		}
		switch action {
		case "actions/checkout":
			foundCheckout = true
			if persist, ok := with["persist-credentials"].(bool); !ok || persist {
				t.Errorf("actions/checkout persist-credentials = %v, want false", with["persist-credentials"])
			}
		case "actions/setup-go":
			foundSetupGo = true
			if versionFile, ok := with["go-version-file"].(string); !ok || versionFile != "go.mod" {
				t.Errorf("actions/setup-go go-version-file = %v, want go.mod", with["go-version-file"])
			}
			if cache, ok := with["cache"].(bool); !ok || cache {
				t.Errorf("actions/setup-go cache = %v, want explicit false; the explicit Go cache steps own caching", with["cache"])
			}
		}
	}
	if !foundCheckout {
		t.Error("workflow does not use actions/checkout")
	}
	if !foundSetupGo {
		t.Error("workflow does not use actions/setup-go")
	}

	var runSteps []string
	raceIndex, lastRunIndex := -1, -1
	for i, step := range steps {
		run, ok := step["run"].(string)
		if !ok {
			continue
		}
		if step["uses"] != nil {
			t.Errorf("step %d has both run and uses", i)
		}
		run = strings.TrimSpace(run)
		runSteps = append(runSteps, run)
		lastRunIndex = i
		switch {
		case ciCheckRun(run):
			if _, hasIf := step["if"]; hasIf {
				t.Errorf("%q step must not have an if", run)
			}
			if timeout, ok := step["timeout-minutes"].(int); !ok || timeout != 10 {
				t.Errorf("%q timeout-minutes = %v, want 10", run, step["timeout-minutes"])
			}
		case run == "make race":
			raceIndex = i
			if guard, ok := step["if"].(string); !ok || guard != ciRaceGuard {
				t.Errorf("make race if = %v, want %q", step["if"], ciRaceGuard)
			}
			if timeout, ok := step["timeout-minutes"].(int); !ok || timeout != 18 {
				t.Errorf("make race timeout-minutes = %v, want 18", step["timeout-minutes"])
			}
		default:
			t.Errorf("unexpected run step %q; only the three make check steps then make race", run)
		}
	}
	// One cheap job: the three bounded make check steps on every run, then
	// make race on pushes to main.
	wantRunSteps := append(append([]string{}, ciCheckStepRuns...), "make race")
	if !ciLinesEqual(runSteps, wantRunSteps) {
		t.Errorf("run steps = %v, want exactly %v", runSteps, wantRunSteps)
	}
	if raceIndex < 0 || raceIndex != lastRunIndex {
		t.Errorf("step index race=%d last run step=%d, want make race last", raceIndex, lastRunIndex)
	}
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}
