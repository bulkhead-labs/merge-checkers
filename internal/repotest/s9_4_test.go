package repotest

import (
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestS_9_4_CIWorkflowIsOneCheapCheckJob(t *testing.T) {
	var workflow any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github/workflows/ci.yml")), &workflow); err != nil {
		t.Fatalf("parse .github/workflows/ci.yml: %v", err)
	}
	doc := stringMap(t, workflow, "workflow")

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
	jobRaw, ok := jobs["check"]
	if !ok {
		t.Fatalf("jobs = %v, want job id check", mapKeys(jobs))
	}
	job := stringMap(t, jobRaw, "jobs.check")
	if _, hasName := job["name"]; hasName {
		t.Error("job check must not set name, so its check context is check")
	}
	if runsOn, ok := job["runs-on"].(string); !ok || runsOn != "ubuntu-latest" {
		t.Errorf("jobs.check.runs-on = %v, want ubuntu-latest", job["runs-on"])
	}
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 10 {
		t.Errorf("jobs.check.timeout-minutes = %v, want 10", job["timeout-minutes"])
	}
	if _, hasStrategy := job["strategy"]; hasStrategy {
		t.Error("jobs.check must not have a strategy or matrix")
	}
	if _, hasMatrix := job["matrix"]; hasMatrix {
		t.Error("jobs.check must not have a matrix")
	}

	stepsRaw, ok := job["steps"]
	if !ok {
		t.Fatal("jobs.check missing steps")
	}
	steps, ok := stepsRaw.([]any)
	if !ok || len(steps) == 0 {
		t.Fatalf("jobs.check.steps = %T, want a non-empty list", stepsRaw)
	}

	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	foundCheckout := false
	foundSetupGo := false
	for i, stepRaw := range steps {
		step := stringMap(t, stepRaw, "jobs.check.steps")
		uses, hasUses := step["uses"].(string)
		if !hasUses {
			continue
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
			if cache, ok := with["cache"].(bool); ok && !cache {
				t.Error("actions/setup-go must keep its default module cache")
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
	for i, stepRaw := range steps {
		step := stringMap(t, stepRaw, "jobs.check.steps")
		if run, ok := step["run"].(string); ok {
			runSteps = append(runSteps, strings.TrimSpace(run))
			if step["uses"] != nil {
				t.Errorf("step %d has both run and uses", i)
			}
		}
	}
	// One cheap job: make check, then the race detector (CI-only on the build
	// VM); no other shell steps.
	if len(runSteps) == 0 || runSteps[0] != "make check" {
		t.Errorf("run steps = %v, want make check first", runSteps)
	}
	if len(runSteps) > 2 || (len(runSteps) == 2 && runSteps[1] != "make race") {
		t.Errorf("run steps = %v, want only make check and optionally make race after it", runSteps)
	}
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}
