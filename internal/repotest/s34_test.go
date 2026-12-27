package repotest

import (
	"regexp"
	"strings"
	"testing"
)

func TestS_34_1_PRRunsMakeCheckOnly(t *testing.T) {
	doc := ciWorkflow(t)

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
	requireWorkflowConcurrency(t, concurrency, "concurrency")

	jobsRaw, ok := doc["jobs"]
	if !ok {
		t.Fatal("workflow missing jobs")
	}
	jobs := stringMap(t, jobsRaw, "jobs")
	if len(jobs) != 1 || jobs["check"] == nil {
		t.Fatalf("jobs = %v, want exactly one job check", mapKeys(jobs))
	}
	job, steps := ciCheckJob(t)
	requireDraftGuard(t, job, "jobs.check")
	requireDraftSafeJobName(t, job, "jobs.check", workflowCheckJobName, workflowDraftCheckSkippedName, "check")

	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	seenChecks := map[string]bool{}
	var raceStep map[string]any
	for i, step := range steps {
		run, isRun := step["run"].(string)
		run = strings.TrimSpace(run)
		isRace := isRun && run == "make race"
		if !isRace && !isBootstrapGoCacheStep(step) && !isGoCacheSaveStep(step) {
			if _, hasIf := step["if"]; hasIf {
				t.Errorf("step %d (%s) has an if; every step other than make race and the Go cache bootstrap/save must run on PRs", i, run)
			}
		}
		if uses, ok := step["uses"].(string); ok {
			if !pinned.MatchString(uses) {
				t.Errorf("step %d uses %q, want a 40-character commit SHA pin", i, uses)
			}
		}
		if !isRun {
			continue
		}
		if isRace {
			if raceStep != nil {
				t.Error("workflow has more than one make race step")
			}
			raceStep = step
			guard, ok := step["if"].(string)
			if !ok {
				t.Error("make race step must be guarded so PR runs skip it")
			} else if !strings.Contains(guard, "github.event_name == 'push'") {
				t.Errorf("make race if = %q, want it to require github.event_name == 'push'", guard)
			} else if !strings.Contains(guard, "github.ref == 'refs/heads/main'") {
				t.Errorf("make race if = %q, want it to require main", guard)
			}
			continue
		}
		if !ciCheckRun(run) {
			t.Errorf("unexpected run step %q on the check workflow", run)
			continue
		}
		if seenChecks[run] {
			t.Errorf("workflow has more than one %q step", run)
		}
		seenChecks[run] = true
		if timeout, ok := step["timeout-minutes"].(int); !ok || timeout != 10 {
			t.Errorf("%q timeout-minutes = %v, want 10", run, step["timeout-minutes"])
		}
	}
	for _, cmd := range ciCheckStepRuns {
		if !seenChecks[cmd] {
			t.Fatalf("workflow has no %q step", cmd)
		}
	}
	if raceStep == nil {
		t.Fatal("workflow has no make race step")
	}
}

func TestS_34_2_MainPushRunsRaceWithHeadroom(t *testing.T) {
	job, steps := ciCheckJob(t)

	var checkSteps []map[string]any
	var raceStep map[string]any
	lastCheckIndex, raceIndex := -1, -1
	for i, step := range steps {
		run, ok := step["run"].(string)
		if !ok {
			continue
		}
		run = strings.TrimSpace(run)
		switch {
		case ciCheckRun(run):
			checkSteps = append(checkSteps, step)
			lastCheckIndex = i
		case run == "make race":
			raceStep = step
			raceIndex = i
		}
	}
	if len(checkSteps) != len(ciCheckStepRuns) {
		t.Fatalf("found %d check steps, want %d", len(checkSteps), len(ciCheckStepRuns))
	}
	if raceStep == nil {
		t.Fatal("workflow has no make race step")
	}
	if raceIndex < lastCheckIndex {
		t.Errorf("make race step index = %d, last check step = %d; want make race after every check step", raceIndex, lastCheckIndex)
	}
	if guard, ok := raceStep["if"].(string); !ok || guard != ciRaceGuard {
		t.Errorf("make race if = %v, want %q", raceStep["if"], ciRaceGuard)
	}
	maxCheckCap := 0
	for i, step := range checkSteps {
		cap, ok := step["timeout-minutes"].(int)
		if !ok {
			t.Fatalf("check step %d timeout-minutes = %v, want an integer", i, step["timeout-minutes"])
		}
		if cap <= 0 || cap > 10 {
			t.Errorf("check step %d timeout-minutes = %d, want 1..10", i, cap)
		}
		if cap > maxCheckCap {
			maxCheckCap = cap
		}
	}
	raceCap, ok := raceStep["timeout-minutes"].(int)
	if !ok || raceCap != 18 {
		t.Errorf("make race timeout-minutes = %v, want 18", raceStep["timeout-minutes"])
	}
	jobCap, ok := job["timeout-minutes"].(int)
	if !ok {
		t.Fatalf("jobs.check.timeout-minutes = %v, want an integer", job["timeout-minutes"])
	}

	// The job cap must cover the worst-case check step followed by race, and
	// leave headroom over a full step cap for setup and cache restore/save.
	const headroomMinutes = 5
	if jobCap < maxCheckCap+raceCap {
		t.Errorf("job timeout-minutes = %d, want at least the worst-case check step %d plus race %d = %d", jobCap, maxCheckCap, raceCap, maxCheckCap+raceCap)
	}
	if jobCap < maxCheckCap+headroomMinutes {
		t.Errorf("job timeout-minutes = %d, want at least max check step cap %d plus %d minutes headroom", jobCap, maxCheckCap, headroomMinutes)
	}
	if jobCap < raceCap+headroomMinutes {
		t.Errorf("job timeout-minutes = %d, want at least make race cap %d plus %d minutes headroom", jobCap, raceCap, headroomMinutes)
	}
}

func TestS_34_3_DocsExplainSplit(t *testing.T) {
	tech := readRepoFile(t, "docs/technical-design.md")
	where := sectionText(tech, "### Where the work runs")
	var row string
	for _, line := range strings.Split(where, "\n") {
		if strings.HasPrefix(line, "|") && strings.Contains(line, "`make check`") && strings.Contains(line, "push to `main`") {
			row = line
			break
		}
	}
	if row == "" {
		t.Fatal("technical-design.md Where the work runs has no make check on every PR and push to main row")
	}
	for _, want := range []string{"`make race`", "pushes to `main`", "30-minute cap", "18 minutes on `make race`", "about 10-12 minutes"} {
		if !strings.Contains(row, want) {
			t.Errorf("Where the work runs row missing %q: %s", want, row)
		}
	}
	if !strings.Contains(tech, "Why race runs only on `main`") {
		t.Error("technical-design.md missing the bullet explaining why race runs only on main")
	}
	changelog := sectionText(tech, "## Change log")
	foundChange := false
	for _, line := range strings.Split(changelog, "\n") {
		if strings.HasPrefix(line, "|") && strings.Contains(line, "#34") {
			foundChange = true
			break
		}
	}
	if !foundChange {
		t.Error("technical-design.md Change log has no row referencing #34")
	}

	agents := readRepoFile(t, "AGENTS.md")
	if !strings.Contains(agents, "pushes to `main`") {
		t.Error("AGENTS.md make race bullet does not say CI runs it on pushes to main")
	}
}

func TestS_34_4_NoExtraJobsMatrixOrSchedule(t *testing.T) {
	doc := ciWorkflow(t)

	triggersRaw, ok := doc["on"]
	if !ok {
		t.Fatal("workflow missing on trigger")
	}
	triggers := stringMap(t, triggersRaw, "on")
	if len(triggers) != 2 {
		t.Errorf("triggers = %v, want exactly pull_request and push", mapKeys(triggers))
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
		wantKeys := 1
		if name == "pull_request" {
			requirePRTypes(t, config, "on."+name)
			wantKeys = 2
		}
		if len(config) != wantKeys {
			t.Errorf("on.%s has keys %v, want %d", name, mapKeys(config), wantKeys)
		}
	}
	for _, forbidden := range []string{"schedule", "workflow_dispatch"} {
		if _, ok := triggers[forbidden]; ok {
			t.Errorf("workflow must not have trigger %q", forbidden)
		}
	}

	jobsRaw, ok := doc["jobs"]
	if !ok {
		t.Fatal("workflow missing jobs")
	}
	jobs := stringMap(t, jobsRaw, "jobs")
	if len(jobs) != 1 {
		t.Fatalf("jobs = %v, want exactly one job check (no second job)", mapKeys(jobs))
	}
	jobRaw, ok := jobs["check"]
	if !ok {
		t.Fatalf("jobs = %v, want job id check", mapKeys(jobs))
	}
	job := stringMap(t, jobRaw, "jobs.check")
	requireDraftGuard(t, job, "jobs.check")
	if _, ok := job["strategy"]; ok {
		t.Error("jobs.check must not have a strategy or matrix")
	}
	if _, ok := job["matrix"]; ok {
		t.Error("jobs.check must not have a matrix")
	}
	for _, key := range []string{"strategy", "matrix", "schedule"} {
		if _, ok := doc[key]; ok {
			t.Errorf("workflow must not have top-level %q", key)
		}
	}

	names, err := readDirNames(repoRoot(t) + "/.github/workflows")
	if err != nil {
		t.Fatalf("read .github/workflows: %v", err)
	}
	if len(names) != 3 || names[0] != "ci.yml" || names[1] != "e2e.yml" || names[2] != "mirror-e2e.yml" {
		t.Errorf(".github/workflows = %v, want ci.yml, path-filtered PR/main e2e.yml and optional manual-only mirror-e2e.yml", names)
	}
}

func sectionText(doc, heading string) string {
	start := strings.Index(doc, heading)
	if start < 0 {
		return ""
	}
	rest := doc[start+len(heading):]
	end := len(rest)
	for i := 0; i+3 < len(rest); i++ {
		if rest[i] == '\n' && rest[i+1] == '#' && rest[i+2] == '#' {
			end = i
			break
		}
	}
	return rest[:end]
}
