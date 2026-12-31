package repotest

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	ciRaceGuard              = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
	workflowDraftGuard       = "github.event.pull_request.draft != true"
	workflowCancelInProgress = "${{ github.event_name == 'pull_request' }}"
	// PR runs share a group per PR so they supersede each other. Non-PR runs
	// fall back to github.run_id so every push to main has its own group: with
	// cancel-in-progress false GitHub still keeps only one pending run per
	// group and cancels a queued run when another enters the same group (#229).
	workflowConcurrencyGroup = "${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}"
	// GitHub reports a job skipped by a job-level `if:` as success, which would
	// satisfy a required status check on an untested head. Draft runs therefore
	// report under a different job name, and only non-draft runs report `check`
	// or `e2e` (#271 review B1, #268).
	workflowDraftCheckSkippedName     = "check-draft-skipped"
	workflowDraftE2ESkippedName       = "e2e-draft-skipped"
	workflowDraftE2EWebkitSkippedName = "e2e-webkit-draft-skipped"
	workflowCheckJobName              = "${{ github.event.pull_request.draft == true && 'check-draft-skipped' || 'check' }}"
	workflowE2EJobName                = "${{ github.event.pull_request.draft == true && 'e2e-draft-skipped' || 'e2e' }}"
	workflowE2EWebkitJobName          = "${{ github.event.pull_request.draft == true && 'e2e-webkit-draft-skipped' || 'e2e-webkit' }}"
)

var workflowPRTypes = []string{"opened", "synchronize", "reopened", "ready_for_review"}

func requirePRTypes(t *testing.T, config map[string]any, path string) {
	t.Helper()
	raw, ok := config["types"]
	if !ok {
		t.Errorf("%s missing types %v", path, workflowPRTypes)
		return
	}
	got := stringList(t, raw, path+".types")
	if !ciLinesEqual(got, workflowPRTypes) {
		t.Errorf("%s.types = %v, want %v", path, got, workflowPRTypes)
	}
}

func requireDraftGuard(t *testing.T, job map[string]any, path string) {
	t.Helper()
	guard, ok := job["if"].(string)
	if !ok || guard != workflowDraftGuard {
		t.Errorf("%s.if = %v, want %q", path, job["if"], workflowDraftGuard)
	}
}

// requireDraftSafeJobName pins a job's `name` expression so a draft run skipped
// by requireDraftGuard never reports under the live context name. A draft's
// skipped job is not green: GitHub reports skipped jobs as success, which would
// satisfy a required check on an untested head (#271 review B1).
func requireDraftSafeJobName(t *testing.T, job map[string]any, path, want, skippedName, liveName string) {
	t.Helper()
	if skippedName == liveName {
		t.Fatalf("test bug: %s skipped draft name %q equals live name", path, skippedName)
	}
	if !strings.Contains(want, "'"+skippedName+"'") || !strings.Contains(want, "'"+liveName+"'") {
		t.Fatalf("test bug: %s name expression %q lacks %q or %q", path, want, skippedName, liveName)
	}
	if !strings.Contains(want, "github.event.pull_request.draft == true") {
		t.Fatalf("test bug: %s name expression %q does not switch on a draft PR", path, want)
	}
	name, ok := job["name"].(string)
	if !ok || name != want {
		t.Errorf("%s.name = %v, want %q so a skipped draft run reports %q and only a real run reports %q", path, job["name"], want, skippedName, liveName)
	}
}

func requireWorkflowConcurrency(t *testing.T, concurrency map[string]any, path string) {
	t.Helper()
	group, ok := concurrency["group"].(string)
	if !ok {
		t.Fatalf("%s.group = %v, want a string", path, concurrency["group"])
	}
	if group != workflowConcurrencyGroup {
		t.Errorf("%s.group = %q, want %q (PR runs per PR; push/dispatch runs per run so a later merge never replaces a pending run)", path, group, workflowConcurrencyGroup)
	}
	cancel, ok := concurrency["cancel-in-progress"].(string)
	if !ok || cancel != workflowCancelInProgress {
		t.Errorf("%s.cancel-in-progress = %v, want %q", path, concurrency["cancel-in-progress"], workflowCancelInProgress)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func stringMap(t *testing.T, v any, path string) map[string]any {
	t.Helper()
	switch typed := v.(type) {
	case map[string]any:
		return typed
	case map[any]any:
		out := make(map[string]any, len(typed))
		for k, item := range typed {
			key, ok := k.(string)
			if !ok {
				t.Fatalf("%s has non-string key %v", path, k)
			}
			out[key] = item
		}
		return out
	default:
		t.Fatalf("%s is %T, want a mapping", path, v)
		return nil
	}
}

func stringList(t *testing.T, v any, path string) []string {
	t.Helper()
	items, ok := v.([]any)
	if !ok {
		t.Fatalf("%s is %T, want a list", path, v)
	}
	out := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok {
			t.Fatalf("%s[%d] is %T, want a string", path, i, item)
		}
		out[i] = s
	}
	return out
}

func ciWorkflow(t *testing.T) map[string]any {
	t.Helper()
	var workflow any
	if err := yaml.Unmarshal([]byte(readRepoFile(t, ".github/workflows/ci.yml")), &workflow); err != nil {
		t.Fatalf("parse .github/workflows/ci.yml: %v", err)
	}
	return stringMap(t, workflow, "workflow")
}

func ciCheckJob(t *testing.T) (map[string]any, []map[string]any) {
	t.Helper()
	doc := ciWorkflow(t)
	jobsRaw, ok := doc["jobs"]
	if !ok {
		t.Fatal("workflow missing jobs")
	}
	jobs := stringMap(t, jobsRaw, "jobs")
	jobRaw, ok := jobs["check"]
	if !ok {
		t.Fatalf("jobs = %v, want job id check", mapKeys(jobs))
	}
	job := stringMap(t, jobRaw, "jobs.check")
	stepsRaw, ok := job["steps"]
	if !ok {
		t.Fatal("jobs.check missing steps")
	}
	list, ok := stepsRaw.([]any)
	if !ok || len(list) == 0 {
		t.Fatalf("jobs.check.steps = %T, want a non-empty list", stepsRaw)
	}
	steps := make([]map[string]any, len(list))
	for i, raw := range list {
		steps[i] = stringMap(t, raw, fmt.Sprintf("jobs.check.steps[%d]", i))
	}
	return job, steps
}

// readDesign reads one area file from docs/design.
func readDesign(t *testing.T, name string) string {
	t.Helper()
	return readRepoFile(t, filepath.Join("docs", "design", name))
}

// allDesign joins every area file in docs/design. Stale-wording bans run on
// this so a banned phrase cannot survive in another area file.
func allDesign(t *testing.T) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(repoRoot(t), "docs", "design"))
	if err != nil {
		t.Fatalf("read docs/design: %v", err)
	}
	var b strings.Builder
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".md") {
			continue
		}
		b.WriteString(readDesign(t, entry.Name()))
		b.WriteString("\n")
	}
	return b.String()
}
