package repotest

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"go.yaml.in/yaml/v3"
)

const ciRaceGuard = "github.event_name == 'push' && github.ref == 'refs/heads/main'"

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
