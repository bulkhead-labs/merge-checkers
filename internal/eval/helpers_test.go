package eval

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func testPolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{
		{ID: "ci-workflow-edits", Mode: engine.ModeRequired},
		{ID: "first-check", Mode: engine.ModeRequired},
	})
	p.Release.Approvers = []string{"per_00000000000000000000000000000001"}
	p.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {"internal/auth"},
		engine.ClassPrivileged: {".github/workflows"},
	}
	return p
}

func writeTestPrompt(t *testing.T, dir string) {
	t.Helper()
	prompt, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "eval", "testdata", "prompts", "first-check.md"))
	if err != nil {
		t.Fatalf("read test prompt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "prompt.md"), prompt, 0o644); err != nil {
		t.Fatalf("write test prompt: %v", err)
	}
}

func baseConfigMap(t *testing.T, dir string) map[string]any {
	t.Helper()
	writeTestPrompt(t, dir)
	return map[string]any{
		"v":      1,
		"policy": testPolicy(),
		"checks": []any{
			map[string]any{"id": "ci-workflow-edits", "kind": "rule"},
			map[string]any{"id": "first-check", "kind": "llm", "prompt": "prompt.md", "schema": "verdict-v1", "model": "fake"},
		},
		"models": map[string]any{
			"fake": map[string]any{
				"provider": "fake",
				"model":    "fake-v1",
				"default":  map[string]any{"verdict": "deny"},
				"by_case":  map[string]any{},
			},
		},
	}
}

func writeConfigMap(t *testing.T, path string, cfg any) string {
	t.Helper()
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func writeRawFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	writeRawFile(t, dst, data)
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		copyFile(t, path, target)
		return nil
	})
	if err != nil {
		t.Fatalf("copy %s: %v", src, err)
	}
}

// copyRepoCase copies one seeded case from the repo corpus into a temp corpus
// root under its class directory.
func copyRepoCase(t *testing.T, root, class, id string) string {
	t.Helper()
	src := filepath.Join(repoRoot(t), "evals", "seeded", class, id)
	dst := filepath.Join(root, class, id)
	copyDir(t, src, dst)
	return dst
}

func copySingleCaseCorpus(t *testing.T, class, id string) string {
	t.Helper()
	root := t.TempDir()
	copyRepoCase(t, root, class, id)
	return root
}

func editCaseJSON(t *testing.T, caseDir string, mutate func(string) string) {
	t.Helper()
	path := filepath.Join(caseDir, "case.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := mutate(string(data))
	if out == string(data) {
		t.Fatalf("case.json mutation changed nothing")
	}
	writeRawFile(t, path, []byte(out))
}

func fixtureDocFor(t *testing.T, cfg *Config, c Case, checkID string, response FixtureResponse) (string, FixtureDoc) {
	t.Helper()
	ch, ok := cfg.Check(checkID)
	if !ok {
		t.Fatalf("check %q not in config", checkID)
	}
	mc := cfg.Models[ch.ModelRef]
	in, err := BuildCaseInput(c, cfg.Policy, cfg.PolicyHash)
	if err != nil {
		t.Fatalf("BuildCaseInput: %v", err)
	}
	key := RequestKey(ch.ID, c.ID, mc.Model, ch.PromptHash, in.InputHash)
	doc := FixtureDoc{
		V:          1,
		Check:      ch.ID,
		Case:       c.ID,
		Model:      mc.Model,
		PromptHash: ch.PromptHash,
		InputHash:  in.InputHash,
		Response:   response,
	}
	return key, doc
}

func writeFixtureDoc(t *testing.T, fixturesDir, key string, doc FixtureDoc) string {
	t.Helper()
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	path := filepath.Join(fixturesDir, doc.Check, key+".json")
	writeRawFile(t, path, append(raw, '\n'))
	return path
}
