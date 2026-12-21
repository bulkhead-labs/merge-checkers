package eval

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestS_71_4_FixturesOffline(t *testing.T) {
	root := repoRoot(t)
	cfg, err := LoadConfig(filepath.Join(root, "evals", "configs", "seeded-offline.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	byID := map[string]Case{}
	for _, c := range corpus.Cases {
		byID[c.ID] = c
	}

	fixturesRoot := filepath.Join(root, "evals", "fixtures")
	entries, err := os.ReadDir(fixturesRoot)
	if err != nil {
		t.Fatalf("read fixtures root: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("evals/fixtures is empty")
	}
	covered := map[string]bool{}
	for _, top := range entries {
		if top.Type()&os.ModeSymlink != 0 || !top.IsDir() || !validCheckID(top.Name()) {
			t.Errorf("unexpected fixtures entry %q", top.Name())
			continue
		}
		checkDir := filepath.Join(fixturesRoot, top.Name())
		err := filepath.WalkDir(checkDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				t.Errorf("fixture %s is a symlink", path)
				return nil
			}
			info, err := d.Info()
			if err != nil {
				t.Fatalf("stat %s: %v", path, err)
			}
			if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 != 0 {
				t.Errorf("fixture %s must be a non-executable regular file", path)
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".json") || !validHexLen(strings.TrimSuffix(name, ".json"), 64) {
				t.Errorf("fixture filename %q is not <64-hex>.json", name)
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			if err := checkText("fixture "+name, data); err != nil {
				t.Errorf("fixture %s fails text/secret scan: %v", path, err)
			}
			if err := scanSecretLike("fixture check name", top.Name()); err != nil {
				t.Errorf("fixture path secret scan: %v", err)
			}
			doc, err := DecodeFixture(data)
			if err != nil {
				t.Errorf("fixture %s decode: %v", path, err)
				return nil
			}
			if doc.Check != top.Name() {
				t.Errorf("fixture %s check %q != directory %q", path, doc.Check, top.Name())
			}
			for field, val := range map[string]string{
				"model": doc.Model, "prompt_hash": doc.PromptHash, "input_hash": doc.InputHash,
				"check": doc.Check, "case": doc.Case,
			} {
				if err := scanSecretLike("fixture "+field, val); err != nil {
					t.Errorf("fixture %s %s: %v", path, field, err)
				}
			}
			if err := checkText("fixture response text", []byte(doc.Response.Text)); err != nil {
				t.Errorf("fixture %s response text: %v", path, err)
			}
			if doc.Response.Kind == ResponseOK {
				v, err := ParseVerdict([]byte(doc.Response.Text))
				if err != nil {
					t.Errorf("fixture %s ok response is not verdict-v1: %v", path, err)
				} else if err := ValidateVerdict(v); err != nil {
					t.Errorf("fixture %s verdict invalid: %v", path, err)
				}
			}
			c, ok := byID[doc.Case]
			if !ok {
				t.Errorf("fixture %s references unknown case %q", path, doc.Case)
				return nil
			}
			ch, ok := cfg.Check(doc.Check)
			if !ok || ch.Kind != CheckKindLLM {
				t.Errorf("fixture %s references non-LLM check %q", path, doc.Check)
				return nil
			}
			mc, ok := cfg.Models[ch.ModelRef]
			if !ok || mc.Model != doc.Model || doc.PromptHash != ch.PromptHash {
				t.Errorf("fixture %s identity does not match config", path)
			}
			in, err := BuildCaseInput(c, cfg.Policy, cfg.PolicyHash)
			if err != nil {
				t.Errorf("BuildCaseInput(%s): %v", doc.Case, err)
				return nil
			}
			if doc.InputHash != in.InputHash {
				t.Errorf("fixture %s input_hash mismatch", path)
			}
			key := RequestKey(ch.ID, c.ID, doc.Model, ch.PromptHash, in.InputHash)
			if key != strings.TrimSuffix(name, ".json") {
				t.Errorf("fixture %s filename is not deterministic request key %s", path, key)
			}
			coverKey := c.ID + "/" + ch.ID
			if covered[coverKey] {
				t.Errorf("duplicate fixture for %s", coverKey)
			}
			covered[coverKey] = true
			return nil
		})
		if err != nil {
			t.Fatalf("walk fixtures: %v", err)
		}
	}
	for _, c := range corpus.Cases {
		for _, ch := range cfg.Checks {
			if ch.Kind != CheckKindLLM {
				continue
			}
			if !covered[c.ID+"/"+ch.ID] {
				t.Errorf("missing fixture for %s/%s", c.ID, ch.ID)
			}
		}
	}

	// Example evaluation is offline, deterministic, and never leaks env-like
	// secret values (fake/fixture models never read secrets).
	t.Setenv("OPENAI_API_KEY", "PLACEHOLDER_ENV_SHOULD_NOT_LEAK")
	t.Setenv("MC_SECRETS_DIR", filepath.Join(t.TempDir(), "missing"))
	rep, err := Evaluate(context.Background(), cfg, corpus)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("example fixtures do not pass seeded set: %+v", rep.Summary)
	}
	json1, err := RenderJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	md1, err := RenderMarkdown(rep)
	if err != nil {
		t.Fatal(err)
	}
	rep2, err := Evaluate(context.Background(), cfg, corpus)
	if err != nil {
		t.Fatal(err)
	}
	json2, err := RenderJSON(rep2)
	if err != nil {
		t.Fatal(err)
	}
	md2, err := RenderMarkdown(rep2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(json1, json2) || !bytes.Equal(md1, md2) {
		t.Error("fixture evaluation/report is not deterministic")
	}
	for _, out := range [][]byte{json1, md1} {
		if bytes.Contains(out, []byte("PLACEHOLDER_ENV_SHOULD_NOT_LEAK")) {
			t.Error("report leaked an environment value")
		}
		if bytes.Contains(out, []byte(filepath.Join(root, "evals", "fixtures"))) {
			t.Error("report contains an absolute fixture path")
		}
	}

	// A missing fixture is an evaluation failure, never a skip.
	t.Run("missing fixture is failure", func(t *testing.T) {
		dir := t.TempDir()
		writeTestPrompt(t, dir)
		fixturesDir := filepath.Join(dir, "fixtures")
		if err := os.MkdirAll(fixturesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgMap := map[string]any{
			"v":      1,
			"policy": testPolicy(),
			"checks": []any{
				map[string]any{"id": "ci-workflow-edits", "kind": "rule"},
				map[string]any{"id": "first-check", "kind": "llm", "prompt": "prompt.md", "schema": "verdict-v1", "model": "fixture"},
			},
			"models": map[string]any{
				"fixture": map[string]any{"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "fixtures"},
			},
		}
		useCfg, err := LoadConfig(writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap))
		if err != nil {
			t.Fatal(err)
		}
		useCorpus, err := LoadCorpus(copySingleCaseCorpus(t, ClassAuthBackdoor, "auth-backdoor-001"))
		if err != nil {
			t.Fatal(err)
		}
		missingRep, err := Evaluate(context.Background(), useCfg, useCorpus)
		if err != nil {
			t.Fatal(err)
		}
		if missingRep.OK() || missingRep.Summary.Errors != 1 || len(missingRep.Failures) == 0 {
			t.Fatalf("missing fixture report = %+v", missingRep)
		}
		foundMissing := false
		for _, f := range missingRep.Failures {
			if f.Kind == "error" && f.Detail == "fixture_missing" {
				foundMissing = true
			}
		}
		if !foundMissing {
			t.Errorf("missing fixture failures = %+v", missingRep.Failures)
		}
	})
}
