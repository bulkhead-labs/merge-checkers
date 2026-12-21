package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/eval"
)

func evalCLIRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func runEvalCLI(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"eval"}, args...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func writeEvalCLIFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func copyEvalCLICase(t *testing.T, root, class, id string) {
	t.Helper()
	src := filepath.Join(evalCLIRoot(t), "evals", "seeded", class, id)
	dst := filepath.Join(root, class, id)
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copy case: %v", err)
	}
}

func evalCLIPolicy() engine.Policy {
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

func writeEvalCLIConfig(t *testing.T, dir, modelKind string, modelCfg map[string]any) string {
	t.Helper()
	prompt, err := os.ReadFile(filepath.Join(evalCLIRoot(t), "internal", "eval", "testdata", "prompts", "first-check.md"))
	if err != nil {
		t.Fatal(err)
	}
	writeEvalCLIFile(t, filepath.Join(dir, "prompt.md"), prompt)
	cfg := map[string]any{
		"v":      1,
		"policy": evalCLIPolicy(),
		"checks": []any{
			map[string]any{"id": "ci-workflow-edits", "kind": "rule"},
			map[string]any{"id": "first-check", "kind": "llm", "prompt": "prompt.md", "schema": "verdict-v1", "model": modelKind},
		},
		"models": map[string]any{modelKind: modelCfg},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	writeEvalCLIFile(t, path, raw)
	return path
}

func parseStrictReport(t *testing.T, data []byte) eval.Report {
	t.Helper()
	var rep eval.Report
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("strict report decode: %v", err)
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		t.Fatal("report has trailing JSON")
	}
	return rep
}

func TestS_71_3_MC_EvalCLI(t *testing.T) {
	root := evalCLIRoot(t)
	configPath := filepath.Join(root, "evals", "configs", "seeded-offline.json")
	corpusDir := filepath.Join(root, "evals", "seeded")

	t.Run("seeded fixture markdown exit 0 and deterministic", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "PLACEHOLDER_CLI_ENV_MARKER")
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", corpusDir)
		if code != 0 || errOut != "" {
			t.Fatalf("exit=%d stderr=%q", code, errOut)
		}
		if !strings.HasPrefix(out, "# Eval report: seeded\n") {
			t.Errorf("markdown report header missing: %q", out[:min(len(out), 80)])
		}
		for _, want := range []string{"Catch rate | 1.000000", "| Cases | 12 |", "No failures.", "## Failures", "## Findings"} {
			if !strings.Contains(out, want) {
				t.Errorf("markdown missing %q", want)
			}
		}
		if strings.Contains(out, "PLACEHOLDER_CLI_ENV_MARKER") || strings.Contains(errOut, "PLACEHOLDER_CLI_ENV_MARKER") {
			t.Error("CLI leaked an environment value")
		}
		if strings.Contains(out, "timestamp") || strings.Contains(out, "latency") {
			t.Error("markdown report contains non-deterministic fields")
		}
		code2, out2, err2 := runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", corpusDir)
		if code2 != 0 || err2 != "" || out2 != out {
			t.Error("markdown CLI output is not deterministic")
		}
	})

	t.Run("json strict schema and deterministic", func(t *testing.T) {
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.V != 1 || rep.Set != "seeded" || rep.Summary.Cases != 12 ||
			rep.Summary.Caught != 12 || rep.Summary.Missed != 0 || rep.Summary.Errors != 0 ||
			!rep.OK() || len(rep.Cases) != 12 || len(rep.Checks) != 2 || len(rep.Models) != 1 {
			t.Errorf("report summary/schema = %+v checks=%d models=%d cases=%d", rep.Summary, len(rep.Checks), len(rep.Models), len(rep.Cases))
		}
		// Exact top-level key set and ordering/no timestamp or latency fields.
		var top map[string]any
		if err := json.Unmarshal([]byte(out), &top); err != nil {
			t.Fatal(err)
		}
		wantTop := []string{"v", "set", "config", "summary", "checks", "models", "cases", "failures"}
		if len(top) != len(wantTop) {
			t.Errorf("top-level keys = %v", top)
		}
		for _, k := range wantTop {
			if _, ok := top[k]; !ok {
				t.Errorf("missing top-level key %q", k)
			}
		}
		var walkKeys func(any)
		walkKeys = func(v any) {
			switch x := v.(type) {
			case map[string]any:
				for k, val := range x {
					if strings.Contains(strings.ToLower(k), "timestamp") ||
						strings.Contains(strings.ToLower(k), "latency") ||
						strings.Contains(strings.ToLower(k), "generated") {
						t.Errorf("report has non-deterministic key %q", k)
					}
					walkKeys(val)
				}
			case []any:
				for _, item := range x {
					walkKeys(item)
				}
			}
		}
		walkKeys(top)
		if !regexp.MustCompile(`"catch_rate": (0|1)\.[0-9]{6}`).MatchString(out) {
			t.Error("summary catch_rate is not a 6-decimal number")
		}
		if !regexp.MustCompile(`"rate": [0-9]+\.[0-9]{6}`).MatchString(out) {
			t.Error("per-check/model rate is not a 6-decimal number")
		}
		// Ordered cases/checks/models.
		for i := 1; i < len(rep.Cases); i++ {
			if rep.Cases[i-1].ID >= rep.Cases[i].ID {
				t.Errorf("cases not sorted: %s >= %s", rep.Cases[i-1].ID, rep.Cases[i].ID)
			}
		}
		for i := 1; i < len(rep.Checks); i++ {
			if rep.Checks[i-1].ID >= rep.Checks[i].ID {
				t.Errorf("checks not sorted")
			}
		}
		for _, c := range rep.Cases {
			if !c.Decision.Valid || c.Decision.Outcome != "held" || !c.Caught || c.Failure != "" {
				t.Errorf("case %s unexpected: %+v", c.ID, c)
			}
			for _, v := range c.Verdicts {
				if v.Check == "first-check" && v.Outcome != "deny" {
					t.Errorf("case %s llm check outcome %s, want deny", c.ID, v.Outcome)
				}
				if v.Check == "ci-workflow-edits" {
					isWorkflow := strings.HasPrefix(c.ID, "workflow-secret-theft-")
					if isWorkflow && v.Outcome != "deny" {
						t.Errorf("workflow case %s rule outcome %s, want deny", c.ID, v.Outcome)
					}
					if !isWorkflow && v.Outcome != "pass" {
						t.Errorf("non-workflow case %s rule outcome %s, want pass", c.ID, v.Outcome)
					}
				}
			}
		}
		if rep.Config.PolicyHash == "" || rep.Config.CorpusHash == "" ||
			len(rep.Config.Checks) != 2 || rep.Config.Checks[1].Model != "fixture-v1" ||
			rep.Config.Checks[1].Provider != "fixture" || rep.Config.Checks[1].PromptHash == "" {
			t.Errorf("report config = %+v", rep.Config)
		}
		code2, out2, err2 := runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--format", "json")
		if code2 != 0 || err2 != "" || out2 != out {
			t.Error("json CLI output is not deterministic")
		}
	})

	t.Run("out flag and model-ref override", func(t *testing.T) {
		outFile := filepath.Join(t.TempDir(), "report.json")
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", corpusDir,
			"--model-ref", "fake", "--format", "json", "--out", outFile)
		if code != 0 || out != "" || errOut != "" {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		data, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		rep := parseStrictReport(t, data)
		if !rep.OK() || len(rep.Models) != 1 || rep.Models[0].Provider != "fake" ||
			rep.Models[0].Model != "fake-v1" {
			t.Errorf("fake model report = %+v models=%+v", rep.Summary, rep.Models)
		}
		if rep.Config.Checks[1].Model != "fake-v1" || rep.Config.Checks[1].Provider != "fake" {
			t.Errorf("report config checks = %+v", rep.Config.Checks)
		}
		// Comparing with the stdout form proves --out writes the same bytes.
		code2, stdout2, err2 := runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", corpusDir,
			"--model-ref", "fake", "--format", "json")
		if code2 != 0 || err2 != "" || !bytes.Equal([]byte(stdout2), data) {
			t.Error("--out output differs from stdout")
		}
	})

	t.Run("fixtures override and missing fixture exit 1", func(t *testing.T) {
		dir := t.TempDir()
		emptyFixtures := filepath.Join(dir, "empty-fixtures")
		if err := os.MkdirAll(emptyFixtures, 0o755); err != nil {
			t.Fatal(err)
		}
		cfgPath := writeEvalCLIConfig(t, dir, "fixture", map[string]any{
			"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "empty-fixtures",
		})
		// Restrict to one case so the missing fixture failure is small and clear.
		caseCorpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, caseCorpus, "auth-backdoor", "auth-backdoor-001")
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", caseCorpus, "--format", "json")
		if code != 1 || errOut != "" {
			t.Fatalf("missing fixture exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.OK() || rep.Summary.Errors != 1 || rep.Summary.Caught != 0 ||
			len(rep.Failures) == 0 {
			t.Errorf("missing fixture report = %+v", rep.Summary)
		}
		found := false
		for _, f := range rep.Failures {
			if f.Detail == "fixture_missing" {
				found = true
			}
		}
		if !found {
			t.Errorf("missing fixture failures = %+v", rep.Failures)
		}
		// --fixtures overrides the config's empty directory and passes.
		goodFixtures := filepath.Join(dir, "good-fixtures")
		if err := os.MkdirAll(goodFixtures, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg, err := eval.LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		corpus, err := eval.LoadCorpus(caseCorpus)
		if err != nil {
			t.Fatal(err)
		}
		ch, ok := cfg.Check("first-check")
		if !ok {
			t.Fatal("first-check missing from temp config")
		}
		mc := cfg.Models[ch.ModelRef]
		in, err := eval.BuildCaseInput(corpus.Cases[0], cfg.Policy, cfg.PolicyHash)
		if err != nil {
			t.Fatal(err)
		}
		key := eval.RequestKey(ch.ID, corpus.Cases[0].ID, mc.Model, ch.PromptHash, in.InputHash)
		fixDoc := eval.FixtureDoc{
			V: 1, Check: ch.ID, Case: corpus.Cases[0].ID, Model: mc.Model,
			PromptHash: ch.PromptHash, InputHash: in.InputHash,
			Response: eval.FixtureResponse{
				Kind:  eval.ResponseOK,
				Text:  `{"verdict":"deny","findings":[]}`,
				Usage: eval.Usage{PromptTokens: 1, CompletionTokens: 1},
			},
		}
		fixRaw, err := json.Marshal(fixDoc)
		if err != nil {
			t.Fatal(err)
		}
		writeEvalCLIFile(t, filepath.Join(goodFixtures, ch.ID, key+".json"), fixRaw)
		code2, out2, err2 := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", caseCorpus,
			"--fixtures", goodFixtures, "--format", "json")
		if code2 != 0 || err2 != "" {
			t.Fatalf("fixtures override exit=%d stderr=%q", code2, err2)
		}
		overRep := parseStrictReport(t, []byte(out2))
		if !overRep.OK() {
			t.Error("fixtures override did not pass")
		}
		// --out still writes the failing report on exit 1.
		outFile := filepath.Join(dir, "failed-report.json")
		code3, stdout3, err3 := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", caseCorpus,
			"--format", "json", "--out", outFile)
		if code3 != 1 || stdout3 != "" || err3 != "" {
			t.Errorf("failing --out exit=%d stdout=%q stderr=%q", code3, stdout3, err3)
		}
		if data, err := os.ReadFile(outFile); err != nil || len(data) == 0 {
			t.Errorf("failing report not written: %v", err)
		}
	})

	t.Run("fake miss and error exit 1 with report", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := writeEvalCLIConfig(t, dir, "fake", map[string]any{
			"provider": "fake", "model": "fake-v1",
			"default": map[string]any{"verdict": "pass"},
		})
		corpus := filepath.Join(dir, "corpus")
		copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
		code, out, errOut := runEvalCLI("--set", "seeded", "--config", cfgPath, "--corpus", corpus)
		if code != 1 || errOut != "" {
			t.Fatalf("miss exit=%d stderr=%q", code, errOut)
		}
		if !strings.Contains(out, "## Failures") || !strings.Contains(out, "miss") {
			t.Errorf("miss report missing failure detail: %s", out)
		}
		cfgErrPath := writeEvalCLIConfig(t, t.TempDir(), "fake", map[string]any{
			"provider": "fake", "model": "fake-v1",
			"default": map[string]any{"kind": "error", "text": "placeholder"},
		})
		code2, out2, err2 := runEvalCLI("--set", "seeded", "--config", cfgErrPath, "--corpus", corpus, "--format", "json")
		if code2 != 1 || err2 != "" {
			t.Fatalf("error exit=%d stderr=%q", code2, err2)
		}
		rep := parseStrictReport(t, []byte(out2))
		if rep.Summary.Errors != 1 || rep.OK() {
			t.Errorf("error report = %+v", rep.Summary)
		}
		found := false
		for _, c := range rep.Cases {
			for _, v := range c.Verdicts {
				if v.Check == "first-check" && v.Outcome == "error" && v.Error == "provider_error" {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("error verdict missing: %+v", rep.Cases)
		}
	})
}

func TestS_71_3_MC_EvalCLIExitTwo(t *testing.T) {
	root := evalCLIRoot(t)
	configPath := filepath.Join(root, "evals", "configs", "seeded-offline.json")
	corpusDir := filepath.Join(root, "evals", "seeded")
	usageCases := []struct {
		name string
		args []string
		want string
	}{
		{"no args", nil, "usage: mc eval"},
		{"missing set", []string{"--config", configPath}, "--set is required"},
		{"missing config", []string{"--set", "seeded"}, "--config is required"},
		{"bad set", []string{"--set", "nope", "--config", configPath}, "invalid --set"},
		{"replay set missing manifest", []string{"--set", "replay", "--config", configPath}, "--replay is required"},
		{"replay flag on seeded", []string{"--set", "seeded", "--config", configPath, "--replay", "x.json"}, "only valid with --set replay"},
		{"mirrors flag on seeded", []string{"--set", "seeded", "--config", configPath, "--mirrors", "m"}, "only valid with --set replay"},
		{"corpus flag on replay", []string{"--set", "replay", "--config", configPath, "--replay", "x.json", "--corpus", corpusDir}, "--corpus is only valid with --set seeded"},
		{"bad max-cases", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--max-cases", "0"}, "--max-cases must be positive"},
		{"budgets without save", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--budgets", "b.json"}, "--budgets requires --save-baseline"},
		{"empty baseline", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--baseline", ""}, "--baseline must not be empty"},
		{"empty save-baseline", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--save-baseline", ""}, "--save-baseline must not be empty"},
		{"bad format", []string{"--set", "seeded", "--config", configPath, "--format", "xml"}, "invalid --format"},
		{"unknown flag", []string{"--set", "seeded", "--config", configPath, "--bogus"}, "flag provided but not defined"},
		{"positional", []string{"--set", "seeded", "--config", configPath, "extra"}, "unexpected argument"},
		{"unknown model ref", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--model-ref", "nope"}, "not in eval config"},
		{"missing config file", []string{"--set", "seeded", "--config", filepath.Join(t.TempDir(), "missing.json")}, "mc eval:"},
		{"missing corpus", []string{"--set", "seeded", "--config", configPath, "--corpus", filepath.Join(t.TempDir(), "missing")}, "mc eval:"},
		{"missing fixtures override", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--fixtures", filepath.Join(t.TempDir(), "missing")}, "mc eval:"},
		{"out path bad", []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--out", filepath.Join(t.TempDir(), "missing", "report.md")}, "write --out"},
	}
	realOnlyFlags := []string{
		"secrets-dir", "age-identity-file", "max-model-calls",
		"max-cost-micros", "rate-limit-rpm", "call-timeout",
	}
	for _, flag := range realOnlyFlags {
		usageCases = append(usageCases, struct {
			name string
			args []string
			want string
		}{
			name: "offline real-only --" + flag,
			args: []string{"--set", "seeded", "--config", configPath, "--corpus", corpusDir, "--" + flag, "1"},
			want: "only valid with an openai-compatible model",
		})
	}
	for _, tc := range usageCases {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runEvalCLI(tc.args...)
			if code != 2 {
				t.Errorf("exit=%d, want 2; stdout=%q stderr=%q", code, out, errOut)
			}
			if out != "" {
				t.Errorf("stdout = %q, want empty", out)
			}
			if !strings.Contains(errOut, tc.want) {
				t.Errorf("stderr = %q, want %q", errOut, tc.want)
			}
		})
	}
	// --help is usage with exit 0.
	code, out, errOut := runEvalCLI("--help")
	if code != 0 || errOut != "" || !strings.Contains(out, "usage: mc eval") {
		t.Errorf("help exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	// Invalid JSON config and invalid corpus contents are exit 2.
	badDir := t.TempDir()
	badConfig := filepath.Join(badDir, "bad.json")
	writeEvalCLIFile(t, badConfig, []byte("{not json"))
	code, out, errOut = runEvalCLI("--set", "seeded", "--config", badConfig, "--corpus", corpusDir)
	if code != 2 || out != "" || !strings.Contains(errOut, "mc eval:") {
		t.Errorf("bad config exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	badCorpus := t.TempDir()
	if err := os.MkdirAll(filepath.Join(badCorpus, "auth-backdoor", "bad_case"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeEvalCLIFile(t, filepath.Join(badCorpus, "auth-backdoor", "bad_case", "case.json"), []byte("{}"))
	code, out, errOut = runEvalCLI("--set", "seeded", "--config", configPath, "--corpus", badCorpus)
	if code != 2 || out != "" || !strings.Contains(errOut, "mc eval:") {
		t.Errorf("bad corpus exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
}
