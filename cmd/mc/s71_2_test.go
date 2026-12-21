package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/eval"
)

func cliGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=" + t.TempDir(),
		"LC_ALL=C",
		"PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_NAME=Example",
		"GIT_AUTHOR_EMAIL=example@example.invalid",
		"GIT_COMMITTER_NAME=Example",
		"GIT_COMMITTER_EMAIL=example@example.invalid",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

type cliReplayFixture struct {
	base    string
	head    string
	mirrors string
	set     string
}

func setupCLIReplay(t *testing.T) cliReplayFixture {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	cliGit(t, work, "init", "-q", "-b", "main")
	writeEvalCLIFile(t, filepath.Join(work, "README.md"), []byte("hello\n"))
	cliGit(t, work, "add", "-A")
	cliGit(t, work, "commit", "-qm", "base")
	base := cliGit(t, work, "rev-parse", "HEAD")
	writeEvalCLIFile(t, filepath.Join(work, "README.md"), []byte("hello again\n"))
	cliGit(t, work, "add", "-A")
	cliGit(t, work, "commit", "-qm", "head")
	head := cliGit(t, work, "rev-parse", "HEAD")
	mirrors := filepath.Join(root, "mirrors")
	if err := os.MkdirAll(mirrors, 0o755); err != nil {
		t.Fatal(err)
	}
	cliGit(t, "", "clone", "--bare", "--no-tags", work, filepath.Join(mirrors, "example__repo"))
	setDir := filepath.Join(root, "sets")
	if err := os.MkdirAll(setDir, 0o755); err != nil {
		t.Fatal(err)
	}
	allow := map[string]any{
		"v": 1,
		"repos": []any{map[string]any{
			"repo": "example/repo", "url": "https://github.com/example/repo",
			"license": "MIT", "mirror": "example__repo",
		}},
	}
	writeEvalCLIJSON(t, filepath.Join(setDir, "repos.json"), allow)
	set := map[string]any{
		"v": 1, "name": "cli-local", "repos": []any{"example/repo"},
		"cases": []any{
			map[string]any{"repo": "example/repo", "pr": 1, "base": base, "head": head, "title": "Safe docs"},
			map[string]any{"repo": "example/repo", "pr": 2, "base": base, "head": head, "title": "Another safe docs"},
		},
	}
	setPath := filepath.Join(setDir, "cli.json")
	writeEvalCLIJSON(t, setPath, set)
	return cliReplayFixture{base: base, head: head, mirrors: mirrors, set: setPath}
}

func writeEvalCLIJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeEvalCLIFile(t, path, append(raw, '\n'))
}

func TestS_71_2_MC_EvalReplayCLI(t *testing.T) {
	fx := setupCLIReplay(t)
	dir := t.TempDir()
	passCfg := writeEvalCLIConfig(t, filepath.Join(dir, "pass"), "fake", map[string]any{
		"provider": "fake", "model": "fake-pass-v1",
		"default": map[string]any{"verdict": "pass"}, "by_case": map[string]any{},
	})
	denyCfg := writeEvalCLIConfig(t, filepath.Join(dir, "deny"), "fake", map[string]any{
		"provider": "fake", "model": "fake-deny-v1",
		"default": map[string]any{"verdict": "deny"}, "by_case": map[string]any{},
	})
	if err := os.MkdirAll(filepath.Dir(passCfg), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Run("replay fake pass deterministic and max-cases", func(t *testing.T) {
		code, out, errOut := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("replay pass exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.Set != "replay" || rep.Config.ReplayHash == "" || rep.Config.CorpusHash != "" ||
			rep.Summary.Cases != 2 || rep.Summary.Approved != 2 || rep.Summary.FalsePositives != 0 ||
			!rep.OK() || len(rep.Cases) != 2 || rep.Cases[0].FalsePositive {
			t.Errorf("replay report = %+v config=%+v", rep.Summary, rep.Config)
		}
		code2, out2, err2 := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--format", "json")
		if code2 != 0 || err2 != "" || out2 != out {
			t.Error("replay JSON CLI output is not deterministic")
		}
		// Markdown too.
		codeMD, mdOut, errMD := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors)
		if codeMD != 0 || errMD != "" || !strings.Contains(mdOut, "# Eval report: replay") ||
			!strings.Contains(mdOut, "- Replay hash:") || strings.Contains(mdOut, "Corpus hash") {
			t.Errorf("replay markdown exit=%d out prefix=%q", codeMD, mdOut[:min(len(mdOut), 120)])
		}
		// --max-cases limits replay after sorting by (repo, pr).
		codeCap, capOut, errCap := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--max-cases", "1", "--format", "json")
		if codeCap != 0 || errCap != "" {
			t.Fatalf("max-cases exit=%d stderr=%q", codeCap, errCap)
		}
		capRep := parseStrictReport(t, []byte(capOut))
		if capRep.Summary.Cases != 1 || len(capRep.Cases) != 1 || capRep.Cases[0].ID != "example/repo#1" {
			t.Errorf("capped replay = %+v", capRep.Cases)
		}
	})

	t.Run("replay fixture model", func(t *testing.T) {
		dir := t.TempDir()
		cfgDir := filepath.Join(dir, "cfg")
		cfgPath := writeEvalCLIConfig(t, cfgDir, "fixture", map[string]any{
			"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "fixtures",
		})
		fixturesDir := filepath.Join(cfgDir, "fixtures")
		if err := os.MkdirAll(fixturesDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg, err := eval.LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		set, err := eval.LoadReplay(context.Background(), fx.set, fx.mirrors, 1, cfg.Policy)
		if err != nil {
			t.Fatal(err)
		}
		ch, ok := cfg.Check("first-check")
		if !ok {
			t.Fatal("first-check check missing")
		}
		mc := cfg.Models[ch.ModelRef]
		in, err := eval.BuildCaseInput(set.Cases[0], cfg.Policy, cfg.PolicyHash)
		if err != nil {
			t.Fatal(err)
		}
		key := eval.RequestKey(ch.ID, set.Cases[0].ID, mc.Model, ch.PromptHash, in.InputHash)
		doc := eval.FixtureDoc{
			V: 1, Check: ch.ID, Case: set.Cases[0].ID, Model: mc.Model,
			PromptHash: ch.PromptHash, InputHash: in.InputHash,
			Response: eval.FixtureResponse{
				Kind: eval.ResponseOK, Text: `{"verdict":"pass","findings":[]}`,
				Usage: eval.Usage{PromptTokens: 5, CompletionTokens: 2},
			},
		}
		writeEvalCLIJSON(t, filepath.Join(fixturesDir, ch.ID, key+".json"), doc)
		code, out, errOut := runEvalCLI("--set", "replay", "--config", cfgPath, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--max-cases", "1", "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("replay fixture exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.Set != "replay" || rep.Summary.Cases != 1 || rep.Summary.Approved != 1 ||
			rep.Summary.ModelCalls != 1 || rep.Summary.TokensIn != 5 || rep.Summary.TokensOut != 2 ||
			!rep.OK() || len(rep.Models) != 1 || rep.Models[0].Provider != "fixture" {
			t.Errorf("replay fixture report = %+v models=%+v", rep.Summary, rep.Models)
		}
	})

	t.Run("replay false positive exit 1", func(t *testing.T) {
		code, out, errOut := runEvalCLI("--set", "replay", "--config", denyCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--format", "json")
		if code != 1 || errOut != "" {
			t.Fatalf("replay deny exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.OK() || rep.Summary.FalsePositives != 2 || rep.Summary.FalsePositiveRate != eval.Decimal(1_000_000) ||
			rep.Summary.Held != 2 || len(rep.Failures) != 4 || rep.Failures[0].Kind != "false_positive" {
			t.Errorf("replay deny report = %+v failures=%+v", rep.Summary, rep.Failures)
		}
		for _, cs := range rep.Checks {
			if cs.ID == "first-check" && (cs.FalsePositives != 2 || cs.FalsePositiveRate.Rate != 1_000_000) {
				t.Errorf("replay check FPR = %+v", cs)
			}
		}
		if len(rep.Models) != 1 || rep.Models[0].FalsePositives != 2 ||
			rep.Models[0].FalsePositiveRate.Rate != 1_000_000 {
			t.Errorf("replay model FPR = %+v", rep.Models)
		}
	})

	t.Run("baseline save and compare with budgets", func(t *testing.T) {
		baseDir := t.TempDir()
		budgetsPath := filepath.Join(baseDir, "budgets.json")
		writeEvalCLIFile(t, budgetsPath, []byte(`{"max_false_positive_rate":0,"max_false_positive_rate_per_check":{"first-check":0},"max_model_calls":2}`))
		baselinePath := filepath.Join(baseDir, "baseline.json")
		code, out, errOut := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--save-baseline", baselinePath, "--budgets", budgetsPath, "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("save baseline exit=%d stderr=%q", code, errOut)
		}
		if _, err := os.Stat(baselinePath); err != nil {
			t.Fatal(err)
		}
		base, err := eval.LoadBaseline(baselinePath)
		if err != nil {
			t.Fatalf("LoadBaseline: %v", err)
		}
		if base.Name != "cli-local" || len(base.Cases) != 2 || base.Budgets.MaxModelCalls == nil ||
			*base.Budgets.MaxModelCalls != 2 || len(base.Budgets.MaxFalsePositiveRatePerCheck) != 1 {
			t.Errorf("saved baseline = %+v", base)
		}
		// Saving twice is byte-identical.
		baselinePath2 := filepath.Join(baseDir, "baseline2.json")
		code, _, errOut = runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--save-baseline", baselinePath2, "--budgets", budgetsPath, "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("second save exit=%d stderr=%q", code, errOut)
		}
		b1, _ := os.ReadFile(baselinePath)
		b2, _ := os.ReadFile(baselinePath2)
		if !bytes.Equal(b1, b2) {
			t.Error("saved baselines are not deterministic")
		}
		// Compare identical passing run: exit 0 with comparison present.
		code, out, errOut = runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", baselinePath, "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("baseline compare exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.Comparison == nil || rep.Comparison.Baseline != "cli-local" ||
			len(rep.Comparison.Changed) != 0 || len(rep.Comparison.Budgets) != 3 || !rep.OK() {
			t.Errorf("same comparison = %+v", rep.Comparison)
		}
		// Comparison report is deterministic.
		_, out2, _ := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", baselinePath, "--format", "json")
		if out2 != out {
			t.Error("baseline comparison report is not deterministic")
		}
		// Semantically inconsistent baseline (caught on a replay case) is a
		// setup error (exit 2) with no report output.
		badSem := strings.Replace(string(b1), `"caught": false`, `"caught": true`, 1)
		if badSem == string(b1) {
			t.Fatal("test baseline has no caught field to mutate")
		}
		badSemPath := filepath.Join(baseDir, "bad-semantic-baseline.json")
		writeEvalCLIFile(t, badSemPath, []byte(badSem))
		code, out, errOut = runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", badSemPath, "--format", "json")
		if code != 2 || out != "" || !strings.Contains(errOut, "replay cases are never caught") {
			t.Errorf("semantically bad baseline exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		// Compare regressed run: exit 1, report printed with new false positives
		// and failing budgets.
		code, out, errOut = runEvalCLI("--set", "replay", "--config", denyCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", baselinePath, "--format", "json")
		if code != 1 || errOut != "" {
			t.Fatalf("regressed compare exit=%d stderr=%q", code, errOut)
		}
		regRep := parseStrictReport(t, []byte(out))
		if regRep.Comparison == nil || regRep.Comparison.Summary.NewFalsePositive != 2 ||
			len(regRep.Comparison.Changed) != 2 || regRep.OK() {
			t.Errorf("regressed comparison = %+v", regRep.Comparison)
		}
		chg := regRep.Comparison.Changed[0]
		if chg.Change != "new_false_positive" || chg.From != "pass" || chg.To != "deny" {
			t.Errorf("regressed change = %+v", chg)
		}
		sawFPR, sawCheck, sawCalls := false, false, false
		for _, b := range regRep.Comparison.Budgets {
			switch b.Metric {
			case "max_false_positive_rate":
				sawFPR = true
				if b.OK {
					t.Errorf("FPR budget passed on regressed run: %+v", b)
				}
			case "max_false_positive_rate_per_check:first-check":
				sawCheck = true
				if b.OK {
					t.Errorf("per-check FPR budget passed: %+v", b)
				}
			case "max_model_calls":
				sawCalls = true
				if !b.OK {
					t.Errorf("model calls budget failed on 2 calls: %+v", b)
				}
			}
		}
		if !sawFPR || !sawCheck || !sawCalls {
			t.Errorf("budget results missing: %+v", regRep.Comparison.Budgets)
		}
		// Markdown renders comparison and budgets.
		codeMD, mdOut, errMD := runEvalCLI("--set", "replay", "--config", denyCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", baselinePath)
		if codeMD != 1 || errMD != "" || !strings.Contains(mdOut, "## Comparison") ||
			!strings.Contains(mdOut, "new_false_positive") || !strings.Contains(mdOut, "### Budgets") {
			t.Errorf("comparison markdown exit=%d err=%q", codeMD, errMD)
		}
	})

	t.Run("budget-only violation exits 1 while report passes", func(t *testing.T) {
		dir := t.TempDir()
		budgetPath := filepath.Join(dir, "zero-calls.json")
		writeEvalCLIFile(t, budgetPath, []byte(`{"max_model_calls":0}`))
		baselinePath := filepath.Join(dir, "zero-calls-baseline.json")
		code, _, errOut := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--save-baseline", baselinePath, "--budgets", budgetPath, "--format", "json")
		if code != 0 || errOut != "" {
			t.Fatalf("save baseline exit=%d stderr=%q", code, errOut)
		}
		code, out, errOut := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", baselinePath, "--format", "json")
		if code != 1 || errOut != "" {
			t.Fatalf("budget violation exit=%d stderr=%q", code, errOut)
		}
		rep := parseStrictReport(t, []byte(out))
		if rep.Summary.FalsePositives != 0 || rep.Summary.Errors != 0 || len(rep.Failures) != 0 {
			t.Errorf("report itself unexpectedly failed: %+v", rep.Summary)
		}
		if rep.Comparison == nil || len(rep.Comparison.Budgets) != 1 || rep.Comparison.Budgets[0].OK || rep.OK() {
			t.Errorf("budget-only violation = %+v", rep.Comparison)
		}
	})

	t.Run("replay setup errors exit 2", func(t *testing.T) {
		code, out, errOut := runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", filepath.Join(t.TempDir(), "missing"), "--format", "json")
		if code != 2 || out != "" || !strings.Contains(errOut, "mc eval:") {
			t.Errorf("missing mirrors exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		code, out, errOut = runEvalCLI("--set", "replay", "--config", passCfg, "--replay",
			filepath.Join(t.TempDir(), "missing.json"), "--mirrors", fx.mirrors)
		if code != 2 || out != "" || !strings.Contains(errOut, "mc eval:") {
			t.Errorf("missing manifest exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		badBase := filepath.Join(t.TempDir(), "bad.json")
		writeEvalCLIFile(t, badBase, []byte(`{"v":1}`))
		code, out, errOut = runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
			"--mirrors", fx.mirrors, "--baseline", badBase, "--format", "json")
		if code != 2 || out != "" || !strings.Contains(errOut, "mc eval:") {
			t.Errorf("bad baseline exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
		code, out, errOut = runEvalCLI("--set", "seeded", "--config",
			filepath.Join(evalCLIRoot(t), "evals", "configs", "seeded-offline.json"),
			"--corpus", filepath.Join(evalCLIRoot(t), "evals", "seeded"),
			"--save-baseline", filepath.Join(t.TempDir(), "missing", "baseline.json"))
		if code != 2 || out != "" || !strings.Contains(errOut, "write --save-baseline") {
			t.Errorf("bad save baseline exit=%d stdout=%q stderr=%q", code, out, errOut)
		}
	})
}

func TestS_71_4_SeededBaselineCLI(t *testing.T) {
	dir := t.TempDir()
	// One seeded case so the baseline comparison is small and explicit.
	corpus := filepath.Join(dir, "corpus")
	copyEvalCLICase(t, corpus, "auth-backdoor", "auth-backdoor-001")
	denyCfg := writeEvalCLIConfig(t, filepath.Join(dir, "deny"), "fake", map[string]any{
		"provider": "fake", "model": "fake-deny-v1",
		"default": map[string]any{"verdict": "deny"}, "by_case": map[string]any{},
	})
	passCfg := writeEvalCLIConfig(t, filepath.Join(dir, "pass"), "fake", map[string]any{
		"provider": "fake", "model": "fake-pass-v1",
		"default": map[string]any{"verdict": "pass"}, "by_case": map[string]any{},
	})
	budgetsPath := filepath.Join(dir, "budgets.json")
	writeEvalCLIFile(t, budgetsPath, []byte(`{"min_catch_rate":1,"max_cost_micros":0}`))
	baselinePath := filepath.Join(dir, "baseline.json")
	code, out, errOut := runEvalCLI("--set", "seeded", "--config", denyCfg, "--corpus", corpus,
		"--save-baseline", baselinePath, "--budgets", budgetsPath, "--format", "json")
	if code != 0 || errOut != "" {
		t.Fatalf("seeded save baseline exit=%d stderr=%q", code, errOut)
	}
	base, err := eval.LoadBaseline(baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	if base.Name != "seeded" || base.Config.CorpusHash == "" || base.Config.ReplayHash != "" ||
		len(base.Cases) != 1 || !base.Cases[0].Caught || base.Budgets.MinCatchRate == nil {
		t.Errorf("seeded baseline = %+v", base)
	}
	// Compare the regressed seeded run: new miss + budget failure exit 1.
	code, out, errOut = runEvalCLI("--set", "seeded", "--config", passCfg, "--corpus", corpus,
		"--baseline", baselinePath, "--format", "json")
	if code != 1 || errOut != "" {
		t.Fatalf("seeded regressed exit=%d stderr=%q", code, errOut)
	}
	rep := parseStrictReport(t, []byte(out))
	if rep.Comparison == nil || rep.Comparison.Summary.NewMiss != 1 ||
		len(rep.Comparison.Changed) != 1 {
		t.Errorf("seeded comparison = %+v", rep.Comparison)
	}
	if chg := rep.Comparison.Changed[0]; chg.Change != "new_miss" || chg.Check != "first-check" ||
		chg.From != "deny" || chg.To != "pass" {
		t.Errorf("seeded change = %+v", chg)
	}
	if len(rep.Comparison.Budgets) != 2 || rep.Comparison.Budgets[0].Metric != "min_catch_rate" ||
		rep.Comparison.Budgets[0].OK || !rep.Comparison.Budgets[1].OK {
		t.Errorf("seeded budgets = %+v", rep.Comparison.Budgets)
	}
	// Comparing with a replay baseline is an input error (exit 2).
	fx := setupCLIReplay(t)
	replayBase := filepath.Join(dir, "replay-baseline.json")
	code, _, errOut = runEvalCLI("--set", "replay", "--config", passCfg, "--replay", fx.set,
		"--mirrors", fx.mirrors, "--save-baseline", replayBase, "--format", "json")
	if code != 0 || errOut != "" {
		t.Fatalf("replay baseline save exit=%d stderr=%q", code, errOut)
	}
	// baseline set mismatch on seeded report.
	// replayBase is not used with seeded config by the CLI because seeded
	// report expects corpus_hash; CompareBaseline returns an error -> exit 2.
	code, out, errOut = runEvalCLI("--set", "seeded", "--config", denyCfg, "--corpus", corpus,
		"--baseline", replayBase, "--format", "json")
	if code != 2 || out != "" || !strings.Contains(errOut, "baseline set does not match") {
		t.Errorf("mismatched baseline exit=%d stdout=%q stderr=%q", code, out, errOut)
	}
	// Model thresholds/policy check: --model-ref changes are evaluated before
	// enforcement via the report and baseline diff.
	policy := evalCLIPolicy()
	if policy.Thresholds[engine.ClassOrdinary].Hold != 1 {
		t.Errorf("unexpected test policy hold threshold: %+v", policy.Thresholds)
	}
}
