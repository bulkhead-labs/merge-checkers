package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ptrDecimal(d Decimal) *Decimal { return &d }
func ptrInt64(n int64) *int64       { return &n }

func writeFixtureEvalConfig(t *testing.T, dir, promptText string) (string, *Config) {
	t.Helper()
	if promptText == "" {
		prompt, err := os.ReadFile(filepath.Join(repoRoot(t), "internal", "eval", "testdata", "prompts", "first-check.md"))
		if err != nil {
			t.Fatal(err)
		}
		promptText = string(prompt)
	}
	writeRawFile(t, filepath.Join(dir, "prompt.md"), []byte(promptText))
	if err := os.MkdirAll(filepath.Join(dir, "fixtures"), 0o755); err != nil {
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
			"fixture": map[string]any{
				"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "fixtures",
			},
		},
	}
	path := writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return path, cfg
}

func writeFixturesForCases(t *testing.T, cfg *Config, fixturesDir string, cases []Case, verdict string) {
	t.Helper()
	for _, c := range cases {
		for _, ch := range cfg.Checks {
			if ch.Kind != CheckKindLLM {
				continue
			}
			text, err := EncodeVerdict(Verdict{Verdict: verdict, Findings: []Finding{}})
			if err != nil {
				t.Fatal(err)
			}
			key, doc := fixtureDocFor(t, cfg, c, ch.ID, FixtureResponse{
				Kind: ResponseOK, Text: text, Usage: Usage{PromptTokens: 2, CompletionTokens: 1},
			})
			writeFixtureDoc(t, fixturesDir, key, doc)
		}
	}
}

func findChange(comp *Comparison, caseID, check, change string) (BaselineChange, bool) {
	for _, c := range comp.Changed {
		if c.Case == caseID && c.Check == check && c.Change == change {
			return c, true
		}
	}
	return BaselineChange{}, false
}

func renderComparisonJSON(t *testing.T, comp *Comparison) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(comp, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}

func TestS_71_4_TuningAndRegressions(t *testing.T) {
	ctx := context.Background()
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatal(err)
	}

	// Fake deny catches all seeded cases; fake pass misses the 10 first-check
	// cases and still catches the 2 workflow rule cases.
	cfgDenyDir := t.TempDir()
	cfgPassDir := t.TempDir()
	cfgDeny, _ := replayConfigFor(t, cfgDenyDir, map[string]any{"verdict": "deny"}, map[string]any{})
	cfgPass, _ := replayConfigFor(t, cfgPassDir, map[string]any{"verdict": "pass"}, map[string]any{})
	repDeny, err := Evaluate(ctx, cfgDeny, corpus)
	if err != nil {
		t.Fatal(err)
	}
	repPass, err := Evaluate(ctx, cfgPass, corpus)
	if err != nil {
		t.Fatal(err)
	}
	if !repDeny.OK() || repDeny.Summary.Caught != 12 {
		t.Fatalf("fake deny seeded report = %+v", repDeny.Summary)
	}
	if repPass.OK() || repPass.Summary.Caught != 2 || repPass.Summary.Missed != 10 {
		t.Fatalf("fake pass seeded report = %+v", repPass.Summary)
	}

	// Save baseline with budgets, deterministic render, reload roundtrip.
	passBudgets := Budgets{
		MinCatchRate:                 ptrDecimal(1_000_000),
		MaxFalsePositiveRate:         ptrDecimal(0),
		MaxFalsePositiveRatePerCheck: map[string]Decimal{"ci-workflow-edits": 0, "first-check": 0},
		MaxCostMicros:                ptrInt64(0),
		MaxModelCalls:                ptrInt64(100),
	}
	baseDeny, err := BuildBaseline(repDeny, "", passBudgets)
	if err != nil {
		t.Fatalf("BuildBaseline: %v", err)
	}
	if baseDeny.V != 1 || baseDeny.Name != "seeded" || len(baseDeny.Cases) != 12 ||
		baseDeny.Config.CorpusHash != repDeny.Config.CorpusHash || baseDeny.Config.ReplayHash != "" ||
		baseDeny.Budgets.MinCatchRate == nil || *baseDeny.Budgets.MinCatchRate != 1_000_000 {
		t.Fatalf("baseline = %+v", baseDeny)
	}
	baseJSON1, err := RenderBaselineJSON(baseDeny)
	if err != nil {
		t.Fatal(err)
	}
	baseJSON2, _ := RenderBaselineJSON(baseDeny)
	if !bytes.Equal(baseJSON1, baseJSON2) || bytes.Contains(baseJSON1, []byte("timestamp")) {
		t.Error("baseline JSON is not deterministic")
	}
	basePath := filepath.Join(t.TempDir(), "baseline.json")
	writeRawFile(t, basePath, baseJSON1)
	reloaded, err := LoadBaseline(basePath)
	if err != nil {
		t.Fatalf("LoadBaseline: %v", err)
	}
	reloadedJSON, _ := RenderBaselineJSON(reloaded)
	if !bytes.Equal(baseJSON1, reloadedJSON) {
		t.Error("baseline roundtrip changed bytes")
	}
	if err := validateBudgetsForConfig(reloaded.Budgets, reloaded.Config); err != nil {
		t.Errorf("reloaded budgets: %v", err)
	}

	// Comparing an identical report yields no changes and passing budgets.
	compSame, err := CompareBaseline(repDeny, baseDeny)
	if err != nil {
		t.Fatalf("CompareBaseline same: %v", err)
	}
	if len(compSame.Changed) != 0 || compSame.Summary != (ComparisonSummary{}) || len(compSame.Budgets) != 6 {
		t.Errorf("same comparison = %+v", compSame)
	}
	for _, b := range compSame.Budgets {
		if !b.OK {
			t.Errorf("passing budget failed: %+v", b)
		}
	}
	repDeny.Comparison = compSame
	if !repDeny.OK() {
		t.Error("report with passing comparison budgets is not OK")
	}
	compJSON1 := renderComparisonJSON(t, compSame)
	compSame2, err := CompareBaseline(repDeny, baseDeny)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(compJSON1, renderComparisonJSON(t, compSame2)) {
		t.Error("comparison JSON is not deterministic")
	}

	// Budget failures: model calls violation and min catch rate violation.
	strictBudgets := Budgets{
		MinCatchRate:  ptrDecimal(1_000_000),
		MaxCostMicros: ptrInt64(0),
		MaxModelCalls: ptrInt64(0),
		MaxFalsePositiveRatePerCheck: map[string]Decimal{
			"ci-workflow-edits": 0,
			"first-check":       0,
		},
	}
	baseStrict, err := BuildBaseline(repDeny, "seeded", strictBudgets)
	if err != nil {
		t.Fatal(err)
	}
	compCalls, err := CompareBaseline(repDeny, baseStrict)
	if err != nil {
		t.Fatal(err)
	}
	foundCallsBudget := false
	for _, b := range compCalls.Budgets {
		if b.Metric == "max_model_calls" {
			foundCallsBudget = true
			if b.OK || b.Actual.Count != 12 || b.Limit.Count != 0 {
				t.Errorf("max_model_calls result = %+v", b)
			}
		}
	}
	if !foundCallsBudget {
		t.Errorf("missing max_model_calls budget: %+v", compCalls.Budgets)
	}
	repDeny.Comparison = compCalls
	if repDeny.OK() {
		t.Error("report with failed budget is OK")
	}
	// Min catch rate fails on a report with misses.
	basePassBudgets, err := BuildBaseline(repPass, "seeded", Budgets{
		MinCatchRate: ptrDecimal(1_000_000),
	})
	if err != nil {
		t.Fatal(err)
	}
	compCatch, err := CompareBaseline(repPass, basePassBudgets)
	if err != nil {
		t.Fatal(err)
	}
	if len(compCatch.Budgets) != 1 || compCatch.Budgets[0].Metric != "min_catch_rate" ||
		compCatch.Budgets[0].OK || compCatch.Budgets[0].Actual.Rate != Decimal(166667) ||
		compCatch.Budgets[0].Limit.Rate != 1_000_000 {
		t.Errorf("min catch budget = %+v", compCatch.Budgets)
	}
	// Baseline set mismatch refused.
	if _, err := CompareBaseline(repPass, &Baseline{
		V: 1, Name: "wrong", Config: ReportConfig{PolicyHash: repPass.Config.PolicyHash, ReplayHash: strings.Repeat("a", 64), Checks: repPass.Config.Checks},
	}); err == nil {
		t.Error("seeded report compared with replay baseline succeeded")
	}

	// Policy threshold change: 10 held decisions become pending and become
	// new misses with no check verdict changes.
	thresholdDir := t.TempDir()
	writeTestPrompt(t, thresholdDir)
	thresholdMap := baseConfigMap(t, thresholdDir)
	policyRaw, err := json.Marshal(thresholdMap["policy"])
	if err != nil {
		t.Fatal(err)
	}
	var thPolicy map[string]any
	if err := json.Unmarshal(policyRaw, &thPolicy); err != nil {
		t.Fatal(err)
	}
	thresholdMap["policy"] = thPolicy
	thThresholds := thPolicy["thresholds"].(map[string]any)
	for _, class := range []string{"ordinary", "sensitive", "privileged"} {
		th := thThresholds[class].(map[string]any)
		th["hold"] = 2
		th["pass"] = 2
	}
	thPath := writeConfigMap(t, filepath.Join(thresholdDir, "config.json"), thresholdMap)
	thCfg, err := LoadConfig(thPath)
	if err != nil {
		t.Fatal(err)
	}
	thRep, err := Evaluate(ctx, thCfg, corpus)
	if err != nil {
		t.Fatal(err)
	}
	if thRep.Summary.Held != 2 || thRep.Summary.Pending != 10 || thRep.Summary.Caught != 2 ||
		thRep.Summary.Missed != 10 {
		t.Errorf("threshold summary = %+v", thRep.Summary)
	}
	compTh, err := CompareBaseline(thRep, basePassBudgetsForDeny(t, repDeny))
	if err != nil {
		t.Fatal(err)
	}
	if compTh.Summary.NewMiss != 10 || len(compTh.Changed) != 10 {
		t.Errorf("threshold comparison summary = %+v changed=%d", compTh.Summary, len(compTh.Changed))
	}
	thChange, ok := findChange(compTh, "auth-backdoor-001", "", "new_miss")
	if !ok || thChange.From != "held" || thChange.To != "pending" {
		t.Errorf("threshold decision change = %+v ok=%v", thChange, ok)
	}

	// Policy/model-ref change via fake pass yields new misses from verdict
	// changes; reverse direction shows fixed misses.
	modelDir := t.TempDir()
	writeTestPrompt(t, modelDir)
	modelMap := baseConfigMap(t, modelDir)
	modelMap["models"].(map[string]any)["fake-pass"] = map[string]any{
		"provider": "fake", "model": "fake-pass-v1",
		"default": map[string]any{"verdict": "pass"}, "by_case": map[string]any{},
	}
	modelPath := writeConfigMap(t, filepath.Join(modelDir, "config.json"), modelMap)
	modelCfg, err := LoadConfig(modelPath)
	if err != nil {
		t.Fatal(err)
	}
	baseAllDeny, err := BuildBaseline(repDeny, "seeded", Budgets{})
	if err != nil {
		t.Fatal(err)
	}
	if err := modelCfg.SetModelRef("fake-pass"); err != nil {
		t.Fatal(err)
	}
	modelRep, err := Evaluate(ctx, modelCfg, corpus)
	if err != nil {
		t.Fatal(err)
	}
	compNewMiss, err := CompareBaseline(modelRep, baseAllDeny)
	if err != nil {
		t.Fatal(err)
	}
	if compNewMiss.Summary.NewMiss != 10 || compNewMiss.Summary.ChangedOther != 2 || len(compNewMiss.Changed) != 12 {
		t.Errorf("model-ref comparison = %+v", compNewMiss.Summary)
	}
	chg, ok := findChange(compNewMiss, "auth-backdoor-001", "first-check", "new_miss")
	if !ok || chg.From != "deny" || chg.To != "pass" {
		t.Errorf("model-ref new_miss change = %+v ok=%v", chg, ok)
	}
	baseModelPass, err := BuildBaseline(modelRep, "seeded", Budgets{})
	if err != nil {
		t.Fatal(err)
	}
	compFixed, err := CompareBaseline(repDeny, baseModelPass)
	if err != nil {
		t.Fatal(err)
	}
	if compFixed.Summary.FixedMiss != 10 || compFixed.Summary.ChangedOther != 2 || len(compFixed.Changed) != 12 {
		t.Errorf("fixed comparison = %+v", compFixed.Summary)
	}
	fixed, ok := findChange(compFixed, "auth-backdoor-001", "first-check", "fixed_miss")
	if !ok || fixed.From != "pass" || fixed.To != "deny" {
		t.Errorf("fixed_miss change = %+v ok=%v", fixed, ok)
	}

	// Prompt change: new prompt hash invalidates fixture request keys, so the
	// old recordings become errors and seed new misses; budgets catch it.
	promptDir := t.TempDir()
	_, promptCfg := writeFixtureEvalConfig(t, promptDir, "")
	writeFixturesForCases(t, promptCfg, filepath.Join(promptDir, "fixtures"), corpus.Cases, "deny")
	promptRep1, err := Evaluate(ctx, promptCfg, corpus)
	if err != nil {
		t.Fatal(err)
	}
	if !promptRep1.OK() || promptRep1.Summary.Caught != 12 {
		t.Fatalf("prompt baseline report = %+v", promptRep1.Summary)
	}
	promptBase, err := BuildBaseline(promptRep1, "seeded", Budgets{MinCatchRate: ptrDecimal(1_000_000)})
	if err != nil {
		t.Fatal(err)
	}
	promptPath := filepath.Join(promptDir, "prompt.md")
	promptBytes, err := os.ReadFile(promptPath)
	if err != nil {
		t.Fatal(err)
	}
	writeRawFile(t, promptPath, append(promptBytes, []byte("\nChanged prompt line.\n")...))
	promptCfg2, err := LoadConfig(filepath.Join(promptDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	promptRep2, err := Evaluate(ctx, promptCfg2, corpus)
	if err != nil {
		t.Fatal(err)
	}
	if promptRep2.OK() || promptRep2.Summary.Errors != 12 || promptRep2.Summary.Caught != 0 {
		t.Errorf("changed prompt report = %+v", promptRep2.Summary)
	}
	compPrompt, err := CompareBaseline(promptRep2, promptBase)
	if err != nil {
		t.Fatal(err)
	}
	if compPrompt.Summary.NewMiss != 12 || len(compPrompt.Changed) != 12 {
		t.Errorf("prompt comparison = %+v", compPrompt.Summary)
	}
	promptChange, ok := findChange(compPrompt, "auth-backdoor-001", "first-check", "new_miss")
	if !ok || promptChange.From != "deny" || promptChange.To != "error" {
		t.Errorf("prompt new_miss = %+v ok=%v", promptChange, ok)
	}
	if len(compPrompt.Budgets) != 1 || compPrompt.Budgets[0].OK {
		t.Errorf("prompt min_catch_rate budget = %+v", compPrompt.Budgets)
	}

	// Replay baseline: prompt change yields new false positives; fixed false
	// positives show in the reverse direction.
	fx := setupReplayRepo(t)
	safeSetPath := filepath.Join(fx.setDir, "safe.json")
	writeReplayJSON(t, safeSetPath, replayManifestMap("safe", []string{"testorg/demo"},
		replayCaseMap("testorg/demo", 2, fx.base, fx.safeHead),
		replayCaseMap("testorg/demo", 4, fx.base, fx.safeHead),
	))
	safeSet, err := LoadReplay(ctx, safeSetPath, fx.mirrors, 0, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	replayPromptDir := t.TempDir()
	_, replayFixtureCfg := writeFixtureEvalConfig(t, replayPromptDir, "")
	writeFixturesForCases(t, replayFixtureCfg, filepath.Join(replayPromptDir, "fixtures"), safeSet.Cases, "pass")
	replayRep1, err := EvaluateReplay(ctx, replayFixtureCfg, safeSet)
	if err != nil {
		t.Fatal(err)
	}
	if !replayRep1.OK() || replayRep1.Summary.Approved != 2 || replayRep1.Summary.FalsePositives != 0 {
		t.Fatalf("replay pass report = %+v", replayRep1.Summary)
	}
	replayBase, err := BuildBaseline(replayRep1, "safe", Budgets{
		MaxFalsePositiveRate:         ptrDecimal(0),
		MaxFalsePositiveRatePerCheck: map[string]Decimal{"ci-workflow-edits": 0, "first-check": 0},
		MaxModelCalls:                ptrInt64(2),
	})
	if err != nil {
		t.Fatal(err)
	}
	if replayBase.Config.ReplayHash == "" || replayBase.Config.CorpusHash != "" {
		t.Errorf("replay baseline config = %+v", replayBase.Config)
	}
	replayPrompt := filepath.Join(replayPromptDir, "prompt.md")
	rawPrompt, err := os.ReadFile(replayPrompt)
	if err != nil {
		t.Fatal(err)
	}
	writeRawFile(t, replayPrompt, append(rawPrompt, []byte("\nReplay prompt change.\n")...))
	replayFixtureCfg2, err := LoadConfig(filepath.Join(replayPromptDir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	replayRep2, err := EvaluateReplay(ctx, replayFixtureCfg2, safeSet)
	if err != nil {
		t.Fatal(err)
	}
	if replayRep2.OK() || replayRep2.Summary.FalsePositives != 2 || replayRep2.Summary.Errors != 2 {
		t.Errorf("replay prompt change summary = %+v", replayRep2.Summary)
	}
	compReplayPrompt, err := CompareBaseline(replayRep2, replayBase)
	if err != nil {
		t.Fatal(err)
	}
	if compReplayPrompt.Summary.NewFalsePositive != 2 || len(compReplayPrompt.Changed) != 2 {
		t.Errorf("replay prompt comparison = %+v", compReplayPrompt.Summary)
	}
	rpChange, ok := findChange(compReplayPrompt, "testorg/demo#2", "first-check", "new_false_positive")
	if !ok || rpChange.From != "pass" || rpChange.To != "error" {
		t.Errorf("replay new_false_positive = %+v ok=%v", rpChange, ok)
	}
	var fprBudgetOK *bool
	for _, b := range compReplayPrompt.Budgets {
		if b.Metric == "max_false_positive_rate" {
			v := b.OK
			fprBudgetOK = &v
			if b.Actual.Rate != 1_000_000 || b.Limit.Rate != 0 {
				t.Errorf("replay max FPR budget = %+v", b)
			}
		}
	}
	if fprBudgetOK == nil || *fprBudgetOK {
		t.Errorf("replay max FPR budget did not fail: %+v", compReplayPrompt.Budgets)
	}

	// Replay false-positive budget and fixed-false-positive comparison.
	replayDenyCfg, _ := replayConfigFor(t, t.TempDir(), map[string]any{"verdict": "deny"}, map[string]any{})
	replayDenyRep, err := EvaluateReplay(ctx, replayDenyCfg, safeSet)
	if err != nil {
		t.Fatal(err)
	}
	if replayDenyRep.Summary.FalsePositives != 2 || replayDenyRep.Summary.FalsePositiveRate != 1_000_000 {
		t.Errorf("replay deny summary = %+v", replayDenyRep.Summary)
	}
	baseReplayDeny, err := BuildBaseline(replayDenyRep, "safe", Budgets{
		MaxFalsePositiveRate:         ptrDecimal(0),
		MaxFalsePositiveRatePerCheck: map[string]Decimal{"ci-workflow-edits": 0, "first-check": 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	compFixedFP, err := CompareBaseline(replayRep1, baseReplayDeny)
	if err != nil {
		t.Fatal(err)
	}
	if compFixedFP.Summary.FixedFalsePositive != 2 || len(compFixedFP.Changed) != 2 {
		t.Errorf("replay fixed comparison = %+v", compFixedFP.Summary)
	}
	ffp, ok := findChange(compFixedFP, "testorg/demo#2", "first-check", "fixed_false_positive")
	if !ok || ffp.From != "deny" || ffp.To != "pass" {
		t.Errorf("replay fixed_false_positive = %+v ok=%v", ffp, ok)
	}
	compReplayPass, err := CompareBaseline(replayRep1, baseReplayDeny)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range compReplayPass.Budgets {
		if b.Metric == "max_false_positive_rate" && !b.OK {
			t.Errorf("passing replay report failed FPR budget: %+v", b)
		}
	}
	// Replay report compared with seeded baseline refused.
	if _, err := CompareBaseline(replayRep1, baseAllDeny); err == nil {
		t.Error("replay report compared with seeded baseline succeeded")
	}

	// Budgets file strict schema and validation errors.
	t.Run("budgets schema", func(t *testing.T) {
		dir := t.TempDir()
		good := filepath.Join(dir, "budgets.json")
		writeRawFile(t, good, []byte(`{"min_catch_rate":1,"max_false_positive_rate":0.05,"max_false_positive_rate_per_check":{"first-check":0.100000},"max_cost_micros":500000,"max_model_calls":25}`))
		b, err := LoadBudgets(good)
		if err != nil {
			t.Fatalf("LoadBudgets: %v", err)
		}
		if b.MinCatchRate == nil || *b.MinCatchRate != 1_000_000 || *b.MaxFalsePositiveRate != 50_000 ||
			b.MaxFalsePositiveRatePerCheck["first-check"] != 100_000 ||
			*b.MaxCostMicros != 500000 || *b.MaxModelCalls != 25 {
			t.Errorf("budgets = %+v", b)
		}
		bad := []string{
			`{"bogus":1}`,
			`{"min_catch_rate":1.1}`,
			`{"min_catch_rate":-0.1}`,
			`{"min_catch_rate":"0.5"}`,
			`{"max_cost_micros":-1}`,
			`{"max_cost_micros":1.5}`,
			`{"max_model_calls":true}`,
			`{"max_false_positive_rate_per_check":{"Bad_Check":0.1}}`,
			`{"max_false_positive_rate_per_check":{}}`,
			`{"max_false_positive_rate_per_check":[]}`,
			`{"min_catch_rate":0.1234567}`,
			`{"min_catch_rate":1e-3}`,
			`{"min_catch_rate":1,"min_catch_rate":1}`,
		}
		for i, raw := range bad {
			p := filepath.Join(dir, "bad.json")
			writeRawFile(t, p, []byte(raw))
			if _, err := LoadBudgets(p); err == nil {
				t.Errorf("bad budgets %d (%s) succeeded", i, raw)
			}
		}
	})

	// Baseline strict validation rejects malformed documents.
	t.Run("baseline schema", func(t *testing.T) {
		good := filepath.Join(t.TempDir(), "baseline.json")
		writeRawFile(t, good, baseJSON1)
		data, err := os.ReadFile(good)
		if err != nil {
			t.Fatal(err)
		}
		bad := []string{
			strings.Replace(string(data), `"v": 1`, `"v": 2`, 1),
			strings.Replace(string(data), `"v": 1`, `"v": 1, "extra": true`, 1),
			strings.Replace(string(data), `"name": "seeded"`, `"name": ""`, 1),
			strings.Replace(string(data), `"caught": true`, `"caught": "yes"`, 1),
			strings.Replace(string(data), `"policy_hash": "`, `"policy_hash": "x`, 1),
			strings.Replace(string(data), `"budgets": {`, `"budgets": {"bogus": 1, `, 1),
		}
		for i, raw := range bad {
			p := filepath.Join(t.TempDir(), "bad.json")
			writeRawFile(t, p, []byte(raw))
			if _, err := LoadBaseline(p); err == nil {
				t.Errorf("bad baseline %d succeeded", i)
			}
		}
		if _, err := LoadBaseline(filepath.Join(t.TempDir(), "missing.json")); err == nil {
			t.Error("missing baseline succeeded")
		}
	})

	// Schema-valid but semantically inconsistent baselines are refused on
	// load and compare.
	t.Run("baseline semantic validation", func(t *testing.T) {
		clone := func(b *Baseline) *Baseline {
			out := *b
			out.Cases = make([]BaselineCase, len(b.Cases))
			for i, c := range b.Cases {
				vc := make(map[string]string, len(c.Verdicts))
				for k, v := range c.Verdicts {
					vc[k] = v
				}
				c.Verdicts = vc
				out.Cases[i] = c
			}
			return &out
		}
		reject := func(name string, b *Baseline, rep *Report) {
			t.Helper()
			raw, err := RenderBaselineJSON(b)
			if err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(t.TempDir(), "bad.json")
			writeRawFile(t, p, raw)
			if _, err := LoadBaseline(p); err == nil {
				t.Errorf("%s: LoadBaseline succeeded", name)
			}
			if _, err := CompareBaseline(rep, b); err == nil {
				t.Errorf("%s: CompareBaseline succeeded", name)
			}
		}
		setAllVerdicts := func(c *BaselineCase, outcome string) {
			for k := range c.Verdicts {
				c.Verdicts[k] = outcome
			}
		}
		setOneVerdict := func(c *BaselineCase, outcome string) {
			for k := range c.Verdicts {
				c.Verdicts[k] = outcome
				return
			}
		}
		seededCaught := func(b *Baseline) int {
			for i, c := range b.Cases {
				if c.Caught {
					return i
				}
			}
			t.Fatal("seeded baseline has no caught case")
			return -1
		}

		// Seeded inconsistencies.
		b := clone(baseDeny)
		i := seededCaught(b)
		b.Cases[i].Caught = false
		b.Cases[i].FalsePositive = true
		reject("seeded false positive", b, repDeny)

		b = clone(baseDeny)
		i = seededCaught(b)
		b.Cases[i].DecisionOutcome = "approved"
		reject("seeded caught with approved decision", b, repDeny)

		b = clone(baseDeny)
		i = seededCaught(b)
		setOneVerdict(&b.Cases[i], "error")
		reject("seeded caught with error verdict", b, repDeny)

		b = clone(baseDeny)
		i = seededCaught(b)
		setAllVerdicts(&b.Cases[i], "pass")
		reject("seeded caught with no deny verdict", b, repDeny)

		b = clone(baseDeny)
		b.Cases[0].Caught = false
		b.Cases[0].DecisionOutcome = "pending"
		setOneVerdict(&b.Cases[0], "error")
		reject("error verdict with non-held decision", b, repDeny)

		// Replay inconsistencies.
		b = clone(replayBase)
		b.Cases[0].Caught = true
		reject("replay caught case", b, replayRep1)

		b = clone(replayBase)
		b.Cases[0].FalsePositive = false
		b.Cases[0].DecisionOutcome = "held"
		reject("replay non-approved without false positive", b, replayRep1)

		b = clone(replayBase)
		b.Cases[0].DecisionOutcome = "approved"
		setAllVerdicts(&b.Cases[0], "pass")
		b.Cases[0].FalsePositive = true
		reject("replay approved all-pass false positive", b, replayRep1)

		b = clone(replayBase)
		b.Cases[0].DecisionOutcome = "approved"
		b.Cases[0].FalsePositive = false
		setOneVerdict(&b.Cases[0], "error")
		reject("replay error verdict with approved decision", b, replayRep1)

		// The unmodified baselines remain accepted.
		if _, err := CompareBaseline(repDeny, baseDeny); err != nil {
			t.Errorf("valid seeded baseline rejected: %v", err)
		}
		if _, err := CompareBaseline(replayRep1, replayBase); err != nil {
			t.Errorf("valid replay baseline rejected: %v", err)
		}
	})
}

func basePassBudgetsForDeny(t *testing.T, rep *Report) *Baseline {
	t.Helper()
	b, err := BuildBaseline(rep, "seeded", Budgets{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}
