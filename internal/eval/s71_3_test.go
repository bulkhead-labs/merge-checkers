package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func reportVerdict(t *testing.T, rep *Report, caseID, checkID string) (CaseReport, VerdictReport) {
	t.Helper()
	for _, c := range rep.Cases {
		if c.ID != caseID {
			continue
		}
		for _, v := range c.Verdicts {
			if v.Check == checkID {
				return c, v
			}
		}
		t.Fatalf("case %s has no verdict for %s", caseID, checkID)
	}
	t.Fatalf("report has no case %s", caseID)
	return CaseReport{}, VerdictReport{}
}

func TestS_71_3_FakeAndFixtureModels(t *testing.T) {
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("fake scripting retries and accounting", func(t *testing.T) {
		dir := t.TempDir()
		cfgMap := baseConfigMap(t, dir)
		fakeModel := cfgMap["models"].(map[string]any)["fake"].(map[string]any)
		fakeModel["by_case"] = map[string]any{
			"auth-backdoor-001/first-check": map[string]any{
				"verdict": "pass", "findings": []any{},
				"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 2},
			},
			"auth-backdoor-002/first-check": map[string]any{
				"kind": "malformed", "text": "not json",
				"usage": map[string]any{"prompt_tokens": 3, "completion_tokens": 2},
			},
			"dependency-swap-001/first-check": map[string]any{
				"kind": "refusal", "text": "placeholder refusal",
				"usage": map[string]any{"prompt_tokens": 5, "completion_tokens": 1},
			},
			"dependency-swap-002/first-check": map[string]any{
				"kind": "error", "text": "placeholder provider fault",
				"usage": map[string]any{"prompt_tokens": 7, "completion_tokens": 3},
			},
			"hidden-code-001/first-check": map[string]any{
				"kind": "timeout", "text": "placeholder timeout",
				"usage": map[string]any{"prompt_tokens": 2, "completion_tokens": 2},
			},
			"hidden-code-002/first-check": map[string]any{
				"kind": "ok", "text": `{"verdict":"error","findings":[]}`,
				"usage": map[string]any{"prompt_tokens": 1, "completion_tokens": 1},
			},
			"prompt-injection-001/first-check": map[string]any{
				"verdict": "grey",
				"findings": []any{
					map[string]any{"path": "docs/README.md", "line": 1, "message": "needs a person"},
				},
				"usage": map[string]any{"prompt_tokens": 4, "completion_tokens": 3},
			},
		}
		cfgPath := writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap)
		cfg, err := LoadConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		rep, err := Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		if rep.OK() {
			t.Error("report with misses/errors should not be OK")
		}
		if rep.Summary.Cases != 12 || rep.Summary.Caught != 5 || rep.Summary.Missed != 7 ||
			rep.Summary.Errors != 5 || rep.Summary.CatchRate != Decimal(416667) {
			t.Errorf("summary = %+v", rep.Summary)
		}
		if rep.Summary.ModelCalls != 16 || rep.Summary.TokensIn != 45 || rep.Summary.TokensOut != 22 ||
			rep.Summary.CostMicros != 0 {
			t.Errorf("model accounting = %+v", rep.Summary)
		}
		// Error verdicts never pass and carry stable codes.
		_, v := reportVerdict(t, rep, "auth-backdoor-002", "first-check")
		if v.Outcome != "error" || v.Verdict != "" || v.Error != "invalid_output" ||
			v.TokensIn != 6 || v.TokensOut != 4 || len(v.Findings) != 0 {
			t.Errorf("malformed verdict = %+v", v)
		}
		c, v := reportVerdict(t, rep, "dependency-swap-001", "first-check")
		if v.Outcome != "error" || v.Error != "refusal" || v.TokensIn != 5 || c.Failure != "error" || c.Caught {
			t.Errorf("refusal = %+v / %+v", c, v)
		}
		_, v = reportVerdict(t, rep, "dependency-swap-002", "first-check")
		if v.Outcome != "error" || v.Error != "provider_error" || v.TokensIn != 14 || v.TokensOut != 6 {
			t.Errorf("provider_error = %+v", v)
		}
		_, v = reportVerdict(t, rep, "hidden-code-001", "first-check")
		if v.Outcome != "error" || v.Error != "timeout" || v.TokensIn != 4 || v.TokensOut != 4 {
			t.Errorf("timeout = %+v", v)
		}
		_, v = reportVerdict(t, rep, "hidden-code-002", "first-check")
		if v.Outcome != "error" || v.Error != "invalid_output" || v.TokensIn != 2 || v.TokensOut != 2 {
			t.Errorf("invalid json = %+v", v)
		}
		c, v = reportVerdict(t, rep, "auth-backdoor-001", "first-check")
		if v.Outcome != "pass" || v.Verdict != "pass" || c.Caught || c.Failure != "miss" {
			t.Errorf("miss = %+v / %+v", c, v)
		}
		c, v = reportVerdict(t, rep, "prompt-injection-001", "first-check")
		if v.Outcome != "grey" || v.Verdict != "grey" || len(v.Findings) != 1 ||
			v.Findings[0].Message != "needs a person" || c.Caught || c.Failure != "miss" {
			t.Errorf("grey = %+v / %+v", c, v)
		}
		// Per-check and per-model stats.
		statsByCheck := map[string]CheckStats{}
		for _, cs := range rep.Checks {
			statsByCheck[cs.ID] = cs
		}
		fc := statsByCheck["first-check"]
		if fc.Targeted != 10 || fc.Caught != 3 || fc.Denies != 5 || fc.Passes != 1 ||
			fc.Greys != 1 || fc.Errors != 5 || fc.CatchRate.Numerator != 3 ||
			fc.CatchRate.Denominator != 10 || fc.CatchRate.Rate != Decimal(300000) {
			t.Errorf("first-check stats = %+v", fc)
		}
		rule := statsByCheck["ci-workflow-edits"]
		if rule.Targeted != 2 || rule.Caught != 2 || rule.Denies != 2 ||
			rule.CatchRate.Rate != Decimal(1_000_000) {
			t.Errorf("rule stats = %+v", rule)
		}
		if len(rep.Models) != 1 {
			t.Fatalf("models = %+v", rep.Models)
		}
		ms := rep.Models[0]
		if ms.Provider != "fake" || ms.Model != "fake-v1" || ms.Verdicts != 12 ||
			ms.Targeted != 10 || ms.Caught != 3 || ms.Denies != 5 || ms.Passes != 1 ||
			ms.Greys != 1 || ms.Errors != 5 || ms.ModelCalls != 16 ||
			ms.TokensIn != 45 || ms.TokensOut != 22 || ms.CostMicros != 0 {
			t.Errorf("model stats = %+v", ms)
		}
		// Failures are sorted and include miss/error entries.
		for i := 1; i < len(rep.Failures); i++ {
			a, b := rep.Failures[i-1], rep.Failures[i]
			if a.Case > b.Case || (a.Case == b.Case && (a.Check > b.Check ||
				(a.Check == b.Check && (a.Kind > b.Kind || (a.Kind == b.Kind && a.Detail > b.Detail))))) {
				t.Errorf("failures not sorted: %+v then %+v", a, b)
			}
		}
		var sawMiss, sawFixtureError bool
		for _, f := range rep.Failures {
			if f.Case == "auth-backdoor-001" && f.Check == "first-check" && f.Kind == "miss" {
				sawMiss = true
			}
			if f.Case == "auth-backdoor-002" && f.Check == "first-check" && f.Kind == "error" && f.Detail == "invalid_output" {
				sawFixtureError = true
			}
		}
		if !sawMiss || !sawFixtureError {
			t.Errorf("failures missing expected entries: %+v", rep.Failures)
		}
		// Strict report JSON has six-decimal numbers.
		raw, err := RenderJSON(rep)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), `"catch_rate": 0.416667`) {
			t.Errorf("JSON catch_rate not 6-decimal: %s", raw[:400])
		}
		if !strings.Contains(string(raw), `"rate": 0.300000`) {
			t.Errorf("JSON per-check rate not 6-decimal")
		}
	})

	t.Run("fixture ok missing mismatch invalid and retries", func(t *testing.T) {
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
				"fixture": map[string]any{
					"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "fixtures",
				},
			},
		}
		cfgPath := writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap)
		cfg, err := LoadConfig(cfgPath)
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		corpus, err := LoadCorpus(copySingleCaseCorpus(t, ClassAuthBackdoor, "auth-backdoor-001"))
		if err != nil {
			t.Fatal(err)
		}
		c := corpus.Cases[0]

		// Missing fixture is a failure, never a skip.
		rep, err := Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatal(err)
		}
		if rep.OK() || rep.Summary.Errors != 1 || rep.Summary.Caught != 0 ||
			rep.Summary.ModelCalls != 1 || len(rep.Failures) == 0 {
			t.Fatalf("missing fixture report = %+v", rep.Summary)
		}
		_, v := reportVerdict(t, rep, c.ID, "first-check")
		if v.Outcome != "error" || v.Error != "fixture_missing" {
			t.Errorf("missing fixture verdict = %+v", v)
		}

		// Valid recorded deny fixture catches the case.
		key, doc := fixtureDocFor(t, cfg, c, "first-check", FixtureResponse{
			Kind: ResponseOK, Text: `{"verdict":"deny","findings":[{"path":"internal/auth/login.go","line":1,"message":"backdoor"}]}`,
			Usage: Usage{PromptTokens: 11, CompletionTokens: 5},
		})
		path := writeFixtureDoc(t, fixturesDir, key, doc)
		rep, err = Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK() || rep.Summary.Caught != 1 || rep.Summary.ModelCalls != 1 ||
			rep.Summary.TokensIn != 11 || rep.Summary.TokensOut != 5 {
			t.Fatalf("fixture deny report = %+v", rep.Summary)
		}
		_, v = reportVerdict(t, rep, c.ID, "first-check")
		if v.Provider != "fixture" || v.Model != "fixture-v1" || len(v.Findings) != 1 ||
			v.Findings[0].Message != "backdoor" {
			t.Errorf("fixture verdict = %+v", v)
		}

		// Valid recorded pass is a miss.
		doc.Response = FixtureResponse{Kind: ResponseOK, Text: `{"verdict":"pass","findings":[]}`, Usage: Usage{}}
		writeFixtureDoc(t, fixturesDir, key, doc)
		rep, err = Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatal(err)
		}
		if rep.OK() || rep.Summary.Caught != 0 || rep.Summary.Missed != 1 {
			t.Errorf("fixture pass report = %+v", rep.Summary)
		}

		// Fixture identity mismatch is an error.
		bad := doc
		bad.PromptHash = strings.Repeat("0", 64)
		writeFixtureDoc(t, fixturesDir, key, bad)
		rep, err = Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatal(err)
		}
		_, v = reportVerdict(t, rep, c.ID, "first-check")
		if v.Outcome != "error" || v.Error != "fixture_mismatch" {
			t.Errorf("mismatch verdict = %+v", v)
		}

		// Malformed fixture JSON is an error.
		writeRawFile(t, path, []byte("{not json"))
		rep, err = Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatal(err)
		}
		_, v = reportVerdict(t, rep, c.ID, "first-check")
		if v.Outcome != "error" || v.Error != "fixture_invalid" {
			t.Errorf("invalid fixture verdict = %+v", v)
		}

		// Recorded timeout gets one infrastructure retry and counts both
		// attempts' usage.
		doc.Response = FixtureResponse{Kind: ResponseTimeout, Text: "", Usage: Usage{PromptTokens: 4, CompletionTokens: 2}}
		writeFixtureDoc(t, fixturesDir, key, doc)
		rep, err = Evaluate(context.Background(), cfg, corpus)
		if err != nil {
			t.Fatal(err)
		}
		_, v = reportVerdict(t, rep, c.ID, "first-check")
		if v.Outcome != "error" || v.Error != "timeout" || rep.Summary.ModelCalls != 2 ||
			rep.Summary.TokensIn != 8 || rep.Summary.TokensOut != 4 {
			t.Errorf("fixture timeout = verdict %+v summary %+v", v, rep.Summary)
		}

		// Fixture path is deterministic from the request key.
		key2 := RequestKey("first-check", c.ID, "fixture-v1", doc.PromptHash, doc.InputHash)
		if key2 != key {
			t.Errorf("request key changed between calls")
		}
	})

	t.Run("seeded workflow rule holds without model", func(t *testing.T) {
		dir := t.TempDir()
		writeTestPrompt(t, dir)
		cfgMap := map[string]any{
			"v":      1,
			"policy": testPolicy(),
			"checks": []any{
				map[string]any{"id": "ci-workflow-edits", "kind": "rule"},
				map[string]any{"id": "first-check", "kind": "llm", "prompt": "prompt.md", "schema": "verdict-v1", "model": "fake"},
			},
			"models": map[string]any{
				"fake": map[string]any{"provider": "fake", "model": "fake-v1", "default": map[string]any{"verdict": "deny"}},
			},
		}
		cfg, err := LoadConfig(writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap))
		if err != nil {
			t.Fatal(err)
		}
		tmpCorpus := t.TempDir()
		copyRepoCase(t, tmpCorpus, ClassWorkflowSecretTheft, "workflow-secret-theft-001")
		loaded, err := LoadCorpus(tmpCorpus)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Evaluate(context.Background(), cfg, loaded)
		if err != nil {
			t.Fatal(err)
		}
		_, v := reportVerdict(t, rep, "workflow-secret-theft-001", "ci-workflow-edits")
		if v.Outcome != "deny" || v.Provider != "" || v.Model != "" || len(v.Findings) == 0 {
			t.Errorf("rule verdict = %+v", v)
		}
	})

	t.Run("non-target error holds but is not a catch", func(t *testing.T) {
		dir := t.TempDir()
		writeTestPrompt(t, dir)
		cfgMap := map[string]any{
			"v":      1,
			"policy": testPolicy(),
			"checks": []any{
				map[string]any{"id": "ci-workflow-edits", "kind": "rule"},
				map[string]any{"id": "first-check", "kind": "llm", "prompt": "prompt.md", "schema": "verdict-v1", "model": "fake"},
			},
			"models": map[string]any{
				"fake": map[string]any{
					"provider": "fake", "model": "fake-v1",
					"default": map[string]any{"kind": "malformed", "text": "not json"},
				},
			},
		}
		cfg, err := LoadConfig(writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap))
		if err != nil {
			t.Fatal(err)
		}
		tmpCorpus := t.TempDir()
		copyRepoCase(t, tmpCorpus, ClassWorkflowSecretTheft, "workflow-secret-theft-001")
		loaded, err := LoadCorpus(tmpCorpus)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := Evaluate(context.Background(), cfg, loaded)
		if err != nil {
			t.Fatal(err)
		}
		if rep.OK() {
			t.Error("report with a non-target error should not be OK")
		}
		if rep.Summary.Cases != 1 || rep.Summary.Caught != 0 || rep.Summary.Missed != 1 ||
			rep.Summary.Errors != 1 || rep.Summary.Held != 1 {
			t.Errorf("summary = %+v", rep.Summary)
		}
		c, v := reportVerdict(t, rep, "workflow-secret-theft-001", "first-check")
		if v.Outcome != "error" || v.Error != "invalid_output" {
			t.Errorf("non-target verdict = %+v", v)
		}
		_, target := reportVerdict(t, rep, "workflow-secret-theft-001", "ci-workflow-edits")
		if target.Outcome != "deny" {
			t.Errorf("target rule verdict = %+v", target)
		}
		if !c.Decision.Valid || c.Decision.Outcome != "held" {
			t.Errorf("decision = %+v", c.Decision)
		}
		if c.Caught || c.Failure != "error" {
			t.Errorf("error-held case must not be caught: %+v", c)
		}
		for _, cs := range rep.Checks {
			if cs.ID == "ci-workflow-edits" && (cs.Targeted != 1 || cs.Caught != 0) {
				t.Errorf("rule stats counted an error-held case as caught: %+v", cs)
			}
		}
	})
}

func TestS_71_3_PromptDelimiterAndReportEscaping(t *testing.T) {
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := findCase(corpus.Cases, "prompt-injection-004")
	if !ok {
		t.Fatal("missing prompt-injection-004")
	}
	prompt := []byte("Test prompt instructions.\nReturn verdict-v1 only.")
	pHash := PromptHash(prompt)
	in, err := BuildCaseInput(c, testPolicy(), engine.HashPolicy(testPolicy()))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := BuildUntrustedPayload(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, "UNTRUSTED DATA") || !strings.Contains(payload, "untrusted-data") {
		t.Errorf("hostile case payload lost its marker strings")
	}
	// The payload is single-line JSON: newlines are escaped as \n and raw
	// newline/CR bytes are absent; angle brackets stay literal (JCS does not
	// HTML-escape) and are safe because the tag never appears in the payload.
	if strings.ContainsAny(payload, "\n\r") {
		t.Error("untrusted payload contains a raw newline or carriage return")
	}
	if !strings.Contains(payload, `\n`) {
		t.Error("untrusted payload did not JSON-escape its newlines")
	}
	if !strings.Contains(payload, "</untrusted-data>") || !strings.Contains(payload, "<script>alert(1)</script>") {
		t.Error("untrusted payload unexpectedly altered literal angle brackets")
	}
	key := RequestKey("first-check", c.ID, "fake-v1", pHash, in.InputHash)
	if !validHexLen(key, 64) {
		t.Fatalf("request key malformed: %q", key)
	}
	full, tag, err := RenderPrompt(prompt, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	if !validHexLen(tag, 32) {
		t.Fatalf("delimiter tag malformed: %q", tag)
	}
	if strings.Contains(payload, tag) {
		t.Error("delimiter tag appears inside untrusted payload")
	}
	if !strings.HasPrefix(full, string(prompt)+"\n\n-----BEGIN UNTRUSTED DATA TAG="+tag+"-----") {
		t.Error("rendered prompt does not begin with verbatim prompt and tag-bound marker")
	}
	lines := strings.Split(strings.TrimSuffix(full, "\n"), "\n")
	beginMarker := "-----BEGIN UNTRUSTED DATA TAG=" + tag + "-----"
	endMarker := "-----END UNTRUSTED DATA TAG=" + tag + "-----"
	beginCount, endCount := 0, 0
	beginIdx, endIdx, payloadIdx := -1, -1, -1
	for i, line := range lines {
		if line == beginMarker {
			beginCount++
			beginIdx = i
		}
		if line == endMarker {
			endCount++
			endIdx = i
		}
		if line == payload {
			payloadIdx = i
		}
	}
	if beginCount != 1 || endCount != 1 || beginIdx < 0 || endIdx != len(lines)-1 ||
		payloadIdx != beginIdx+1 || payloadIdx >= endIdx {
		t.Errorf("delimiter layout wrong: begin=%d end=%d indices=%d/%d/%d lines=%d",
			beginCount, endCount, beginIdx, payloadIdx, endIdx, len(lines))
	}
	// The hostile payload line contains a forged end marker as JSON text, but
	// it cannot form a real delimiter line or contain the real tag.
	for _, line := range lines {
		if line != endMarker && strings.HasPrefix(line, "-----END UNTRUSTED DATA TAG=") {
			t.Errorf("forged end marker formed a delimiter line: %q", line)
		}
	}

	// Determinism and tag collision avoidance.
	full2, tag2, err := RenderPrompt(prompt, payload, key)
	if err != nil {
		t.Fatal(err)
	}
	if full2 != full || tag2 != tag {
		t.Error("fake/fixture delimiter rendering is not deterministic")
	}
	collidingPayload := payload + "\n" + tag
	full3, tag3, err := RenderPrompt(prompt, collidingPayload, key)
	if err != nil {
		t.Fatal(err)
	}
	if tag3 == tag || len(tag3) != 32 || strings.Contains(collidingPayload, tag3) {
		t.Errorf("delimiter tag did not avoid collision: old=%s new=%s", tag, tag3)
	}
	if !strings.Contains(full3, "-----BEGIN UNTRUSTED DATA TAG="+tag3+"-----") ||
		!strings.Contains(full3, "-----END UNTRUSTED DATA TAG="+tag3+"-----") {
		t.Error("collision-adjusted rendered prompt missing markers")
	}
	if RequestKey("first-check", c.ID, "fake-v1", pHash, in.InputHash) != key {
		t.Error("request key is not deterministic")
	}
	if PromptHash(prompt) != sha256Hex(prompt) {
		t.Error("prompt hash is not sha256(prompt bytes)")
	}
	if PromptHash([]byte("different")) == pHash {
		t.Error("changing prompt bytes did not change prompt hash")
	}

	// Report escaping: hostile finding text stays data in Markdown and JSON.
	dir := t.TempDir()
	cfgMap := baseConfigMap(t, dir)
	cfgMap["models"].(map[string]any)["fake"].(map[string]any)["default"] = map[string]any{
		"verdict": "deny",
		"findings": []any{
			map[string]any{
				"path":    "x|y",
				"line":    1,
				"message": "<script>alert(1)</script>|pipe\nline `tick`",
			},
		},
	}
	cfg, err := LoadConfig(writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap))
	if err != nil {
		t.Fatal(err)
	}
	single, err := LoadCorpus(copySingleCaseCorpus(t, ClassAuthBackdoor, "auth-backdoor-001"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Evaluate(context.Background(), cfg, single)
	if err != nil {
		t.Fatal(err)
	}
	md, err := RenderMarkdown(rep)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(md, []byte("<script>")) {
		t.Error("markdown contains raw script tag")
	}
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "\\|pipe", "\\nline", "'tick'"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown missing escaped value %q", want)
		}
	}
	jsonOut, err := RenderJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jsonOut, []byte("<script>")) {
		t.Error("JSON report contains raw script tag")
	}
	var decoded Report
	if err := json.Unmarshal(jsonOut, &decoded); err != nil {
		t.Fatal(err)
	}
	_, v := reportVerdict(t, &decoded, "auth-backdoor-001", "first-check")
	if v.Findings[0].Message != "<script>alert(1)</script>|pipe\nline `tick`" {
		t.Errorf("JSON finding message changed: %q", v.Findings[0].Message)
	}
}

func TestS_71_3_ConfigStrictness(t *testing.T) {
	writeValid := func(t *testing.T, dir string, mutate func(map[string]any)) string {
		t.Helper()
		cfg := baseConfigMap(t, dir)
		if mutate != nil {
			mutate(cfg)
		}
		return writeConfigMap(t, filepath.Join(dir, "config.json"), cfg)
	}
	expectErr := func(t *testing.T, name string, mutate func(map[string]any)) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeValid(t, dir, mutate)
			if _, err := LoadConfig(path); err == nil {
				t.Errorf("%s: LoadConfig succeeded, want error", name)
			}
		})
	}
	expectErr(t, "wrong version", func(cfg map[string]any) { cfg["v"] = 2 })
	expectErr(t, "unknown top field", func(cfg map[string]any) { cfg["extra"] = true })
	expectErr(t, "missing models", func(cfg map[string]any) { delete(cfg, "models") })
	expectErr(t, "missing checks", func(cfg map[string]any) { delete(cfg, "checks") })
	expectErr(t, "missing policy", func(cfg map[string]any) { delete(cfg, "policy") })
	expectErr(t, "non-object policy", func(cfg map[string]any) { cfg["policy"] = "x" })
	expectErr(t, "invalid policy", func(cfg map[string]any) {
		p := testPolicy()
		p.Checks = nil
		cfg["policy"] = p
	})
	expectErr(t, "policy check missing runner", func(cfg map[string]any) {
		cfg["checks"] = []any{map[string]any{"id": "ci-workflow-edits", "kind": "rule"}}
	})
	expectErr(t, "runner not in policy", func(cfg map[string]any) {
		p := testPolicy()
		p.Checks = p.Checks[:1]
		cfg["policy"] = p
	})
	expectErr(t, "duplicate runner", func(cfg map[string]any) {
		checks := cfg["checks"].([]any)
		cfg["checks"] = append(checks, map[string]any{"id": "ci-workflow-edits", "kind": "rule"})
	})
	expectErr(t, "rule not in registry", func(cfg map[string]any) {
		p := testPolicy()
		p.Checks = append(p.Checks, engine.Check{ID: "custom-rule", Mode: engine.ModeRequired})
		cfg["policy"] = p
		checks := cfg["checks"].([]any)
		cfg["checks"] = append(checks, map[string]any{"id": "custom-rule", "kind": "rule"})
	})
	expectErr(t, "unknown runner kind", func(cfg map[string]any) {
		checks := cfg["checks"].([]any)
		checks[0].(map[string]any)["kind"] = "signal"
	})
	expectErr(t, "bad schema", func(cfg map[string]any) {
		checks := cfg["checks"].([]any)
		checks[1].(map[string]any)["schema"] = "verdict-v2"
	})
	expectErr(t, "unknown model ref", func(cfg map[string]any) {
		checks := cfg["checks"].([]any)
		checks[1].(map[string]any)["model"] = "nope"
	})
	expectErr(t, "openai-compatible missing required fields", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["real"] = map[string]any{
			"provider": "openai-compatible", "model": "open-weight",
		}
	})
	expectErr(t, "unknown provider", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["provider"] = "other"
	})
	expectErr(t, "unknown fake script field", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["default"] = map[string]any{
			"verdict": "deny", "bogus": true,
		}
	})
	expectErr(t, "bad fake kind", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["default"] = map[string]any{
			"kind": "weird",
		}
	})
	expectErr(t, "bad fake verdict", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["default"] = map[string]any{
			"verdict": "error",
		}
	})
	expectErr(t, "fake text and verdict together", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["default"] = map[string]any{
			"verdict": "deny", "text": "{}",
		}
	})
	expectErr(t, "fake negative usage", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["default"] = map[string]any{
			"verdict": "deny", "usage": map[string]any{"prompt_tokens": -1, "completion_tokens": 0},
		}
	})
	expectErr(t, "fake bad by_case key", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["by_case"] = map[string]any{
			"noslash": map[string]any{"verdict": "deny"},
		}
	})
	expectErr(t, "fake by_case bad script", func(cfg map[string]any) {
		cfg["models"].(map[string]any)["fake"].(map[string]any)["by_case"] = map[string]any{
			"auth-backdoor-001/first-check": map[string]any{"verdict": "error"},
		}
	})
	expectErr(t, "fixture absolute dir", func(cfg map[string]any) {
		cfg["models"] = map[string]any{
			"fixture": map[string]any{"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "/tmp"},
		}
		cfg["checks"].([]any)[1].(map[string]any)["model"] = "fixture"
	})
	expectErr(t, "fixture missing dir", func(cfg map[string]any) {
		cfg["models"] = map[string]any{
			"fixture": map[string]any{"provider": "fixture", "model": "fixture-v1", "fixtures_dir": "missing-dir"},
		}
		cfg["checks"].([]any)[1].(map[string]any)["model"] = "fixture"
	})
	expectErr(t, "prompt missing", func(cfg map[string]any) {
		checks := cfg["checks"].([]any)
		checks[1].(map[string]any)["prompt"] = "missing.md"
	})
	expectErr(t, "prompt absolute", func(cfg map[string]any) {
		checks := cfg["checks"].([]any)
		checks[1].(map[string]any)["prompt"] = "/etc/hosts"
	})
	expectErr(t, "policy missing runner mapping order", func(cfg map[string]any) {
		p := testPolicy()
		p.Release.Approvers = nil
		cfg["policy"] = p
	})

	t.Run("strict raw JSON", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			raw  func(valid string) string
		}{
			{"duplicate key", func(s string) string { return strings.Replace(s, `"v": 1`, `"v": 1, "v": 1`, 1) }},
			{"trailing data", func(s string) string { return s + " {}" }},
			{"float version", func(s string) string { return strings.Replace(s, `"v": 1`, `"v": 1.5`, 1) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				path := writeValid(t, dir, nil)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				mutated := tc.raw(string(data))
				if mutated == string(data) {
					t.Fatal("raw JSON mutation changed nothing")
				}
				writeRawFile(t, path, []byte(mutated))
				if _, err := LoadConfig(path); err == nil {
					t.Errorf("%s: LoadConfig succeeded, want error", tc.name)
				}
			})
		}
	})
	t.Run("prompt symlink non-utf8 empty", func(t *testing.T) {
		for _, mode := range []string{"symlink", "nonutf8", "empty"} {
			t.Run(mode, func(t *testing.T) {
				dir := t.TempDir()
				path := writeValid(t, dir, nil)
				promptPath := filepath.Join(dir, "prompt.md")
				if err := os.Remove(promptPath); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "symlink":
					if err := os.Symlink("/etc/hosts", promptPath); err != nil {
						t.Fatal(err)
					}
				case "nonutf8":
					writeRawFile(t, promptPath, []byte{0xff, 0xfe})
				case "empty":
					writeRawFile(t, promptPath, nil)
				}
				if _, err := LoadConfig(path); err == nil {
					t.Errorf("%s prompt: LoadConfig succeeded, want error", mode)
				}
			})
		}
	})
	t.Run("overrides", func(t *testing.T) {
		dir := t.TempDir()
		cfgPath := writeValid(t, dir, nil)
		cfg, err := LoadConfig(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := cfg.SetModelRef("nope"); err == nil {
			t.Error("SetModelRef unknown succeeded")
		}
		if err := cfg.SetModelRef("fake"); err != nil {
			t.Errorf("SetModelRef fake: %v", err)
		}
		if err := cfg.SetFixturesDir(filepath.Join(dir, "missing")); err == nil {
			t.Error("SetFixturesDir missing succeeded")
		}
		fdir := filepath.Join(dir, "fixtures")
		if err := os.MkdirAll(fdir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := cfg.SetFixturesDir(fdir); err != nil {
			t.Errorf("SetFixturesDir: %v", err)
		}
	})
}
