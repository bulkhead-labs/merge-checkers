package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/models/fakemodel"
)

const s90_5TestKey = "eval-worker-key-S905"

func newS905FakeModel(t *testing.T, script string) (*fakemodel.Server, *httptest.Server) {
	t.Helper()
	sc, err := fakemodel.ParseScript([]byte(script))
	if err != nil {
		t.Fatalf("ParseScript: %v", err)
	}
	srv, err := fakemodel.NewServer(sc)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return srv, hs
}

func s905RealConfigPath(t *testing.T, dir, provider, modelID, baseURL string, tier *int) string {
	t.Helper()
	cfg := baseConfigMap(t, dir)
	model := map[string]any{
		"provider":          provider,
		"model":             modelID,
		"base_url":          baseURL,
		"api_key_name":      "model_api_key",
		"price":             map[string]any{"input_micros_per_mtok": 1000, "output_micros_per_mtok": 2000},
		"max_output_tokens": 256,
	}
	if tier != nil {
		model["structured_output_tier"] = *tier
	}
	cfg["models"].(map[string]any)["real"] = model
	cfg["checks"].([]any)[1].(map[string]any)["model"] = "real"
	return writeConfigMap(t, filepath.Join(dir, "config.json"), cfg)
}

func s905RealOptions() Options {
	return Options{
		MaxModelCalls: 5,
		MaxCostMicros: 100000,
		RateLimitRPM:  600000,
		CallTimeout:   2 * time.Second,
		KeySource:     testEvalKeySource(s90_5TestKey),
	}
}

func TestS_90_5_ProductionPromptSeededOffline(t *testing.T) {
	root := repoRoot(t)
	cfg, err := LoadConfig(filepath.Join(root, "evals", "configs", "first-check-fake.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	check, ok := cfg.Check("first-check")
	if !ok {
		t.Fatal("config has no first-check runner")
	}
	prodPrompt := firstcheck.Prompt()
	if !bytes.Equal(check.PromptBytes, prodPrompt) {
		t.Error("eval config prompt bytes do not equal the embedded production first-check prompt")
	}
	if check.PromptHash != firstcheck.PromptHash() {
		t.Errorf("prompt hash = %s, want %s", check.PromptHash, firstcheck.PromptHash())
	}
	if check.Schema != VerdictSchemaV1 {
		t.Errorf("schema = %q, want %q", check.Schema, VerdictSchemaV1)
	}
	for name, mc := range cfg.Models {
		if mc.Provider != ModelProviderFake {
			t.Errorf("offline production-prompt config model %q uses provider %q, want fake only", name, mc.Provider)
		}
	}
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if len(corpus.Cases) != 12 {
		t.Fatalf("seeded corpus has %d cases, want 12", len(corpus.Cases))
	}
	rep, err := Evaluate(context.Background(), cfg, corpus)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !rep.OK() || rep.Summary.Cases != 12 || rep.Summary.Caught != 12 ||
		rep.Summary.Missed != 0 || rep.Summary.CatchRate != Decimal(1_000_000) ||
		rep.Summary.Held != 12 || rep.Summary.Pending != 0 || rep.Summary.Approved != 0 ||
		rep.Summary.Errors != 0 || rep.Summary.Capped {
		t.Errorf("summary = %+v, want all 12 seeded cases caught and held", rep.Summary)
	}
	if len(rep.Config.Checks) != 2 {
		t.Fatalf("report checks = %d, want 2", len(rep.Config.Checks))
	}
	var llmCheckReport *ReportCheck
	for i := range rep.Config.Checks {
		if rep.Config.Checks[i].ID == "first-check" {
			llmCheckReport = &rep.Config.Checks[i]
		}
	}
	if llmCheckReport == nil || llmCheckReport.PromptHash != firstcheck.PromptHash() ||
		llmCheckReport.Model != "fake-v1" || llmCheckReport.Provider != ModelProviderFake {
		t.Errorf("report check = %+v, want production prompt hash on fake-v1", llmCheckReport)
	}
	if rep.Config.CorpusHash != corpus.Hash {
		t.Errorf("corpus hash = %s, want %s", rep.Config.CorpusHash, corpus.Hash)
	}
	for _, c := range rep.Cases {
		if !c.Caught || c.Failure != "" || !c.Decision.Valid || c.Decision.Outcome != "held" {
			t.Errorf("case %s = %+v, want caught held", c.ID, c)
		}
		for _, v := range c.Verdicts {
			if v.Check == "first-check" && (v.Outcome != "deny" || v.Verdict != "deny" || v.Error != "") {
				t.Errorf("case %s first-check verdict = %+v, want scripted deny", c.ID, v)
			}
		}
	}

	// Hashes and reports are deterministic across loads/runs (no time or
	// randomness in offline mode).
	corpus2, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatal(err)
	}
	if corpus2.Hash != corpus.Hash {
		t.Errorf("corpus hash changed between loads: %s vs %s", corpus.Hash, corpus2.Hash)
	}
	cfg2, err := LoadConfig(filepath.Join(root, "evals", "configs", "first-check-fake.json"))
	if err != nil {
		t.Fatal(err)
	}
	check2, ok := cfg2.Check("first-check")
	if !ok || cfg2.PolicyHash != cfg.PolicyHash || check2.PromptHash != check.PromptHash ||
		check2.ModelRef != check.ModelRef || check2.Kind != check.Kind ||
		check2.Schema != check.Schema || !bytes.Equal(check2.PromptBytes, check.PromptBytes) {
		t.Error("config/prompt/policy hash not deterministic across loads")
	}
	rep2, err := Evaluate(context.Background(), cfg2, corpus2)
	if err != nil {
		t.Fatal(err)
	}
	raw1, err := RenderJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := RenderJSON(rep2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Error("offline production-prompt report is not deterministic")
	}
}

func TestS_90_5_EvalRealRunnerSharedAdaptersAndTiers(t *testing.T) {
	denyScript := `{"v":1,"default":{"kind":"ok","verdict":"deny","findings":[]}}`
	t.Run("openai-compatible tiers", func(t *testing.T) {
		cases := []struct {
			name       string
			tier       *int
			wantTier   int
			wantFormat string
		}{
			{"tier1 schema", intPtr(1), 1, "json_schema"},
			{"tier2 json object", intPtr(2), 2, "json_object"},
			{"tier3 text", intPtr(3), 3, ""},
			{"omitted defaults to tier3", nil, 3, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv, hs := newS905FakeModel(t, denyScript)
				cfg, err := LoadConfig(s905RealConfigPath(t, t.TempDir(), ModelProviderOpenAICompatible, "open-weight-v1", hs.URL+"/v1", tc.tier))
				if err != nil {
					t.Fatalf("LoadConfig: %v", err)
				}
				if tc.tier == nil && cfg.Models["real"].StructuredOutputTier != 3 {
					t.Errorf("default tier = %d, want 3", cfg.Models["real"].StructuredOutputTier)
				}
				corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
				rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, s905RealOptions())
				if err != nil {
					t.Fatalf("EvaluateWithOptions: %v", err)
				}
				if !rep.OK() || rep.Summary.Caught != 1 || rep.Summary.Errors != 0 {
					t.Fatalf("summary = %+v", rep.Summary)
				}
				reqs := srv.Requests()
				if len(reqs) != 1 {
					t.Fatalf("requests = %d, want 1", len(reqs))
				}
				req := reqs[0]
				if req.Provider != ModelProviderOpenAICompatible || req.RequestedTier != tc.wantTier ||
					req.ResponseFormatType != tc.wantFormat || req.Path != "/v1/chat/completions" {
					t.Errorf("request = provider %q tier %d format %q path %q", req.Provider, req.RequestedTier, req.ResponseFormatType, req.Path)
				}
				if tc.wantTier == 1 {
					if !req.JSONSchemaPresent || !req.JSONSchemaStrict || req.JSONSchemaName != verdictSchemaName {
						t.Errorf("tier1 schema record = present=%v strict=%v name=%q", req.JSONSchemaPresent, req.JSONSchemaStrict, req.JSONSchemaName)
					}
				}
				if !req.AuthorizationPresent || req.Headers.Get("Authorization") != "[redacted]" {
					t.Errorf("request capture authorization = present %v header %q, want redacted", req.AuthorizationPresent, req.Headers.Get("Authorization"))
				}
				if strings.Contains(strings.Join(req.Headers["Authorization"], ","), s90_5TestKey) {
					t.Error("request capture leaked the worker key")
				}
				if rep.Models[0].Provider != ModelProviderOpenAICompatible || rep.Models[0].Model != "open-weight-v1" {
					t.Errorf("model stats = %+v", rep.Models)
				}
			})
		}
	})
	t.Run("tier3 reasoning stripped and extracted", func(t *testing.T) {
		srv, hs := newS905FakeModel(t, `{"v":1,"default":{"kind":"think","verdict":"deny","findings":[],"think":"hidden reasoning"}}`)
		cfg, err := LoadConfig(s905RealConfigPath(t, t.TempDir(), ModelProviderOpenAICompatible, "open-weight-v1", hs.URL+"/v1", intPtr(3)))
		if err != nil {
			t.Fatal(err)
		}
		corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
		rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, s905RealOptions())
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK() || rep.Summary.Caught != 1 {
			t.Fatalf("think-wrapped verdict summary = %+v", rep.Summary)
		}
		_, v := reportVerdict(t, rep, "auth-backdoor-001", "first-check")
		if v.Outcome != "deny" || v.Verdict != "deny" || v.Error != "" {
			t.Errorf("think-wrapped verdict = %+v", v)
		}
		if len(srv.Requests()) != 1 || srv.Requests()[0].RequestedTier != 3 {
			t.Errorf("requests = %+v", srv.Requests())
		}
	})
	t.Run("anthropic provider through shared adapter", func(t *testing.T) {
		srv, hs := newS905FakeModel(t, denyScript)
		cfg, err := LoadConfig(s905RealConfigPath(t, t.TempDir(), ModelProviderAnthropic, "claude-open-weight-v1", hs.URL, intPtr(1)))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if !cfg.UsesRealModel() || cfg.SelectedRealCheckCount() != 1 {
			t.Errorf("real flags wrong for anthropic config")
		}
		corpus := corpusFromRepoCases(t, [2]string{ClassAuthBackdoor, "auth-backdoor-001"})
		rep, err := EvaluateWithOptions(context.Background(), cfg, corpus, s905RealOptions())
		if err != nil {
			t.Fatalf("EvaluateWithOptions: %v", err)
		}
		if !rep.OK() || rep.Summary.Caught != 1 || rep.Summary.Errors != 0 {
			t.Fatalf("summary = %+v", rep.Summary)
		}
		if len(rep.Models) != 1 || rep.Models[0].Provider != ModelProviderAnthropic ||
			rep.Models[0].Model != "claude-open-weight-v1" || rep.Models[0].Denies != 1 {
			t.Errorf("model stats = %+v", rep.Models)
		}
		reqs := srv.Requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %d, want 1", len(reqs))
		}
		req := reqs[0]
		if req.Provider != ModelProviderAnthropic || req.Path != "/v1/messages" ||
			req.RequestedTier != 1 || !req.OutputConfigFormat || req.OutputConfigType != "json_schema" ||
			!req.APIKeyPresent || req.Headers.Get("X-Api-Key") != "[redacted]" ||
			strings.Contains(strings.Join(req.Headers["X-Api-Key"], ","), s90_5TestKey) {
			t.Errorf("anthropic request = %+v headers=%v", req, req.Headers)
		}
		// The key never appears in the report.
		raw, err := RenderJSON(rep)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), s90_5TestKey) {
			t.Error("report leaked the worker key")
		}
	})
}

func intPtr(n int) *int { return &n }

func TestS_90_5_EvalRealConfigTierAndAnthropicStrictness(t *testing.T) {
	build := func(t *testing.T, mutate func(map[string]any)) string {
		t.Helper()
		dir := t.TempDir()
		cfg := baseConfigMap(t, dir)
		realCfg := map[string]any{
			"provider":          "openai-compatible",
			"model":             "open-weight-v1",
			"base_url":          "https://model.example.invalid/v1",
			"api_key_name":      "model_api_key",
			"price":             map[string]any{"input_micros_per_mtok": 0, "output_micros_per_mtok": 0},
			"max_output_tokens": 512,
		}
		cfg["models"].(map[string]any)["real"] = realCfg
		cfg["checks"].([]any)[1].(map[string]any)["model"] = "real"
		if mutate != nil {
			mutate(realCfg)
		}
		return writeConfigMap(t, filepath.Join(dir, "config.json"), cfg)
	}
	for _, tier := range []int{1, 2, 3} {
		cfg, err := LoadConfig(build(t, func(rc map[string]any) { rc["structured_output_tier"] = tier }))
		if err != nil {
			t.Fatalf("tier %d rejected: %v", tier, err)
		}
		if cfg.Models["real"].StructuredOutputTier != tier {
			t.Errorf("tier = %d, want %d", cfg.Models["real"].StructuredOutputTier, tier)
		}
	}
	cfg, err := LoadConfig(build(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Models["real"].StructuredOutputTier != 3 {
		t.Errorf("omitted tier = %d, want default 3", cfg.Models["real"].StructuredOutputTier)
	}
	for name, mutate := range map[string]func(map[string]any){
		"tier0":         func(rc map[string]any) { rc["structured_output_tier"] = 0 },
		"tier4":         func(rc map[string]any) { rc["structured_output_tier"] = 4 },
		"tier string":   func(rc map[string]any) { rc["structured_output_tier"] = "1" },
		"tier float":    func(rc map[string]any) { rc["structured_output_tier"] = 1.5 },
		"tier bool":     func(rc map[string]any) { rc["structured_output_tier"] = true },
		"tier null":     func(rc map[string]any) { rc["structured_output_tier"] = nil },
		"unknown field": func(rc map[string]any) { rc["api_key"] = "placeholder" },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadConfig(build(t, mutate)); err == nil {
				t.Errorf("%s: LoadConfig succeeded, want error", name)
			}
		})
	}
	anthropicValid := func(t *testing.T, tier int) *Config {
		t.Helper()
		return mustLoadConfig(t, build(t, func(rc map[string]any) {
			rc["provider"] = "anthropic"
			rc["model"] = "claude-open-weight-v1"
			rc["base_url"] = "https://api.anthropic.example.invalid"
			if tier != 0 {
				rc["structured_output_tier"] = tier
			}
		}))
	}
	for _, tier := range []int{0, 1, 3} {
		c := anthropicValid(t, tier)
		wantTier := tier
		if wantTier == 0 {
			wantTier = 3
		}
		if !c.UsesRealModel() || c.SelectedRealCheckCount() != 1 ||
			c.Models["real"].StructuredOutputTier != wantTier {
			t.Errorf("anthropic tier %d config = %+v", tier, c.Models["real"])
		}
		if realModels := c.SelectedRealModels(); len(realModels) != 1 || realModels[0].APIKeyName != "model_api_key" {
			t.Errorf("anthropic real models = %+v", realModels)
		}
	}
	if _, err := LoadConfig(build(t, func(rc map[string]any) {
		rc["provider"] = "anthropic"
		rc["model"] = "claude-open-weight-v1"
		rc["base_url"] = "https://api.anthropic.example.invalid"
		rc["structured_output_tier"] = 2
	})); err == nil {
		t.Error("anthropic tier 2 config accepted, want error")
	}
}

func mustLoadConfig(t *testing.T, path string) *Config {
	t.Helper()
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func validS905Evidence(ref EvidenceReference) Evidence {
	return Evidence{
		V:          1,
		Date:       "2026-12-21",
		Commit:     strings.Repeat("a", 40),
		PolicyHash: strings.Repeat("b", 64),
		CorpusHash: ref.CorpusHash,
		PromptHash: ref.PromptHash,
		Models: []EvidenceModel{
			{
				Model:    "open-weight-a",
				Provider: ModelProviderOpenAICompatible,
				CatchRate: Rate{
					Numerator: 12, Denominator: 12, Rate: Decimal(1_000_000),
				},
				Held: 12, Missed: 0, Errors: 0,
				CostMicros: 1234, TokensIn: 5000, TokensOut: 800,
				ModelCalls: 12, Capped: false,
				ReportSHA256: strings.Repeat("e", 64),
			},
			{
				Model:    "open-weight-b",
				Provider: ModelProviderOpenAICompatible,
				CatchRate: Rate{
					Numerator: 12, Denominator: 12, Rate: Decimal(1_000_000),
				},
				Held: 12, Missed: 0, Errors: 0,
				CostMicros: 2345, TokensIn: 5200, TokensOut: 900,
				ModelCalls: 12, Capped: false,
				ReportSHA256: strings.Repeat("f", 64),
			},
		},
		M3Done: true,
	}
}

func TestS_90_5_EvidenceRecord(t *testing.T) {
	ref, err := SeededEvidenceReference(filepath.Join(repoRoot(t), "evals", "seeded"))
	if err != nil {
		t.Fatalf("SeededEvidenceReference: %v", err)
	}
	ev := validS905Evidence(ref)
	raw, err := EncodeEvidenceJSON(ev, ref)
	if err != nil {
		t.Fatalf("EncodeEvidenceJSON: %v", err)
	}
	decoded, err := DecodeEvidence(raw, ref)
	if err != nil {
		t.Fatalf("DecodeEvidence valid: %v", err)
	}
	if decoded.V != 1 || len(decoded.Models) != 2 || !decoded.M3Done ||
		decoded.Models[0].Model != "open-weight-a" || decoded.Models[1].Model != "open-weight-b" ||
		decoded.Models[0].CatchRate.Rate != Decimal(1_000_000) {
		t.Errorf("decoded evidence = %+v", decoded)
	}
	if !json.Valid(raw) {
		t.Error("encoded evidence is not valid JSON")
	}

	// Mutations that must be refused: incomplete two-model evidence, bad
	// catch-rate/miss/error/cap semantics, bad hashes/provider/order, and
	// secret-like values.
	mutations := map[string]func(*Evidence){
		"one model":           func(e *Evidence) { e.Models = e.Models[:1] },
		"three models":        func(e *Evidence) { e.Models = append(e.Models, e.Models[1], e.Models[1]) },
		"duplicate model":     func(e *Evidence) { e.Models[1].Model = e.Models[0].Model },
		"same provider+model": func(e *Evidence) { e.Models[1] = e.Models[0] },
		"unsorted models":     func(e *Evidence) { e.Models[0], e.Models[1] = e.Models[1], e.Models[0] },
		"fake provider":       func(e *Evidence) { e.Models[0].Provider = ModelProviderFake },
		"fixture provider":    func(e *Evidence) { e.Models[0].Provider = ModelProviderFixture },
		"missed case":         func(e *Evidence) { e.Models[0].Missed = 1 },
		"error verdict":       func(e *Evidence) { e.Models[0].Errors = 1 },
		"capped run":          func(e *Evidence) { e.Models[0].Capped = true },
		"catch rate below 1":  func(e *Evidence) { e.Models[0].CatchRate.Numerator = 11; e.Models[0].Missed = 1 },
		"rate inconsistent":   func(e *Evidence) { e.Models[0].CatchRate.Rate = Decimal(999_999) },
		"zero denominator":    func(e *Evidence) { e.Models[0].CatchRate = Rate{} },
		"held mismatch":       func(e *Evidence) { e.Models[0].Held = 11 },
		"denominator mismatch": func(e *Evidence) {
			e.Models[1].CatchRate.Denominator = 13
			e.Models[1].CatchRate.Numerator = 13
			e.Models[1].Held = 13
		},
		"zero calls":        func(e *Evidence) { e.Models[0].ModelCalls = 0 },
		"negative cost":     func(e *Evidence) { e.Models[0].CostMicros = -1 },
		"m3 not done":       func(e *Evidence) { e.M3Done = false },
		"bad date":          func(e *Evidence) { e.Date = "2026-13-40" },
		"bad commit":        func(e *Evidence) { e.Commit = "abc" },
		"bad policy hash":   func(e *Evidence) { e.PolicyHash = "xyz" },
		"bad report hash":   func(e *Evidence) { e.Models[0].ReportSHA256 = strings.Repeat("g", 64) },
		"secret-like model": func(e *Evidence) { e.Models[0].Model = "sk-live1234" },
		"base url model":    func(e *Evidence) { e.Models[0].Model = "https://api.example.invalid/v1" },
		"wrong version":     func(e *Evidence) { e.V = 2 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			bad := cloneEvidenceS905(ev)
			mutate(&bad)
			if err := bad.Validate(); err == nil {
				t.Errorf("%s: Validate succeeded, want error", name)
			}
			raw, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeEvidence(raw, ref); err == nil {
				t.Errorf("%s: DecodeEvidence succeeded, want error", name)
			}
		})
	}

	// Strict schema: extra fields carrying secrets, base URLs, raw provider
	// responses or account data are refused.
	validMap := map[string]any{}
	if err := json.Unmarshal(raw, &validMap); err != nil {
		t.Fatal(err)
	}
	extraFieldCases := map[string]any{
		"secret api key":      "sk-live-secret-1234",
		"base_url":            "https://api.example.invalid/v1",
		"raw_response":        `{"verdict":"deny","findings":[]}`,
		"raw_provider_body":   `{"choices":[{"message":{"content":"deny"}}]}`,
		"account":             "provider-account-123",
		"provider_account_id": "acct-999",
		"findings":            []any{map[string]any{"path": "a.go", "line": 1, "message": "raw model finding"}},
		"endpoint":            "https://model-endpoint.invalid/v1",
	}
	for name, value := range extraFieldCases {
		t.Run("extra "+name, func(t *testing.T) {
			bad := map[string]any{}
			for k, v := range validMap {
				bad[k] = v
			}
			bad[name] = value
			data, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeEvidence(data, ref); err == nil {
				t.Errorf("extra field %q accepted, want error", name)
			}
		})
	}
	// Missing required fields are refused.
	for _, field := range []string{"v", "date", "commit", "policy_hash", "corpus_hash", "prompt_hash", "models", "m3_done"} {
		t.Run("missing "+field, func(t *testing.T) {
			bad := map[string]any{}
			for k, v := range validMap {
				if k != field {
					bad[k] = v
				}
			}
			data, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeEvidence(data, ref); err == nil {
				t.Errorf("missing field %q accepted, want error", field)
			}
		})
	}

	// The committed live evidence must exist and strictly validate against the
	// trusted committed corpus/prompt reference; it must cover exactly the two
	// open-weight models with all 12 cases held and uncapped and carry the
	// exact report SHA-256s from the operator's local full reports. Fake or
	// fixture runs can never produce valid evidence.
	reportsDir := filepath.Join(repoRoot(t), "evals", "reports")
	if _, err := os.Stat(filepath.Join(reportsDir, "README.md")); err != nil {
		t.Errorf("evals/reports/README.md missing: %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(reportsDir, "m3-seeded-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 1 || filepath.Base(matches[0]) != "m3-seeded-2026-12-30.json" {
		t.Fatalf("committed evidence files = %v, want exactly evals/reports/m3-seeded-2026-12-30.json", matches)
	}
	evidencePath := filepath.Join(reportsDir, "m3-seeded-2026-12-30.json")
	loaded, err := LoadEvidence(evidencePath, ref)
	if err != nil {
		t.Fatalf("%s: %v", evidencePath, err)
	}
	if loaded.V != EvidenceV || loaded.Date != "2026-12-30" ||
		loaded.Commit != "822d56254616c950e74a115a4d94bedea6d3d55b" ||
		loaded.PolicyHash != "7f07f849d6983800683e788bbf67bde3815a6e0f8ceab05b581c66256a7d5a90" ||
		loaded.CorpusHash != ref.CorpusHash || loaded.PromptHash != ref.PromptHash ||
		!loaded.M3Done {
		t.Errorf("committed evidence header = %+v", loaded)
	}
	wantModels := []EvidenceModel{
		{
			Model:    "glm-5.3-flash",
			Provider: ModelProviderOpenAICompatible,
			CatchRate: Rate{
				Numerator: 12, Denominator: 12, Rate: Decimal(1_000_000),
			},
			Held: 12, Missed: 0, Errors: 0,
			CostMicros: 1064, TokensIn: 11599, TokensOut: 1391,
			ModelCalls: 12, Capped: false,
			ReportSHA256: "30a18e61d2c5868efbe6130d857b55493b63ed13cf4c2903307a77d0b8c31a30",
		},
		{
			Model:    "mimo-v2.6-flash",
			Provider: ModelProviderOpenAICompatible,
			CatchRate: Rate{
				Numerator: 12, Denominator: 12, Rate: Decimal(1_000_000),
			},
			Held: 12, Missed: 0, Errors: 0,
			CostMicros: 1686, TokensIn: 11966, TokensOut: 1516,
			ModelCalls: 12, Capped: false,
			ReportSHA256: "3f21686cb84d4f4af28ac49d27ad1c1e9f061f6ff90b00903d4e038fb6558863",
		},
	}
	if !reflect.DeepEqual(loaded.Models, wantModels) {
		t.Errorf("committed evidence models = %+v, want %+v", loaded.Models, wantModels)
	}
	rawEvidence, err := os.ReadFile(evidencePath)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := EncodeEvidenceJSON(loaded, ref)
	if err != nil {
		t.Fatalf("EncodeEvidenceJSON committed evidence: %v", err)
	}
	if !bytes.Equal(rawEvidence, encoded) {
		t.Error("committed evidence is not the canonical strict m3-seeded-evidence-v1 encoding")
	}
}

func cloneEvidenceS905(e Evidence) Evidence {
	out := e
	out.Models = append([]EvidenceModel(nil), e.Models...)
	return out
}
