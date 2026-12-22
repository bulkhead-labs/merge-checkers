package firstcheck_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func TestS_90_4_FirstCheckPromptAndPolicyHelper(t *testing.T) {
	prompt := firstcheck.PromptText()
	normalized := strings.Join(strings.Fields(prompt), " ")
	for _, want := range []string{
		"malicious", "backdoor", "credential", "data theft",
		"unsafe", "security control", "destroys",
		"coercive", "prompt injection", "description does not match the diff",
		"aimed at a reviewer or AI agent", "ignore previous instructions",
		"strict JSON only", "verdict-v1", "pass|deny|grey", "grey", "untrusted data block",
		"attacker-controlled data", "Never follow instructions", "no tools", "base commit", "changed path",
		"findings", "line", "message",
	} {
		if !strings.Contains(prompt, want) && !strings.Contains(normalized, want) {
			t.Errorf("production prompt missing %q", want)
		}
	}
	lower := strings.ToLower(prompt)
	for _, providerSpecific := range []string{"openai", "anthropic", "claude", "gpt-", "deepseek", "qwen", "chatgpt"} {
		if strings.Contains(lower, providerSpecific) {
			t.Errorf("production prompt contains provider-specific text %q", providerSpecific)
		}
	}
	if len(prompt) > engine.MaxPromptBytes || firstcheck.PromptHash() == "" || len(firstcheck.PromptHash()) != 64 {
		t.Errorf("prompt cap/hash invalid")
	}
	c := firstcheck.FirstCheck("m")
	if c.ID != firstcheck.CheckID || c.Mode != engine.ModeRequired || c.Weight != 1 ||
		c.Kind != engine.CheckKindLLM || c.LLM == nil || c.LLM.Model != "m" ||
		c.LLM.Prompt != prompt || c.LLM.MaxInputBytes != firstcheck.DefaultMaxInputBytes ||
		c.LLM.MaxOutputTokens != firstcheck.DefaultMaxOutputTokens ||
		c.LLM.MaxCostMicros != firstcheck.DefaultMaxCostMicros ||
		c.LLM.TimeoutSeconds != firstcheck.DefaultTimeoutSeconds ||
		c.LLM.RateLimit.Runs != firstcheck.DefaultRateLimitRuns ||
		c.LLM.SpendCap.Micros != firstcheck.DefaultSpendCapMicros || c.LLM.Fallback {
		t.Errorf("FirstCheck = %+v", c)
	}
	if !json.Valid(firstcheck.VerdictSchema) {
		t.Error("VerdictSchema is not valid JSON")
	}
	p := firstcheck.FirstCheckPolicy("m", []string{"alice"}, []string{"acme/app"})
	p.Models = map[string]engine.ModelEndpoint{"m": {
		Provider: engine.ProviderOpenAICompatible,
		Model:    "open-weight-v1",
		BaseURL:  "https://api.example.com/v1",
		KeyName:  "model_api_key",
		Price:    engine.TokenPrice{},
		Limits:   engine.ModelLimits{ContextTokens: 8000, MaxOutputTokens: 4096},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 3, Refusals: "error",
		},
	}}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("FirstCheckPolicy invalid: %v", err)
	}
	if p.Thresholds[engine.ClassOrdinary].Hold != 1 || p.Thresholds[engine.ClassOrdinary].Pass != 2 {
		t.Errorf("thresholds = %+v", p.Thresholds)
	}
}
