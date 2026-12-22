package facts_test

import (
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_90_4_LLMPolicyProposalRoundTrip(t *testing.T) {
	base := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	baseHash := engine.HashPolicy(base)
	p := firstcheck.FirstCheckPolicy("m", []string{"alice"}, []string{"acme/app"})
	p.Models = map[string]engine.ModelEndpoint{"m": {
		Provider: engine.ProviderAnthropic,
		Model:    "claude-test",
		BaseURL:  "https://api.anthropic.com",
		KeyName:  "model_api_key",
		Price:    engine.TokenPrice{InputMicrosPerMTok: 1000, OutputMicrosPerMTok: 2000},
		Limits:   engine.ModelLimits{ContextTokens: 200000, MaxOutputTokens: 8192},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 1, Refusals: "error",
			ReasoningOutput: engine.ReasoningOutput{ThinkTags: true, ReasoningContent: true},
		},
	}}
	p.Checks[1].LLM.Fallback = true
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("LLM policy invalid: %v", err)
	}
	ph := engine.HashPolicy(p)
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	action := validProposalAction("policy.change", baseHash, at)
	action.PolicyHash = ph
	created := facts.ProposalCreated{
		ProposalID:       "prp_" + "0123456789abcdef0123456789abcdef",
		Action:           action,
		Policy:           &p,
		ProposerPersonID: "per_" + "0123456789abcdef0123456789abcdef",
	}
	if err := facts.ValidateProposalCreated(created, org, at); err != nil {
		t.Fatalf("ValidateProposalCreated rejected LLM policy: %v", err)
	}
	body, err := events.CanonicalBody(events.Envelope{
		V: events.Version, Org: org, Seq: 1, At: at.Format(events.AtLayout),
		Type: facts.TypePolicyVersion, Actor: "app", Subject: ph, Writer: facts.WriterApp,
		Payload: facts.PolicyVersion{Policy: p},
	})
	if err != nil {
		t.Fatal(err)
	}
	var pv facts.PolicyVersion
	if err := facts.DecodePayload(body, []string{"policy"}, &pv); err != nil {
		t.Fatalf("policy.version LLM policy decode: %v", err)
	}
	if engine.HashPolicy(pv.Policy) != ph || pv.Policy.Models["m"].Model != "claude-test" ||
		pv.Policy.Checks[1].Kind != engine.CheckKindLLM || pv.Policy.Checks[1].LLM == nil ||
		!pv.Policy.Checks[1].LLM.Fallback || pv.Policy.Models["m"].Capability.ReasoningOutput.ReasoningContent != true {
		t.Errorf("policy.version round trip lost LLM fields: %+v", pv.Policy)
	}
}
