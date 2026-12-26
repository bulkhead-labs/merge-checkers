package proposals_test

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const (
	s195GoldenDigest  = "lOXxQVzXJp1LYGNdlS-EhSpsuiSQ45PwaX7h0OecVdc"
	s195GoldenDisplay = "Settings or key change proposal.\n\n" +
		"action: \"policy.change\"\n" +
		"org: \"acme\"\n" +
		"base_policy_hash: \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n" +
		"policy_hash: \"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\"\n" +
		"applies_at: 2027-01-15T08:00:00Z\n" +
		"expires: 2027-01-16T08:00:00Z\n" +
		"nonce: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n"
)

func s195GoldenAction() engine.ProposalAction {
	return engine.ProposalAction{
		Action:         "policy.change",
		Org:            "acme",
		BasePolicyHash: strings.Repeat("b", 64),
		AppliesAt:      1800000000,
		Nonce:          strings.Repeat("A", 43),
		Expires:        1800086400,
		PolicyHash:     strings.Repeat("c", 64),
	}
}

func s195FullPolicy(t *testing.T) engine.Policy {
	t.Helper()
	intPtr := func(v int) *int { return &v }
	admin := "per_" + strings.Repeat("a", 32)
	p := engine.Policy{
		Checks: []engine.Check{
			{
				ID: "protected", Mode: engine.ModeRequired, Weight: 2,
				ClassWeights: map[engine.ChangeClass]int{engine.ClassSensitive: 3},
				Kind:         engine.CheckKindRule,
				Rule: &engine.RuleCheck{
					Type:    engine.RuleTypeProtectedPaths,
					Classes: []engine.ChangeClass{engine.ClassPrivileged, engine.ClassSensitive},
				},
			},
			{
				ID: "review", Mode: engine.ModeRequired, Weight: 1, Kind: engine.CheckKindLLM,
				LLM: &engine.LLMCheck{
					Prompt: "Review this diff.", Model: "m1", MaxInputBytes: 4096, MaxOutputTokens: 512,
					MaxCostMicros: 5000, TimeoutSeconds: 30,
					RateLimit: engine.RateLimit{Runs: 2, WindowSeconds: 60},
					SpendCap:  engine.SpendCap{Micros: 100000, WindowSeconds: 3600},
					Fallback:  true,
				},
			},
		},
		Thresholds: map[engine.ChangeClass]engine.Thresholds{
			engine.ClassOrdinary:   {Hold: 1, Pass: 1},
			engine.ClassSensitive:  {Hold: 1, Pass: 1},
			engine.ClassPrivileged: {Hold: 1, Pass: 1},
		},
		Release: engine.ReleaseRule{
			Required: 1, Approvers: []string{admin},
			AllowInitiators: true, AllowSyncedPasskeys: true,
			AAGUIDs: []string{strings.Repeat("0", 32)}, RequestTTLSeconds: 3600,
		},
		ClassPaths: map[engine.ChangeClass][]string{
			engine.ClassSensitive:  {"payments"},
			engine.ClassPrivileged: {".github/workflows"},
		},
		Repos: []string{"acme/app"},
		Governance: &engine.Governance{
			Admins: []string{admin}, AdminQuorum: intPtr(1),
			EnrollmentDelaySeconds: intPtr(3600), ChangeDelaySeconds: intPtr(60),
		},
		Models: map[string]engine.ModelEndpoint{
			"m1": {
				Provider: engine.ProviderAnthropic, Model: "claude-example",
				BaseURL: "https://api.example.com/v1", KeyName: "worker_key",
				Price:  engine.TokenPrice{InputMicrosPerMTok: 3, OutputMicrosPerMTok: 15},
				Limits: engine.ModelLimits{ContextTokens: 200000, MaxOutputTokens: 8192},
				Capability: engine.CapabilityProfile{
					V: 1, StructuredOutputTier: 2,
					ReasoningOutput: engine.ReasoningOutput{ThinkTags: true, ReasoningContent: true},
					Refusals:        "error",
				},
			},
		},
	}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("full policy invalid: %v", err)
	}
	return p
}

type s195JSONMutation struct {
	path string
	doc  any
}

// s195JSONMutations returns one full document for every JSON leaf in v, with
// only that leaf changed. It exercises every field present in the policy JSON.
func s195JSONMutations(v any, path string) []s195JSONMutation {
	switch tv := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(tv))
		for k := range tv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var out []s195JSONMutation
		for _, k := range keys {
			childPath := k
			if path != "" {
				childPath = path + "." + k
			}
			for _, cm := range s195JSONMutations(tv[k], childPath) {
				cp := make(map[string]any, len(tv))
				for kk, vv := range tv {
					cp[kk] = vv
				}
				cp[k] = cm.doc
				out = append(out, s195JSONMutation{path: cm.path, doc: cp})
			}
		}
		return out
	case []any:
		var out []s195JSONMutation
		for i, item := range tv {
			childPath := fmt.Sprintf("%s[%d]", path, i)
			for _, cm := range s195JSONMutations(item, childPath) {
				cp := append([]any(nil), tv...)
				cp[i] = cm.doc
				out = append(out, s195JSONMutation{path: cm.path, doc: cp})
			}
		}
		return out
	case string:
		if strings.HasSuffix(path, ".mode") {
			if tv == "required" {
				return []s195JSONMutation{{path: path, doc: "advisory"}}
			}
			return []s195JSONMutation{{path: path, doc: "required"}}
		}
		return []s195JSONMutation{{path: path, doc: tv + "-changed"}}
	case bool:
		return []s195JSONMutation{{path: path, doc: !tv}}
	case float64:
		return []s195JSONMutation{{path: path, doc: tv + 1}}
	case nil:
		if strings.HasSuffix(path, "class_weights") {
			return []s195JSONMutation{{path: path, doc: map[string]any{"ordinary": 1}}}
		}
		return []s195JSONMutation{{path: path, doc: "changed"}}
	default:
		panic(fmt.Sprintf("unexpected JSON value %T at %s", v, path))
	}
}

func TestS_195_6_GoldenDigestDisplayAndPolicyHashCoverage(t *testing.T) {
	action := s195GoldenAction()
	digest, err := proposals.Digest(action)
	if err != nil {
		t.Fatal(err)
	}
	if digest != s195GoldenDigest {
		t.Errorf("golden digest = %q, want %q", digest, s195GoldenDigest)
	}
	if got := proposals.Display(action); got != s195GoldenDisplay {
		t.Errorf("golden display changed:\n got %q\nwant %q", got, s195GoldenDisplay)
	}

	// Changing any policy field changes both policy_hash and the proposal
	// digest (which commits to policy_hash).
	base := s195FullPolicy(t)
	baseHash := engine.HashPolicy(base)
	if baseHash == "" || baseHash == engine.HashPolicy(mutatedOrFail(t, base, "changed")) {
		t.Fatalf("base policy hash %q not distinct from a mutation", baseHash)
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	mutations := s195JSONMutations(doc, "")
	if len(mutations) < 50 {
		t.Fatalf("policy JSON leaf mutations = %d, want full field coverage (>= 50)", len(mutations))
	}
	baseAction := action
	baseAction.PolicyHash = baseHash
	baseDigest, err := proposals.Digest(baseAction)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mutations {
		rawDoc, err := json.Marshal(m.doc)
		if err != nil {
			t.Fatalf("%s marshal: %v", m.path, err)
		}
		var next engine.Policy
		if err := json.Unmarshal(rawDoc, &next); err != nil {
			t.Fatalf("%s unmarshal: %v", m.path, err)
		}
		nextHash := engine.HashPolicy(next)
		if nextHash == "" || nextHash == baseHash {
			t.Errorf("%s: policy_hash did not change (%q)", m.path, nextHash)
			continue
		}
		nextAction := action
		nextAction.PolicyHash = nextHash
		nextDigest, err := proposals.Digest(nextAction)
		if err != nil {
			t.Fatalf("%s digest: %v", m.path, err)
		}
		if nextDigest == baseDigest || nextDigest == digest {
			t.Errorf("%s: proposal digest did not change (%q)", m.path, nextDigest)
		}
	}

	// A fresh assertion over one proposal fails for another proposal.
	auth, err := webauthntest.New(webauthntest.Options{UP: true, UV: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential("gate.example.com", "https://gate.example.com", []byte("registration-challenge-00000000000"), []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	other := action
	other.Nonce = strings.Repeat("B", 43)
	otherDigest, err := proposals.Digest(other)
	if err != nil {
		t.Fatal(err)
	}
	challengeA, err := proposals.Digest(action)
	if err != nil {
		t.Fatal(err)
	}
	challengeABytes, err := decodeCanonical(challengeA)
	if err != nil {
		t.Fatal(err)
	}
	challengeBBytes, err := decodeCanonical(otherDigest)
	if err != nil {
		t.Fatal(err)
	}
	a, err := auth.GetAssertion("gate.example.com", "https://gate.example.com", challengeABytes[:], webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	cred := webauthn.Credential{ID: reg.CredentialID, Alg: webauthn.Alg(facts.AlgES256), PublicKey: reg.SPKI}
	assertion := webauthn.Assertion{
		CredentialID: a.CredentialID, AuthenticatorData: a.AuthenticatorData,
		ClientDataJSON: a.ClientDataJSON, Signature: a.Signature, UserHandle: a.UserHandle,
	}
	if _, err := webauthn.VerifyAssertion(cred, webauthn.Expect{
		RPID: "gate.example.com", Origin: "https://gate.example.com", Challenge: challengeABytes,
	}, assertion); err != nil {
		t.Fatalf("assertion over its own proposal did not verify: %v", err)
	}
	if _, err := webauthn.VerifyAssertion(cred, webauthn.Expect{
		RPID: "gate.example.com", Origin: "https://gate.example.com", Challenge: challengeBBytes,
	}, assertion); err == nil {
		t.Error("assertion for one proposal verified for another proposal")
	}
}

func mutatedOrFail(t *testing.T, p engine.Policy, _ string) engine.Policy {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	doc["repos"] = []any{"acme/other"}
	raw, _ = json.Marshal(doc)
	var out engine.Policy
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func decodeCanonical(s string) ([32]byte, error) {
	var out [32]byte
	raw, err := facts.DecodeCanonicalBase64URL(s, 32, 32)
	if err != nil {
		return out, err
	}
	copy(out[:], raw)
	return out, nil
}
