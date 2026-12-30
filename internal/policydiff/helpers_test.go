package policydiff

import (
	"encoding/json"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const (
	testOrg  = "acme"
	testRepo = "app"
	testHead = "0123456789abcdef0123456789abcdef01234567"
	testBase = "fedcba9876543210fedcba9876543210fedcba98"
)

func basePolicy() engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: "review", Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	p.Repos = []string{"acme/app"}
	return p
}

func clonePolicy(t *testing.T, p engine.Policy) engine.Policy {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("clone policy marshal: %v", err)
	}
	var out engine.Policy
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("clone policy unmarshal: %v", err)
	}
	return out
}

func intPtr(n int) *int { return &n }

// validPolicy fills thresholds so every class has valid hold/pass values for
// the required weights in p. It keeps class-specific weights in mind.
func validPolicy(t *testing.T, p engine.Policy) engine.Policy {
	t.Helper()
	if p.Thresholds == nil {
		p.Thresholds = map[engine.ChangeClass]engine.Thresholds{}
	}
	for _, class := range changeClasses() {
		total := 0
		for _, c := range p.Checks {
			if c.Mode == engine.ModeRequired {
				total += engine.EffectiveWeight(c, class)
			}
		}
		if total == 0 {
			continue
		}
		th, ok := p.Thresholds[class]
		if !ok || th.Hold < 1 || th.Hold > total || th.Pass < 1 || th.Pass > total {
			th = engine.Thresholds{Hold: 1, Pass: 1}
			if th.Pass > total {
				th.Pass = total
			}
			p.Thresholds[class] = th
		}
	}
	if len(p.Release.Approvers) == 0 {
		p.Release.Approvers = []string{"alice"}
	}
	if p.Release.Required < 1 || p.Release.Required > len(p.Release.Approvers) {
		p.Release.Required = 1
	}
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("test policy is invalid: %v", err)
	}
	return p
}

func defaultThresholds(hold, pass int) map[engine.ChangeClass]engine.Thresholds {
	return map[engine.ChangeClass]engine.Thresholds{
		engine.ClassOrdinary:   {Hold: hold, Pass: pass},
		engine.ClassSensitive:  {Hold: hold, Pass: pass},
		engine.ClassPrivileged: {Hold: hold, Pass: pass},
	}
}

func modelEndpoint(provider, model, baseURL, keyName string) engine.ModelEndpoint {
	return engine.ModelEndpoint{
		Provider: provider,
		Model:    model,
		BaseURL:  baseURL,
		KeyName:  keyName,
		Price:    engine.TokenPrice{InputMicrosPerMTok: 100, OutputMicrosPerMTok: 200},
		Limits:   engine.ModelLimits{ContextTokens: 1000, MaxOutputTokens: 100},
		Capability: engine.CapabilityProfile{
			V: 1, StructuredOutputTier: 1, Refusals: "error",
		},
	}
}

func llmCheck(id string, mode engine.CheckMode, modelRef, prompt string) engine.Check {
	return engine.Check{
		ID:     id,
		Mode:   mode,
		Weight: 1,
		Kind:   engine.CheckKindLLM,
		LLM: &engine.LLMCheck{
			Prompt:          prompt,
			Model:           modelRef,
			MaxInputBytes:   100,
			MaxOutputTokens: 50,
			MaxCostMicros:   1000,
			TimeoutSeconds:  30,
			RateLimit:       engine.RateLimit{Runs: 2, WindowSeconds: 60},
			SpendCap:        engine.SpendCap{Micros: 10000, WindowSeconds: 3600},
		},
	}
}

func llmBasePolicy(t *testing.T, mode engine.CheckMode) engine.Policy {
	t.Helper()
	p := basePolicy()
	p.Checks = []engine.Check{llmCheck("review", mode, "m1", "Review this PR.")}
	p.Models = map[string]engine.ModelEndpoint{
		"m1": modelEndpoint(engine.ProviderOpenAICompatible, "gpt-x", "https://api.example.com/v1", "main_key"),
	}
	p.Thresholds = defaultThresholds(1, 1)
	return validPolicy(t, p)
}

func equalPolicy(t *testing.T, a, b engine.Policy) bool {
	t.Helper()
	ra, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(ra) == string(rb)
}

func equalDiff(a, b Diff) bool {
	ra, err := json.Marshal(a)
	if err != nil {
		return false
	}
	rb, err := json.Marshal(b)
	if err != nil {
		return false
	}
	return string(ra) == string(rb)
}

func findChange(d Diff, path string, effect Effect) (Change, bool) {
	for _, c := range d.Changes {
		if c.Path == path && c.Effect == effect {
			return c, true
		}
	}
	return Change{}, false
}

func hasChangeWhere(d Diff, match func(Change) bool) bool {
	for _, c := range d.Changes {
		if match(c) {
			return true
		}
	}
	return false
}

func subjectForClass(p engine.Policy, class engine.ChangeClass) engine.Subject {
	key := engine.Key{
		Org: testOrg, Repo: testRepo, Head: testHead, Base: testBase, BaseRef: "main",
		PolicyHash: engine.HashPolicy(p),
	}
	return engine.Subject{Key: key, PR: 1, Class: class, InitiatorsComplete: true, DeniesKnown: true}
}

func verdictsForClass(p engine.Policy, class engine.ChangeClass, kinds map[string]engine.VerdictKind) []engine.Verdict {
	s := subjectForClass(p, class)
	id := engine.DecisionID(s.Key)
	out := make([]engine.Verdict, 0, len(p.Checks))
	for _, c := range p.Checks {
		k, ok := kinds[c.ID]
		if !ok {
			continue
		}
		out = append(out, engine.Verdict{
			Check: c.ID, Decision: id, Kind: k, At: 0, Run: "run",
		})
	}
	return out
}

func releaseActionFor(p engine.Policy) engine.ReleaseAction {
	s := subjectForClass(p, engine.ClassOrdinary)
	return engine.ReleaseAction{
		Action: "release", Org: testOrg, Repo: testRepo, PR: 1,
		Head: testHead, Base: testBase, BaseRef: "main",
		Decision: engine.DecisionID(s.Key), PolicyHash: engine.HashPolicy(p),
		Nonce: "nonce-1", Expires: 1000,
	}
}

func releaseForSubset(p engine.Policy, people []string, githubIDs map[string]int64) engine.Release {
	action := releaseActionFor(p)
	digest, err := action.Digest()
	if err != nil {
		panic(err)
	}
	sigs := make([]engine.Signature, 0, len(people))
	for _, person := range people {
		sigs = append(sigs, engine.Signature{
			Person: person, GitHubID: githubIDs[person], Credential: "cred-" + person,
			Digest: digest, UserVerified: true, BackupEligible: false,
			AAGUID: "", UsableAfter: 0, SignedAt: 100,
		})
	}
	return engine.Release{Action: action, Signatures: sigs}
}

func passRelease(p engine.Policy, people []string, githubIDs map[string]int64) bool {
	s := subjectForClass(p, engine.ClassOrdinary)
	// A deny verdict holds the complete decision, so only a counted release
	// can make it pass and the release rule (approvers, required) decides.
	vs := verdictsForClass(p, engine.ClassOrdinary, map[string]engine.VerdictKind{"review": engine.VerdictDeny})
	rs := []engine.Release{}
	if len(people) > 0 {
		rs = append(rs, releaseForSubset(p, people, githubIDs))
	}
	return engine.Decide(p, vs, rs, s).Passes()
}
