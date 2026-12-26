package checks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
)

type sharedRuleValidationCase struct {
	Name       string                          `json:"name"`
	ID         string                          `json:"id"`
	Rule       *engine.RuleCheck               `json:"rule"`
	ClassPaths map[engine.ChangeClass][]string `json:"class_paths"`
	Valid      bool                            `json:"valid"`
}

func loadSharedRuleCases(t *testing.T) []sharedRuleValidationCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/rule_validation_cases.json")
	if err != nil {
		t.Fatalf("read shared rule validation table: %v", err)
	}
	var table struct {
		V     int                        `json:"v"`
		Cases []sharedRuleValidationCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatalf("decode shared rule validation table: %v", err)
	}
	if table.V != 1 || len(table.Cases) < 10 {
		t.Fatalf("shared rule validation table invalid: v=%d cases=%d", table.V, len(table.Cases))
	}
	return table.Cases
}

func policyFromSharedCase(tc sharedRuleValidationCase) engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{
		ID:   tc.ID,
		Mode: engine.ModeRequired,
		Rule: tc.Rule,
	}})
	p.Release.Approvers = []string{"alice"}
	p.ClassPaths = make(map[engine.ChangeClass][]string, len(tc.ClassPaths))
	for class, paths := range tc.ClassPaths {
		p.ClassPaths[class] = append([]string(nil), paths...)
	}
	return p
}

// TestS_197_3_SharedRuleValidationTable proves checks.ValidateNewPolicy (the
// server proposal/seeding validator) agrees with the shared table also used by
// the policy editor's client validation mirror.
func TestS_197_3_SharedRuleValidationTable(t *testing.T) {
	for _, tc := range loadSharedRuleCases(t) {
		t.Run(tc.Name, func(t *testing.T) {
			p := policyFromSharedCase(tc)
			err := checks.ValidateNewPolicy(p)
			if tc.Valid && err != nil {
				t.Errorf("ValidateNewPolicy rejected valid case: %v", err)
			}
			if !tc.Valid && err == nil {
				t.Errorf("ValidateNewPolicy accepted invalid case")
			}
		})
	}
}

func legacyPolicy(classPaths map[engine.ChangeClass][]string) engine.Policy {
	p := engine.DefaultPolicy([]engine.Check{{ID: pathrule.CheckName, Mode: engine.ModeRequired}})
	p.Release.Approvers = []string{"alice"}
	if classPaths != nil {
		p.ClassPaths = classPaths
	}
	return p
}

func snapshotForEntries(entries ...facts.SnapshotEntry) facts.PRSnapshot {
	return facts.PRSnapshot{
		Repo: "app", PR: 1,
		Head:    "0123456789abcdef0123456789abcdef01234567",
		Base:    "fedcba9876543210fedcba9876543210fedcba98",
		Entries: entries, Links: []facts.SnapshotLink{}, Complete: true,
	}
}

func pathruleInputForSnapshot(snap facts.PRSnapshot) pathrule.Input {
	in := pathrule.Input{Complete: snap.Complete}
	for _, e := range snap.Entries {
		in.Entries = append(in.Entries, pathrule.Entry{Status: e.Status, Path: e.Path, PreviousPath: e.PreviousPath})
	}
	for _, l := range snap.Links {
		in.Links = append(in.Links, pathrule.Link{Path: l.Path, Target: l.Target})
	}
	return in
}

// TestS_197_1_OldPoliciesSameBytesHashAndVerdicts pins the pre-rule policy
// bytes and hashes and proves legacy checks keep their exact verdicts whether
// or not class_paths is present.
func TestS_197_1_OldPoliciesSameBytesHashAndVerdicts(t *testing.T) {
	m1 := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	m1Custom := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	m1Custom.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {"auth", "payments"},
		engine.ClassPrivileged: {".github/workflows", "deploy"},
	}
	legacyNoPaths := legacyPolicy(nil)
	legacyDeploy := legacyPolicy(map[engine.ChangeClass][]string{engine.ClassPrivileged: {"deploy"}})
	cases := []struct {
		name string
		p    engine.Policy
		hash string
	}{
		{"m1", m1, "61445f94909247414ff6b07fcdf78abbca7062de0fd3dd8a700f68417cfbb7cd"},
		{"m1 custom paths", m1Custom, "d1c7fffe5e7206877ac0e9aeaf330c4b429a59935887a8afa73cbe00d2f5eb43"},
		{"legacy no class paths", legacyNoPaths, "b2e7be3694c5cb0ce04cae75f22631cb5d32ea46bf9961391d21da43ff7d38e6"},
		{"legacy deploy class path", legacyDeploy, "1bfb91e598b1d59dd5c58fc9376dfdde4e06fefedeea973ebb69ddd3eed3a9a2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := engine.ValidatePolicy(tc.p); err != nil {
				t.Fatalf("ValidatePolicy: %v", err)
			}
			if err := checks.ValidateNewPolicy(tc.p); err != nil {
				t.Fatalf("ValidateNewPolicy rejected legacy policy: %v", err)
			}
			if got := engine.HashPolicy(tc.p); got != tc.hash {
				t.Errorf("HashPolicy = %s, want pinned %s", got, tc.hash)
			}
			raw, err := jcs.Marshal(tc.p)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(`"rule"`)) {
				t.Errorf("old policy bytes gained a rule field: %s", raw)
			}
		})
	}

	policy := m1Custom
	check := policy.Checks[0]
	if check.Rule != nil {
		t.Fatal("M1Policy check gained a rule")
	}
	reg := checks.DefaultRegistry()
	runner, ok := reg.Lookup(check, policy)
	if !ok {
		t.Fatal("legacy ci-workflow-edits runner missing")
	}
	for _, tc := range []struct {
		name string
		snap facts.PRSnapshot
		want pathrule.Outcome
	}{
		{"workflow edit", snapshotForEntries(facts.SnapshotEntry{Status: "modified", Path: ".github/workflows/ci.yml"}), pathrule.Deny},
		{"deploy edit with class path", snapshotForEntries(facts.SnapshotEntry{Status: "modified", Path: "deploy/app.yaml"}), pathrule.Pass},
		{"ordinary edit", snapshotForEntries(facts.SnapshotEntry{Status: "added", Path: "docs/readme.md"}), pathrule.Pass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := runner.Run(context.Background(), tc.snap)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if res.Outcome != tc.want {
				t.Errorf("Outcome = %s, want %s", res.Outcome, tc.want)
			}
			wantRaw, err := jcs.Marshal(pathrule.Workflows().Evaluate(pathruleInputForSnapshot(tc.snap)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(res.Output, wantRaw) {
				t.Errorf("raw output changed:\n got %s\nwant %s", res.Output, wantRaw)
			}
		})
	}
}

// TestS_197_2_RuleUsesPolicyPaths proves protected_paths reads class_paths for
// its selected classes, and that changing them changes hash, class and
// verdict while findings name the matching entry.
func TestS_197_2_RuleUsesPolicyPaths(t *testing.T) {
	makePolicy := func(classes []engine.ChangeClass, privileged, sensitive []string) (engine.Policy, engine.Check) {
		check := engine.Check{
			ID:   "deploy-paths",
			Mode: engine.ModeRequired,
			Rule: &engine.RuleCheck{Type: engine.RuleTypeProtectedPaths, Classes: classes},
		}
		p := engine.DefaultPolicy([]engine.Check{check})
		p.Release.Approvers = []string{"alice"}
		p.Repos = []string{"acme/app"}
		p.ClassPaths = map[engine.ChangeClass][]string{
			engine.ClassPrivileged: privileged,
			engine.ClassSensitive:  sensitive,
		}
		if err := checks.ValidateNewPolicy(p); err != nil {
			t.Fatalf("policy invalid: %v", err)
		}
		return p, p.Checks[0]
	}
	pDeploy, checkDeploy := makePolicy([]engine.ChangeClass{engine.ClassPrivileged}, []string{"deploy"}, []string{"auth"})
	pInfra, checkInfra := makePolicy([]engine.ChangeClass{engine.ClassPrivileged}, []string{"infra"}, []string{"auth"})
	if engine.HashPolicy(pDeploy) == engine.HashPolicy(pInfra) {
		t.Fatal("changing class paths did not change policy hash")
	}
	snap := snapshotForEntries(facts.SnapshotEntry{Status: "modified", Path: "deploy/config.yaml"})
	reg := checks.DefaultRegistry()

	run := func(p engine.Policy, check engine.Check) checks.RunResult {
		runner, ok := reg.Lookup(check, p)
		if !ok {
			t.Fatalf("runner missing for check %q", check.ID)
		}
		res, err := runner.Run(context.Background(), snap)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return res
	}
	resDeny := run(pDeploy, checkDeploy)
	if resDeny.Outcome != pathrule.Deny {
		t.Fatalf("deploy rule outcome = %s, want deny", resDeny.Outcome)
	}
	var decoded pathrule.Result
	if err := json.Unmarshal(resDeny.Output, &decoded); err != nil {
		t.Fatalf("decode rule output: %v", err)
	}
	var protected *pathrule.Finding
	for i := range decoded.Findings {
		if decoded.Findings[i].Kind == pathrule.KindProtectedPath {
			protected = &decoded.Findings[i]
			break
		}
	}
	if protected == nil || protected.Protected != "deploy" || protected.Check != "deploy-paths" ||
		!strings.Contains(protected.Message, `"deploy"`) {
		t.Errorf("finding does not name matching entry: %+v", decoded.Findings)
	}
	if got := changeclass.Classify(pDeploy, snap); got != engine.ClassPrivileged {
		t.Errorf("class under deploy policy = %s, want privileged", got)
	}
	resPass := run(pInfra, checkInfra)
	if resPass.Outcome != pathrule.Pass {
		t.Errorf("infra rule outcome on deploy path = %s, want pass", resPass.Outcome)
	}
	if got := changeclass.Classify(pInfra, snap); got != engine.ClassOrdinary {
		t.Errorf("class under infra policy = %s, want ordinary", got)
	}
	if denyKind, _ := checks.MapOutcome(resDeny.Outcome); denyKind != engine.VerdictDeny {
		t.Errorf("deploy verdict kind = %v, want deny", denyKind)
	}
	if passKind, _ := checks.MapOutcome(resPass.Outcome); passKind != engine.VerdictPass {
		t.Errorf("infra verdict kind = %v, want pass", passKind)
	}

	// The selected class controls which paths a rule protects: a sensitive-only
	// rule on the same policy denies auth paths and passes privileged ones.
	pSensitive, checkSensitive := makePolicy([]engine.ChangeClass{engine.ClassSensitive}, []string{"deploy"}, []string{"auth"})
	runner, ok := reg.Lookup(checkSensitive, pSensitive)
	if !ok {
		t.Fatal("sensitive rule runner missing")
	}
	authSnap := snapshotForEntries(facts.SnapshotEntry{Status: "added", Path: "auth/session.go"})
	authRes, err := runner.Run(context.Background(), authSnap)
	if err != nil {
		t.Fatal(err)
	}
	if authRes.Outcome != pathrule.Deny {
		t.Errorf("sensitive rule on auth path = %s, want deny", authRes.Outcome)
	}
	deployRes, err := runner.Run(context.Background(), snap)
	if err != nil {
		t.Fatal(err)
	}
	if deployRes.Outcome != pathrule.Pass {
		t.Errorf("sensitive rule on deploy path = %s, want pass", deployRes.Outcome)
	}
}

// TestS_197_2_OversizedShortcutIsConfigurable proves the oversized-path
// shortcut follows the rule's own protected prefixes instead of hard-coding
// .github/workflows.
func TestS_197_2_OversizedShortcutIsConfigurable(t *testing.T) {
	long := "deploy/" + strings.Repeat("a", pathrule.MaxPathBytes)
	custom := pathrule.Rule{Check: "deploy-paths", Protected: []string{"deploy"}}
	res := custom.Evaluate(pathrule.Input{
		Entries:  []pathrule.Entry{{Status: "modified", Path: long}},
		Complete: true,
	})
	if res.Outcome != pathrule.Deny {
		t.Fatalf("custom rule oversized deploy path = %s, want deny; findings=%+v", res.Outcome, res.Findings)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == pathrule.KindProtectedPath && f.Protected == "deploy" {
			found = true
		}
	}
	if !found {
		t.Errorf("oversized custom finding missing protected entry: %+v", res.Findings)
	}
	legacy := pathrule.Workflows().Evaluate(pathrule.Input{
		Entries:  []pathrule.Entry{{Status: "modified", Path: long}},
		Complete: true,
	})
	if legacy.Outcome == pathrule.Deny {
		t.Errorf("legacy workflows rule denied oversized deploy path: %+v", legacy.Findings)
	}
}

func TestS_197_2_ProtectedPrefixesFromPolicy(t *testing.T) {
	legacy := legacyPolicy(map[engine.ChangeClass][]string{engine.ClassPrivileged: {"deploy"}})
	if got := checks.ProtectedPrefixes(legacy); len(got) != 2 || got[0] != ".github/workflows" || got[1] != "deploy" {
		t.Errorf("legacy prefixes = %v, want [.github/workflows deploy]", got)
	}
	rulePolicy := engine.DefaultPolicy([]engine.Check{{
		ID:   "deploy-paths",
		Mode: engine.ModeRequired,
		Rule: &engine.RuleCheck{Type: engine.RuleTypeProtectedPaths, Classes: []engine.ChangeClass{engine.ClassPrivileged}},
	}})
	rulePolicy.Release.Approvers = []string{"alice"}
	rulePolicy.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {"deploy"},
		engine.ClassSensitive:  {"auth"},
	}
	if got := checks.ProtectedPrefixes(rulePolicy); len(got) != 2 || got[0] != "auth" || got[1] != "deploy" {
		t.Errorf("rule policy prefixes = %v, want [auth deploy]", got)
	}
}

func TestS_197_3_ValidationTrapsAndStoredPolicyLoad(t *testing.T) {
	t.Run("llm check must not have rule", func(t *testing.T) {
		p := legacyPolicy(map[engine.ChangeClass][]string{engine.ClassPrivileged: {".github/workflows"}})
		p.Checks = append(p.Checks, engine.Check{
			ID:   "first-check",
			Mode: engine.ModeRequired,
			Rule: &engine.RuleCheck{Type: engine.RuleTypeProtectedPaths, Classes: []engine.ChangeClass{engine.ClassPrivileged}},
			Kind: engine.CheckKindLLM,
			LLM: &engine.LLMCheck{
				Prompt: "x", Model: "m", MaxInputBytes: 1, MaxOutputTokens: 1,
				MaxCostMicros: 1, TimeoutSeconds: 1,
				RateLimit: engine.RateLimit{Runs: 1, WindowSeconds: 1},
				SpendCap:  engine.SpendCap{Micros: 1, WindowSeconds: 1},
			},
		})
		p.Models = map[string]engine.ModelEndpoint{"m": {
			Provider: engine.ProviderAnthropic, Model: "m", BaseURL: "https://api.example.com",
			KeyName: "key", Price: engine.TokenPrice{},
			Limits:     engine.ModelLimits{ContextTokens: 1000, MaxOutputTokens: 10},
			Capability: engine.CapabilityProfile{V: 1, StructuredOutputTier: 1, Refusals: "error"},
		}}
		if err := engine.ValidatePolicy(p); err == nil {
			t.Error("ValidatePolicy accepted rule on an LLM check")
		}
		if err := checks.ValidateNewPolicy(p); err == nil {
			t.Error("ValidateNewPolicy accepted rule on an LLM check")
		}
	})

	t.Run("stored trap paths load with engine validation but new proposals refuse them", func(t *testing.T) {
		for _, trap := range []string{"deploy.", "straße"} {
			p := legacyPolicy(map[engine.ChangeClass][]string{engine.ClassPrivileged: {"deploy", trap}})
			if err := engine.ValidatePolicy(p); err != nil {
				t.Errorf("stored policy with %q rejected by ValidatePolicy: %v", trap, err)
			}
			if engine.HashPolicy(p) == "" {
				t.Errorf("stored policy with %q cannot be hashed", trap)
			}
			if err := checks.ValidateNewPolicy(p); err == nil {
				t.Errorf("ValidateNewPolicy accepted trap path %q", trap)
			}
		}
	})

	t.Run("class path count cap is 256", func(t *testing.T) {
		paths := make([]string, checks.MaxClassPaths)
		for i := range paths {
			paths[i] = fmt.Sprintf("p%03d", i)
		}
		ok := legacyPolicy(map[engine.ChangeClass][]string{engine.ClassPrivileged: paths})
		if err := checks.ValidateNewPolicy(ok); err != nil {
			t.Errorf("ValidateNewPolicy rejected %d paths: %v", len(paths), err)
		}
		tooMany := legacyPolicy(map[engine.ChangeClass][]string{engine.ClassPrivileged: append(append([]string(nil), paths...), "p999")})
		if err := checks.ValidateNewPolicy(tooMany); err == nil {
			t.Error("ValidateNewPolicy accepted 257 class paths")
		}
	})
}
