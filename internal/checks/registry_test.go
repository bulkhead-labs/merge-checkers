package checks_test

import (
	"context"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestRegistryOutcomeMappingExhaustive(t *testing.T) {
	cases := []struct {
		outcome pathrule.Outcome
		kind    engine.VerdictKind
		code    string
	}{
		{pathrule.Pass, engine.VerdictPass, ""},
		{pathrule.Deny, engine.VerdictDeny, ""},
		{pathrule.Error, engine.VerdictError, checks.ReasonRuleError},
		{pathrule.Outcome(""), engine.VerdictError, checks.ReasonInvalidOutcome},
		{pathrule.Outcome("bogus"), engine.VerdictError, checks.ReasonInvalidOutcome},
	}
	for _, tc := range cases {
		kind, code := checks.MapOutcome(tc.outcome)
		if kind != tc.kind || code != tc.code {
			t.Errorf("MapOutcome(%q) = %v/%q, want %v/%q", tc.outcome, kind, code, tc.kind, tc.code)
		}
	}
}

func TestRegistryDefaultRunsPathrule(t *testing.T) {
	reg := checks.DefaultRegistry()
	legacy := engine.Check{ID: pathrule.CheckName, Mode: engine.ModeRequired}
	policy := checks.M1Policy([]string{"alice"}, nil)
	runner, ok := reg.Lookup(legacy, policy)
	if !ok {
		t.Fatal("default registry missing ci-workflow-edits")
	}
	if _, ok := reg.Lookup(engine.Check{ID: "not-registered", Mode: engine.ModeRequired}, policy); ok {
		t.Fatal("default registry has an unregistered check")
	}
	if _, ok := reg.Lookup(engine.Check{ID: "x", Mode: engine.ModeRequired, Rule: &engine.RuleCheck{Type: "unknown", Classes: []engine.ChangeClass{engine.ClassPrivileged}}}, policy); ok {
		t.Fatal("default registry accepted an unknown rule type")
	}
	res, err := runner.Run(context.Background(), facts.PRSnapshot{
		Repo: "app", PR: 1,
		Head: "0123456789abcdef0123456789abcdef01234567",
		Base: "fedcba9876543210fedcba9876543210fedcba98",
		Entries: []facts.SnapshotEntry{
			{Status: "modified", Path: ".github/workflows/ci.yml"},
		},
		Links:    []facts.SnapshotLink{},
		Complete: true,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Outcome != pathrule.Deny || len(res.Output) == 0 {
		t.Errorf("Run = %q output=%d, want deny with raw output", res.Outcome, len(res.Output))
	}
}

func TestM1Policy(t *testing.T) {
	p := checks.M1Policy([]string{"alice"}, []string{"acme/app"})
	if err := engine.ValidatePolicy(p); err != nil {
		t.Fatalf("M1Policy invalid: %v", err)
	}
	if len(p.Checks) != 1 || p.Checks[0].ID != pathrule.CheckName || p.Checks[0].Mode != engine.ModeRequired {
		t.Errorf("checks = %+v", p.Checks)
	}
	if len(p.ClassPaths[engine.ClassPrivileged]) != 1 || p.ClassPaths[engine.ClassPrivileged][0] != ".github/workflows" {
		t.Errorf("class paths = %+v", p.ClassPaths)
	}
	if len(p.Repos) != 1 || p.Repos[0] != "acme/app" {
		t.Errorf("repos = %+v", p.Repos)
	}
	if len(p.Release.Approvers) != 1 || p.Release.Approvers[0] != "alice" {
		t.Errorf("approvers = %+v", p.Release.Approvers)
	}
	// Repos are covered by the policy hash.
	p2 := p
	p2.Repos = []string{"acme/other"}
	if engine.HashPolicy(p) == engine.HashPolicy(p2) {
		t.Error("policy hash did not change when gated repos changed")
	}
}

func TestMapModelOutcomeExhaustive(t *testing.T) {
	cases := []struct {
		outcome string
		kind    engine.VerdictKind
		code    string
	}{
		{"pass", engine.VerdictPass, ""},
		{"deny", engine.VerdictDeny, ""},
		{"grey", engine.VerdictGrey, ""},
		{"error", engine.VerdictError, checks.ReasonModelInvalidOutcome},
		{"", engine.VerdictError, checks.ReasonModelInvalidOutcome},
		{"bogus", engine.VerdictError, checks.ReasonModelInvalidOutcome},
	}
	for _, tc := range cases {
		kind, code := checks.MapModelOutcome(tc.outcome)
		if kind != tc.kind || code != tc.code {
			t.Errorf("MapModelOutcome(%q) = %v/%q, want %v/%q", tc.outcome, kind, code, tc.kind, tc.code)
		}
	}
}
