package httpapi_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func s197ClonePolicy(p engine.Policy) engine.Policy {
	out := p
	out.Checks = append([]engine.Check(nil), p.Checks...)
	if p.ClassPaths != nil {
		out.ClassPaths = make(map[engine.ChangeClass][]string, len(p.ClassPaths))
		for k, v := range p.ClassPaths {
			out.ClassPaths[k] = append([]string(nil), v...)
		}
	}
	return out
}

func s197Traps(base engine.Policy) []struct {
	name string
	p    engine.Policy
} {
	many := make([]string, 257)
	for i := range many {
		many[i] = "p" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26))
	}
	mkTrapPath := func(path string) engine.Policy {
		p := s197ClonePolicy(base)
		p.ClassPaths = map[engine.ChangeClass][]string{
			engine.ClassPrivileged: append([]string(nil), base.ClassPaths[engine.ClassPrivileged]...),
			engine.ClassSensitive:  append([]string(nil), base.ClassPaths[engine.ClassSensitive]...),
		}
		p.ClassPaths[engine.ClassPrivileged] = append(p.ClassPaths[engine.ClassPrivileged], path)
		return p
	}
	unknownCheck := s197ClonePolicy(base)
	unknownCheck.Checks = []engine.Check{{ID: "unknown-rule", Mode: engine.ModeRequired, Weight: 1}}
	badRule := s197ClonePolicy(base)
	badRule.Checks[0].Rule = &engine.RuleCheck{Type: "bot_author", Classes: []engine.ChangeClass{engine.ClassPrivileged}}
	manyPaths := s197ClonePolicy(base)
	manyPaths.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: many}
	return []struct {
		name string
		p    engine.Policy
	}{
		{"trailing dot class path", mkTrapPath("deploy.")},
		{"sharp s class path", mkTrapPath("straße")},
		{"uppercase class path", mkTrapPath("CODEOWNERS")},
		{"unknown rule check id", unknownCheck},
		{"unknown rule type", badRule},
		{"257 class paths", manyPaths},
	}
}

func TestS_197_3_ProposalValidationAPIAndStoredPolicyLoad(t *testing.T) {
	env := newS58H(t, s58HOptions{})
	for _, tc := range s197Traps(env.policy) {
		t.Run(tc.name, func(t *testing.T) {
			resp, data := env.createProposal(t, map[string]any{"type": "policy.change", "policy": tc.p}, nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
				t.Errorf("problem = %+v, want invalid_parameter", p)
			}
		})
	}
	if got := env.countType("proposal.created"); got != 0 {
		t.Fatalf("invalid proposals created %d proposal.created events", got)
	}

	// A valid protected_paths rule policy is accepted through the API.
	valid := s197ClonePolicy(env.policy)
	valid.Checks[0].Rule = &engine.RuleCheck{
		Type:    engine.RuleTypeProtectedPaths,
		Classes: []engine.ChangeClass{engine.ClassPrivileged},
	}
	valid.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows", "deploy"},
	}
	resp, data := env.createProposal(t, map[string]any{"type": "policy.change", "policy": valid}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("valid rule policy status=%d body=%s, want 201", resp.StatusCode, data)
	}
	prop := decodeS58Proposal(t, data)
	if m := actionJSONMap(t, prop.Action); m["policy_hash"] != engine.HashPolicy(valid) {
		t.Errorf("proposal policy_hash = %v, want %s", m["policy_hash"], engine.HashPolicy(valid))
	}

	// A stored policy with a trap path still loads and reads back unchanged.
	stored := s197ClonePolicy(env.policy)
	stored.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows", "deploy."},
	}
	storedHash := engine.HashPolicy(stored)
	appendHTTPApp(t, env.ctx, env.appPool, "acme", events.Draft{
		Type:    facts.TypePolicyVersion,
		Actor:   "init",
		Subject: storedHash,
		Payload: facts.PolicyVersion{Policy: stored},
	})
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/policy",
		headers: map[string]string{"Authorization": "Bearer " + env.readToken},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get stored policy status=%d body=%s", resp.StatusCode, data)
	}
	var view apigen.PolicyView
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("decode PolicyView: %v", err)
	}
	if view.PolicyHash != storedHash || view.Policy.ClassPaths == nil {
		t.Fatalf("stored policy view = %+v", view)
	}
	paths := (*view.Policy.ClassPaths)["privileged"]
	found := false
	for _, p := range paths {
		if p == "deploy." {
			found = true
		}
	}
	if !found {
		t.Errorf("stored trap path missing from read-back class_paths: %v", paths)
	}
}
