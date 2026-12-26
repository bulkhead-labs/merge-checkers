package mcp

import (
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

func s197MCPClonePolicy(p engine.Policy) engine.Policy {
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

func TestS_197_3_ProposalValidationMCP(t *testing.T) {
	w := newMCPTestWorld(t)
	ctx := w.ctx
	session := connectMCPClient(t, ctx, w.mcpSrv.URL, w.proposeToken)
	countProposals := func() int {
		t.Helper()
		var n int
		if err := w.admin.QueryRow(ctx, `SELECT count(*) FROM public.proposals WHERE org_id = 'acme'`).Scan(&n); err != nil {
			t.Fatalf("count proposals: %v", err)
		}
		return n
	}
	many := make([]string, 257)
	for i := range many {
		many[i] = "p" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26))
	}
	mkTrapPath := func(path string) engine.Policy {
		p := s197MCPClonePolicy(w.policy)
		p.ClassPaths = map[engine.ChangeClass][]string{
			engine.ClassPrivileged: append(append([]string(nil), w.policy.ClassPaths[engine.ClassPrivileged]...), path),
		}
		return p
	}
	unknownCheck := s197MCPClonePolicy(w.policy)
	unknownCheck.Checks = []engine.Check{{ID: "unknown-rule", Mode: engine.ModeRequired, Weight: 1}}
	badRule := s197MCPClonePolicy(w.policy)
	badRule.Checks[0].Rule = &engine.RuleCheck{Type: "bot_author", Classes: []engine.ChangeClass{engine.ClassPrivileged}}
	manyPaths := s197MCPClonePolicy(w.policy)
	manyPaths.ClassPaths = map[engine.ChangeClass][]string{engine.ClassPrivileged: many}
	cases := []struct {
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
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := toolErrorCode(t, ctx, session, ToolProposeChange, map[string]any{
				"action": "policy.change", "policy": tc.p,
			})
			if code != problemCodeInvalidParameter {
				t.Errorf("error code = %q, want invalid_parameter", code)
			}
		})
	}
	if got := countProposals(); got != 0 {
		t.Fatalf("invalid proposals created %d proposals", got)
	}

	valid := s197MCPClonePolicy(w.policy)
	valid.Checks[0].Rule = &engine.RuleCheck{
		Type:    engine.RuleTypeProtectedPaths,
		Classes: []engine.ChangeClass{engine.ClassPrivileged},
	}
	valid.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassPrivileged: {".github/workflows", "deploy"},
	}
	if err := checks.ValidateNewPolicy(valid); err != nil {
		t.Fatalf("valid rule policy invalid: %v", err)
	}
	res, proposal, _ := callTool(t, ctx, session, ToolProposeChange, map[string]any{
		"action": "policy.change", "policy": valid,
	})
	if res.IsError {
		t.Fatalf("propose_change valid rule policy error: %s", firstTextContent(res))
	}
	if proposal["status"] != "pending" || countProposals() != 1 {
		t.Errorf("proposal = %+v count=%d, want one pending", proposal, countProposals())
	}
}
