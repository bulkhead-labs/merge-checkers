package mcp

import (
	"encoding/json"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
)

func TestS_195_5_MCPProposeChangeEffectAndPolicyDiff(t *testing.T) {
	w := newMCPTestWorld(t)
	ctx := w.ctx
	session := connectMCPClient(t, ctx, w.mcpSrv.URL, w.proposeToken)

	// A loosening policy.change returns effect and policy_diff.
	next := s197MCPClonePolicy(w.policy)
	next.Repos = nil
	res, prop, text := callTool(t, ctx, session, ToolProposeChange, map[string]any{
		"action": "policy.change", "policy": next,
	})
	if res.IsError {
		t.Fatalf("propose_change loosening error: %s", text)
	}
	eff, ok := prop["effect"].(map[string]any)
	if !ok || eff["kind"] != "loosening" || eff["egress"] != false || eff["waits"] != false || eff["delay_seconds"] != float64(0) {
		t.Fatalf("loosening effect = %#v", prop["effect"])
	}
	diff, ok := prop["policy_diff"].(map[string]any)
	if !ok {
		t.Fatalf("policy.change output missing policy_diff: %+v", prop)
	}
	changes, ok := diff["changes"].([]any)
	if !ok || len(changes) == 0 || diff["total_changes"] != float64(len(changes)) {
		t.Errorf("policy_diff changes/total = %#v", diff)
	}
	omitted, ok := diff["omitted"].(map[string]any)
	if !ok || omitted["loosening"] != float64(0) || omitted["tightening"] != float64(0) || omitted["neutral"] != float64(0) {
		t.Errorf("policy_diff omitted = %#v", diff["omitted"])
	}
	actionID, targetHash := "", ""
	if action, ok := prop["action"].(map[string]any); ok {
		actionID, _ = action["action"].(string)
		targetHash, _ = action["policy_hash"].(string)
	}
	if actionID != "policy.change" || diff["base_policy_hash"] != w.policyHash || diff["policy_hash"] != targetHash {
		t.Errorf("policy_diff hashes = %v/%v base=%s target=%s", diff["base_policy_hash"], diff["policy_hash"], w.policyHash, targetHash)
	}

	// Non-policy actions carry effect and no policy_diff.
	for _, tc := range []struct {
		name string
		args map[string]any
		kind string
	}{
		{"member", map[string]any{"action": "person.add", "github_login": "bob", "roles": []string{"member"}}, "neutral"},
		{"admin", map[string]any{"action": "person.add", "github_login": "carol", "roles": []string{"admin"}}, "loosening"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, out, text := callTool(t, ctx, session, ToolProposeChange, tc.args)
			if res.IsError {
				t.Fatalf("propose_change %s error: %s", tc.name, text)
			}
			eff, ok := out["effect"].(map[string]any)
			if !ok || eff["kind"] != tc.kind || eff["egress"] != false || eff["waits"] != false || eff["delay_seconds"] != float64(0) {
				t.Errorf("%s effect = %#v", tc.name, out["effect"])
			}
			if _, has := out["policy_diff"]; has {
				t.Errorf("%s output includes policy_diff", tc.name)
			}
		})
	}

	// Small fallback includes effect and no policy_diff.
	small := proposalSmallFrom(apigen.Proposal{
		ProposalId: "prp_0123456789abcdef0123456789abcdef", Status: apigen.ProposalStatusPending,
		Digest: "A", Display: "d", ApproveUrl: "/proposals/prp_0123456789abcdef0123456789abcdef",
		BasePolicyHash: "b", Effect: apigen.ProposalEffect{
			Kind: apigen.Loosening, Egress: true, Waits: true, DelaySeconds: 600,
		},
	}, true)
	raw, err := json.Marshal(small)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	eff, ok = m["effect"].(map[string]any)
	if !ok || eff["kind"] != "loosening" || eff["egress"] != true || eff["waits"] != true || eff["delay_seconds"] != float64(600) {
		t.Errorf("small effect = %#v", m["effect"])
	}
	if m["truncated"] != true {
		t.Errorf("small truncated = %#v", m["truncated"])
	}
	if _, has := m["policy_diff"]; has {
		t.Error("small fallback includes policy_diff")
	}
}
