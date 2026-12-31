package api

import (
	"sort"
	"testing"
)

func TestS_47_2_UnbackedOperationsDeclareNotImplemented(t *testing.T) {
	root, ok := normalizeYAML(loadYAMLValue(t, "openapi.yaml")).(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml is not an object")
	}
	problem := s471Schema(t, root, "Problem")
	props, _ := problem["properties"].(map[string]any)
	codeProp, _ := props["code"].(map[string]any)
	enum := map[string]bool{}
	for _, c := range s471Strings(t, codeProp["enum"]) {
		enum[c] = true
	}
	backed := map[string]bool{
		"streamEvents":           true,
		"listPRs":                true,
		"getPR":                  true,
		"getPRContent":           true,
		"getDecision":            true,
		"getPolicy":              true,
		"explainHold":            true,
		"runDoctor":              true,
		"beginSignIn":            true,
		"finishSignIn":           true,
		"getSession":             true,
		"endSession":             true,
		"getSetupStatus":         true,
		"beginEnrollGitHubLink":  true,
		"finishEnrollGitHubLink": true,
		"inspectEnrollInvite":    true,
		"createEnrollInvite":     true,
		"redeemEnrollInvite":     true,
		"finishEnroll":           true,
		"listKeys":               true,
		"listPeople":             true,
		"revokeKey":              true,
		"beginAddKey":            true,
		"confirmAddKey":          true,
		"beginDeny":              true,
		"finishDeny":             true,
		"beginRejectProposal":    true,
		"finishRejectProposal":   true,
		"finishAddKey":           true,
		"createReleaseRequest":   true,
		"getReleaseRequest":      true,
		"approveReleaseRequest":  true,
		"createProposal":         true,
		"listProposals":          true,
		"getProposal":            true,
		"getProposalPolicy":      true,
		"approveProposal":        true,
	}
	ops := specOperations(t)
	if len(ops) != 37 {
		t.Fatalf("spec has %d operations, want 37", len(ops))
	}
	for id, info := range ops {
		raw, ok := info.Op["x-mc-error-codes"]
		if !ok {
			t.Errorf("%s has no x-mc-error-codes", id)
			continue
		}
		codes := s471Strings(t, raw)
		sort.Strings(codes)
		hasNotImplemented := false
		for _, c := range codes {
			if !enum[c] {
				t.Errorf("%s x-mc-error-codes contains %q not in Problem.code enum", id, c)
			}
			if c == "not_implemented" {
				hasNotImplemented = true
			}
		}
		if backed[id] && hasNotImplemented {
			t.Errorf("backed operation %s declares not_implemented", id)
		}
		if !backed[id] && !hasNotImplemented {
			t.Errorf("unbacked operation %s does not declare not_implemented", id)
		}
	}
}
