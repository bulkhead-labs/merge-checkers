package api

import (
	"testing"
)

func TestS_47_4_ScopedTokensRefusedOnPrivilegedOperations(t *testing.T) {
	ops := specOperations(t)
	privileged := []string{
		"beginSignIn", "finishSignIn", "getSession", "endSession", "getSetupStatus",
		"beginEnrollGitHubLink", "finishEnrollGitHubLink", "inspectEnrollInvite", "createEnrollInvite",
		"redeemEnrollInvite", "finishEnroll", "revokeKey",
		"beginAddKey", "confirmAddKey", "finishAddKey",
		"approveReleaseRequest", "approveProposal",
		"beginDeny", "finishDeny",
		"beginRejectProposal", "finishRejectProposal",
	}
	for _, id := range privileged {
		info, ok := ops[id]
		if !ok {
			t.Errorf("privileged operation %s missing from spec", id)
			continue
		}
		if s471SecuritySignature(t, info.Op) != "none" && s471SecuritySignature(t, info.Op) != "session" {
			t.Errorf("privileged operation %s declares bearer: %s", id, s471SecuritySignature(t, info.Op))
		}
		security, _ := info.Op["security"].([]any)
		for _, raw := range security {
			entry, _ := raw.(map[string]any)
			if _, hasBearer := entry["bearer"]; hasBearer {
				t.Errorf("privileged operation %s accepts a scoped bearer token", id)
			}
		}
	}

	// Fresh-assertion operations are session-only approvals.
	freshOps := map[string]bool{}
	for id, info := range ops {
		raw, has := info.Op["x-mc-fresh-assertion"]
		if !has {
			continue
		}
		if b, _ := raw.(bool); !b {
			continue
		}
		freshOps[id] = true
		if s471SecuritySignature(t, info.Op) != "session" {
			t.Errorf("fresh-assertion operation %s security = %q, want session only", id, s471SecuritySignature(t, info.Op))
		}
	}
	if len(freshOps) != 5 || !freshOps["finishRejectProposal"] || !freshOps["finishDeny"] || !freshOps["approveReleaseRequest"] || !freshOps["approveProposal"] || !freshOps["confirmAddKey"] {
		t.Errorf("fresh-assertion operations = %v, want approveReleaseRequest, approveProposal, confirmAddKey, finishDeny and finishRejectProposal", freshOps)
	}

	// Bearer tokens reach only read operations and the two propose starts.
	wantBearer := map[string]string{
		"streamEvents":         "bearer:read,session",
		"listPRs":              "bearer:read,session",
		"getPR":                "bearer:read,session",
		"getPRContent":         "bearer:read,session",
		"getDecision":          "bearer:read,session",
		"getPolicy":            "bearer:read,session",
		"explainHold":          "bearer:read,session",
		"runDoctor":            "bearer:read,session",
		"listKeys":             "bearer:read,session",
		"listPeople":           "bearer:read,session",
		"getReleaseRequest":    "bearer:read,session",
		"listProposals":        "bearer:read,session",
		"getProposal":          "bearer:read,session",
		"getProposalPolicy":    "bearer:read,session",
		"createReleaseRequest": "bearer:propose,session",
		"createProposal":       "bearer:propose,session",
	}
	for id, info := range ops {
		sig := s471SecuritySignature(t, info.Op)
		want, allowed := wantBearer[id]
		if allowed {
			if sig != want {
				t.Errorf("%s security = %q, want %q", id, sig, want)
			}
			continue
		}
		if sig == "bearer:read,session" || sig == "bearer:propose,session" || sig == "bearer:read" || sig == "bearer:propose" {
			t.Errorf("operation %s unexpectedly accepts a bearer token: %s", id, sig)
		}
	}
}
