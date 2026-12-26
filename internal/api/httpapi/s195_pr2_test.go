package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func TestS_195_5_HTTPProposalEffectPolicyDiffAndPolicyEndpoint(t *testing.T) {
	env := newS58H(t, s58HOptions{})
	next := env.policy
	next.Repos = []string{"acme/app", "acme/other"}
	resp, data := env.createProposal(t, map[string]any{"type": "policy.change", "policy": next}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create policy.change status=%d body=%s", resp.StatusCode, data)
	}
	view := decodeS58Proposal(t, data)
	if view.Effect.Kind != apigen.Tightening || view.Effect.Waits || view.Effect.DelaySeconds != 0 || view.Effect.Egress {
		t.Errorf("effect = %+v", view.Effect)
	}
	if view.PolicyDiff == nil || len(view.PolicyDiff.Changes) == 0 || view.PolicyDiff.TotalChanges != len(view.PolicyDiff.Changes) {
		t.Fatalf("policy_diff = %+v", view.PolicyDiff)
	}
	if view.PolicyDiff.BasePolicyHash != env.baseHash || view.PolicyDiff.PolicyHash != engine.HashPolicy(next) {
		t.Errorf("policy_diff hashes = %s/%s", view.PolicyDiff.BasePolicyHash, view.PolicyDiff.PolicyHash)
	}
	var rawProposal map[string]any
	if err := json.Unmarshal(data, &rawProposal); err != nil {
		t.Fatal(err)
	}
	if _, ok := rawProposal["effect"]; !ok {
		t.Error("proposal response missing effect")
	}
	if _, ok := rawProposal["policy_diff"]; !ok {
		t.Error("policy.change response missing policy_diff")
	}

	// GET and list carry the same effect; list summaries have no policy_diff.
	resp, data = env.getProposal(t, view.ProposalId, env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET proposal status=%d body=%s", resp.StatusCode, data)
	}
	if got := decodeS58Proposal(t, data); got.Effect != view.Effect || got.PolicyDiff == nil {
		t.Errorf("GET proposal effect/diff = %+v / %+v", got.Effect, got.PolicyDiff)
	}
	resp, data = env.listProposals(t, "", env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list proposals status=%d body=%s", resp.StatusCode, data)
	}
	var list apigen.ProposalList
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 1 || list.Items[0].Effect != view.Effect {
		t.Errorf("list items = %+v", list.Items)
	}
	var rawList map[string]any
	if err := json.Unmarshal(data, &rawList); err != nil {
		t.Fatal(err)
	}
	items, _ := rawList["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("raw list items = %v", rawList["items"])
	}
	if _, ok := items[0].(map[string]any)["policy_diff"]; ok {
		t.Error("ProposalSummary includes policy_diff")
	}

	// Non-policy actions carry effect and no policy_diff.
	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create key.enroll status=%d body=%s", resp.StatusCode, data)
	}
	enroll := decodeS58Proposal(t, data)
	if enroll.Effect.Kind != apigen.Tightening || enroll.PolicyDiff != nil {
		t.Errorf("enroll effect/diff = %+v / %+v", enroll.Effect, enroll.PolicyDiff)
	}
	var rawEnroll map[string]any
	if err := json.Unmarshal(data, &rawEnroll); err != nil {
		t.Fatal(err)
	}
	if _, ok := rawEnroll["policy_diff"]; ok {
		t.Error("key.enroll response includes policy_diff")
	}

	// getProposalPolicy: read bearer, propose bearer and session are accepted.
	policyPath := "/v1/proposals/" + view.ProposalId + "/policy"
	cookie := env.signIn(env.admin)
	for _, tc := range []struct {
		name    string
		headers map[string]string
		cookies []*http.Cookie
	}{
		{"read bearer", map[string]string{"Authorization": "Bearer " + env.readToken}, nil},
		{"propose bearer", map[string]string{"Authorization": "Bearer " + env.proposeToken}, nil},
		{"session", nil, cookie},
	} {
		t.Run("getProposalPolicy "+tc.name, func(t *testing.T) {
			resp, data := doReq(t, env.ctx, env.baseURL, reqOpts{
				method: http.MethodGet, path: policyPath, headers: tc.headers, cookies: tc.cookies,
			})
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status=%d body=%s", resp.StatusCode, data)
			}
			if ct, cc := resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"); ct != "application/json" || cc != "no-store" {
				t.Errorf("content-type=%q cache=%q", ct, cc)
			}
			var pp apigen.ProposalPolicy
			if err := json.Unmarshal(data, &pp); err != nil {
				t.Fatal(err)
			}
			if pp.BasePolicyHash != env.baseHash || pp.PolicyHash != engine.HashPolicy(next) {
				t.Errorf("hashes = %s/%s", pp.BasePolicyHash, pp.PolicyHash)
			}
			if len(pp.Base.Checks) != len(env.policy.Checks) || len(pp.Proposed.Checks) != len(next.Checks) ||
				pp.Proposed.Repos == nil || len(*pp.Proposed.Repos) != 2 {
				t.Errorf("policies = base checks %d proposed checks %d repos %v",
					len(pp.Base.Checks), len(pp.Proposed.Checks), pp.Proposed.Repos)
			}
		})
	}

	// No credential is 401; malformed id 400; non-policy and unknown 404.
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{method: http.MethodGet, path: policyPath})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no credential status=%d body=%s, want 401", resp.StatusCode, data)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{method: http.MethodGet, path: "/v1/proposals/not-a-proposal/policy",
		headers: map[string]string{"Authorization": "Bearer " + env.readToken}})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("malformed id status=%d body=%s, want 400", resp.StatusCode, data)
	} else if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("malformed id problem = %+v", p)
	}
	for _, id := range []string{enroll.ProposalId, "prp_" + strings.Repeat("0", 32)} {
		resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{method: http.MethodGet, path: "/v1/proposals/" + id + "/policy",
			headers: map[string]string{"Authorization": "Bearer " + env.readToken}})
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s status=%d body=%s, want 404", id, resp.StatusCode, data)
		} else if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
			t.Errorf("%s problem = %+v", id, p)
		}
	}

	// Tampered proposal.created fact returns 500 chain_invalid.
	if _, err := env.adminPool.Exec(env.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeProposalCreated, view.ProposalId); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{method: http.MethodGet, path: policyPath,
		headers: map[string]string{"Authorization": "Bearer " + env.readToken}})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("tampered status=%d body=%s, want 500", resp.StatusCode, data)
	} else if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered problem = %+v, want chain_invalid", p)
	}
}
