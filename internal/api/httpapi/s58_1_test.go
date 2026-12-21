package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
)

func TestS_58_1_HTTPCreateGetListDuplicateAndValidation(t *testing.T) {
	env := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, func(p *engine.Policy) {
				p.Governance.ChangeDelaySeconds = intPtrH(600)
			})
		},
	})

	resp, data := env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create key.enroll status=%d body=%s, want 201", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	view := decodeS58Proposal(t, data)
	now := env.clock.Now().UTC()
	if !strings.HasPrefix(view.ProposalId, "prp_") || len(view.ProposalId) != 36 {
		t.Errorf("proposal_id = %q", view.ProposalId)
	}
	if view.Status != apigen.ProposalStatusPending || view.BasePolicyHash != env.baseHash ||
		view.ApproveUrl != "/proposals/"+view.ProposalId ||
		view.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 0, Satisfied: false}) {
		t.Errorf("view = %+v", view)
	}
	if !view.CreatedAt.Equal(now) || !view.AppliesAt.Equal(now.Add(600*time.Second)) ||
		!view.ExpiresAt.Equal(now.Add(24*time.Hour)) {
		t.Errorf("times created=%v applies=%v expires=%v", view.CreatedAt, view.AppliesAt, view.ExpiresAt)
	}
	if view.Approvals == nil || len(view.Approvals) != 0 || view.Display == "" {
		t.Errorf("approvals/display = %+v %q", view.Approvals, view.Display)
	}
	m := actionJSONMap(t, view.Action)
	if m["action"] != "key.enroll" || m["org"] != "acme" || m["base_policy_hash"] != env.baseHash ||
		m["person_id"] != env.admin.personID || m["nonce"] == "" {
		t.Errorf("action = %v", m)
	}
	if _, ok := m["policy"]; ok {
		t.Errorf("action leaked policy: %v", m)
	}
	nonce, _ := m["nonce"].(string)
	action := engine.ProposalAction{
		Action: "key.enroll", Org: "acme", BasePolicyHash: env.baseHash,
		AppliesAt: view.AppliesAt.Unix(), Nonce: nonce, Expires: view.ExpiresAt.Unix(),
		PersonID: env.admin.personID,
	}
	if want, err := proposals.Digest(action); err != nil || view.Digest != want {
		t.Errorf("digest = %q want %q err %v", view.Digest, want, err)
	}
	if view.Display != proposals.Display(action) {
		t.Errorf("display mismatch")
	}

	// GET returns the same verified proposal; unknown and other-org ids are 404.
	resp, data = env.getProposal(t, view.ProposalId, env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET proposal status=%d body=%s", resp.StatusCode, data)
	}
	got := decodeS58Proposal(t, data)
	if got.ProposalId != view.ProposalId || got.Digest != view.Digest || got.Status != apigen.ProposalStatusPending {
		t.Errorf("GET = %+v", got)
	}
	resp, data = env.getProposal(t, "prp_"+strings.Repeat("0", 32), env.readToken)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown GET status=%d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("unknown GET problem = %+v", p)
	}
	resp, data = env.getProposal(t, "not-a-proposal", env.readToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad id GET status=%d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("bad id problem = %+v", p)
	}

	// Open duplicate returns 200 with the same proposal and no new event.
	before := env.countEvents()
	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("duplicate create status=%d body=%s, want 200", resp.StatusCode, data)
	}
	if dup := decodeS58Proposal(t, data); dup.ProposalId != view.ProposalId {
		t.Errorf("duplicate id = %q want %q", dup.ProposalId, view.ProposalId)
	}
	if env.countEvents() != before {
		t.Errorf("duplicate create appended events")
	}
	// Idempotency-Key replay and conflict.
	resp, data = env.createProposal(t, map[string]any{"type": "person.add", "github_login": "bob", "roles": []string{"member"}},
		map[string]string{"Idempotency-Key": "idem-1"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("idempotent create status=%d body=%s", resp.StatusCode, data)
	}
	personView := decodeS58Proposal(t, data)
	resp, data = env.createProposal(t, map[string]any{"type": "person.add", "github_login": "bob", "roles": []string{"member"}},
		map[string]string{"Idempotency-Key": "idem-1"})
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).ProposalId != personView.ProposalId {
		t.Errorf("idempotent replay status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID},
		map[string]string{"Idempotency-Key": "idem-1"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("idempotency conflict status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("idempotency conflict problem = %+v", p)
	}

	// Authorization: read token cannot create, bearer cannot approve.
	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID},
		map[string]string{"Authorization": "Bearer " + env.readToken})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read create status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("read create problem = %+v", p)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/proposals/" + view.ProposalId + "/approve",
		body: []byte(`{"assertion":{}}`),
		headers: map[string]string{
			"Content-Type": "application/json", "Authorization": "Bearer " + env.proposeToken,
		},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer approve status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("bearer approve problem = %+v", p)
	}

	// Strict body and action validation.
	badBodies := []struct {
		name   string
		body   string
		header map[string]string
		status int
		code   apigen.ProblemCode
	}{
		{"malformed json", `{`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"missing action", `{}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"extra top field", `{"action":{"type":"key.enroll","person_id":"` + env.admin.personID + `"},"x":1}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"unknown action", `{"action":{"type":"nope"}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"server field digest", `{"action":{"type":"key.enroll","person_id":"` + env.admin.personID + `","digest":"x"}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"server field org", `{"action":{"type":"key.enroll","person_id":"` + env.admin.personID + `","org":"acme"}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"null type", `{"action":{"type":null}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"missing person", `{"action":{"type":"key.enroll"}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"bad person id", `{"action":{"type":"key.enroll","person_id":"alice"}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"empty roles", `{"action":{"type":"person.add","github_login":"bob","roles":[]}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"unknown role", `{"action":{"type":"person.add","github_login":"bob","roles":["owner"]}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"bad login", `{"action":{"type":"person.add","github_login":"-bob","roles":["member"]}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"duplicate roles", `{"action":{"type":"person.add","github_login":"bob","roles":["admin","admin"]}}`, nil, 400, apigen.ProblemCodeInvalidParameter},
		{"wrong content type", `{"action":{"type":"key.enroll","person_id":"` + env.admin.personID + `"}}`, map[string]string{"Content-Type": "text/plain"}, 400, apigen.ProblemCodeInvalidParameter},
		{"bad idempotency key", `{"action":{"type":"key.enroll","person_id":"` + env.admin.personID + `"}}`, map[string]string{"Idempotency-Key": strings.Repeat("k", 129)}, 400, apigen.ProblemCodeInvalidParameter},
		{"missing person target", `{"action":{"type":"key.enroll","person_id":"per_` + strings.Repeat("0", 32) + `"}}`, nil, 404, apigen.ProblemCodeNotFound},
		{"missing credential target", `{"action":{"type":"key.revoke","credential_id":"AQID"}}`, nil, 404, apigen.ProblemCodeNotFound},
		{"linked login conflict", `{"action":{"type":"person.add","github_login":"alice","roles":["member"]}}`, nil, 409, apigen.ProblemCodeConflict},
	}
	for _, tc := range badBodies {
		t.Run("bad create "+tc.name, func(t *testing.T) {
			h := map[string]string{}
			for k, v := range tc.header {
				h[k] = v
			}
			resp, data := env.postProposal(t, []byte(tc.body), h)
			if resp.StatusCode != tc.status {
				t.Fatalf("status=%d body=%s, want %d", resp.StatusCode, data, tc.status)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != tc.code {
				t.Errorf("problem = %+v, want %s", p, tc.code)
			}
		})
	}

	// policy.change: invalid policy is 400, same as current is 409 invalid_state,
	// new policy returns policy_hash only.
	badPolicy := env.policy
	badPolicy.Checks = nil
	resp, data = env.createProposal(t, map[string]any{"type": "policy.change", "policy": badPolicy}, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid policy status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = env.createProposal(t, map[string]any{"type": "policy.change", "policy": env.policy}, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("same policy status=%d body=%s", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("same policy problem = %+v", p)
	}
	newPolicy := env.policy
	newPolicy.Release.Approvers = append(append([]string(nil), newPolicy.Release.Approvers...), "bob")
	newHash := engine.HashPolicy(newPolicy)
	resp, data = env.createProposal(t, map[string]any{"type": "policy.change", "policy": newPolicy}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("policy.change status=%d body=%s", resp.StatusCode, data)
	}
	pc := decodeS58Proposal(t, data)
	if m := actionJSONMap(t, pc.Action); m["action"] != "policy.change" || m["policy_hash"] != newHash {
		t.Errorf("policy.change action = %v", m)
	}
	if _, ok := actionJSONMap(t, pc.Action)["policy"]; ok {
		t.Errorf("policy.change action leaked full policy")
	}

	// List: limit/cursor/status, and status filter includes derived expired.
	resp, data = env.listProposals(t, "?limit=2", env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list status=%d body=%s", resp.StatusCode, data)
	}
	var page1 apigen.ProposalList
	if err := json.Unmarshal(data, &page1); err != nil {
		t.Fatal(err)
	}
	if len(page1.Items) != 2 || page1.NextCursor == nil {
		t.Fatalf("page1 = %+v", page1)
	}
	resp, data = env.listProposals(t, "?limit=2&cursor="+*page1.NextCursor, env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list page2 status=%d body=%s", resp.StatusCode, data)
	}
	var page2 apigen.ProposalList
	if err := json.Unmarshal(data, &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Items) < 1 {
		t.Errorf("page2 = %+v", page2)
	}
	for _, bad := range []string{"?limit=0", "?limit=101", "?limit=abc", "?status=nope"} {
		resp, data := env.listProposals(t, bad, env.readToken)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("list %s status=%d body=%s, want 400", bad, resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
			t.Errorf("list %s problem=%+v", bad, p)
		}
	}
	resp, data = env.listProposals(t, "?cursor=bad", env.readToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad cursor status=%d body=%s", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidCursor {
		t.Errorf("bad cursor problem = %+v", p)
	}
	env.clock.Advance(25 * time.Hour)
	resp, data = env.listProposals(t, "?status=expired", env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expired list status=%d body=%s", resp.StatusCode, data)
	}
	var expiredList apigen.ProposalList
	if err := json.Unmarshal(data, &expiredList); err != nil {
		t.Fatal(err)
	}
	if len(expiredList.Items) != 3 {
		t.Errorf("expired list items = %d, want 3", len(expiredList.Items))
	}
	if len(expiredList.Items) > 0 && expiredList.Items[0].Status != apigen.ProposalSummaryStatusExpired {
		t.Errorf("expired list item status = %s", expiredList.Items[0].Status)
	}

	// Tampered stored event makes reads fail closed 500 chain_invalid.
	envT := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	resp, data = envT.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envT.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("tamper setup create status=%d body=%s", resp.StatusCode, data)
	}
	tampered := decodeS58Proposal(t, data)
	if _, err := envT.adminPool.Exec(envT.ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := envT.adminPool.Exec(envT.ctx, `
		UPDATE public.events SET body = body || decode('20','hex')
		WHERE org_id='acme' AND type=$1 AND subject=$2`, facts.TypeProposalCreated, tampered.ProposalId); err != nil {
		t.Fatal(err)
	}
	if _, err := envT.adminPool.Exec(envT.ctx, `ALTER TABLE public.events ENABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	resp, data = envT.getProposal(t, tampered.ProposalId, envT.readToken)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered GET status=%d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered GET problem = %+v", p)
	}
}
