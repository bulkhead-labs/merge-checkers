package httpapi_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s202HStarterPolicy(e *s58HEnv) engine.Policy {
	return s58PolicyWith([]string{e.admin.personID}, 1, func(p *engine.Policy) {
		p.Release.AllowInitiators = false
	})
}

func s202HProposer(t *testing.T, e *s58HEnv, proposalID string) string {
	t.Helper()
	var body []byte
	if err := e.adminPool.QueryRow(e.ctx,
		`SELECT body FROM public.events WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeProposalCreated, proposalID).Scan(&body); err != nil {
		t.Fatalf("load proposal.created: %v", err)
	}
	env, err := events.Decode(body)
	if err != nil {
		t.Fatalf("decode proposal.created: %v", err)
	}
	payload, ok := env.Payload.(map[string]any)
	if !ok {
		t.Fatalf("proposal.created payload is %T", env.Payload)
	}
	proposer, _ := payload["proposer_person_id"].(string)
	return proposer
}

func TestS_202_1_HTTPStarterOwnApprovalCounts(t *testing.T) {
	actions := []string{"policy.change", "person.add", "key.enroll", "key.revoke"}
	for _, actionType := range actions {
		t.Run(actionType, func(t *testing.T) {
			env := newS58H(t, s58HOptions{policy: s202HStarterPolicy})
			cookie := env.signIn(env.admin)
			var action map[string]any
			switch actionType {
			case "policy.change":
				newPolicy := env.policy
				newPolicy.Release.AllowSyncedPasskeys = !newPolicy.Release.AllowSyncedPasskeys
				action = map[string]any{"type": "policy.change", "policy": newPolicy}
			case "person.add":
				action = map[string]any{"type": "person.add", "github_login": "newbie", "roles": []string{"member"}}
			case "key.enroll":
				action = map[string]any{"type": "key.enroll", "person_id": env.admin.personID}
			case "key.revoke":
				action = map[string]any{"type": "key.revoke", "credential_id": env.admin.credentialID}
			}
			body, err := json.Marshal(map[string]any{"action": action})
			if err != nil {
				t.Fatal(err)
			}
			resp, data := doReq(t, env.ctx, env.baseURL, reqOpts{
				method: http.MethodPost, path: "/v1/proposals", body: body, cookies: cookie,
				headers: map[string]string{"Content-Type": "application/json", "Origin": httpOrigin},
				host:    httpRPID,
			})
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("session create status=%d body=%s, want 201", resp.StatusCode, data)
			}
			prop := decodeS58Proposal(t, data)
			if got := s202HProposer(t, env, prop.ProposalId); got != env.admin.personID {
				t.Fatalf("session proposal proposer = %q, want %q", got, env.admin.personID)
			}
			resp, data = env.approve(t, cookie, prop.ProposalId,
				s58AssertionBody(t, env.admin, prop.Digest, webauthntest.Mutate{}), nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("starter approval status=%d body=%s, want 200", resp.StatusCode, data)
			}
			approved := decodeS58Proposal(t, data)
			if approved.Status != apigen.ProposalStatusApplied || len(approved.Approvals) != 1 ||
				approved.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 1, Satisfied: true}) ||
				approved.Approvals[0].PersonId != env.admin.personID {
				t.Fatalf("approved %s = %+v", actionType, approved)
			}
			switch actionType {
			case "policy.change":
				if got := env.countType(facts.TypePolicyVersion); got != 2 {
					t.Errorf("policy.version events = %d, want 2", got)
				}
			case "person.add":
				if got := env.countType(facts.TypePersonAdded); got != 2 {
					t.Errorf("person.added events = %d, want 2", got)
				}
			case "key.revoke":
				if got := env.countType(facts.TypeCredentialRevoked); got != 1 {
					t.Errorf("credential.revoked events = %d, want 1", got)
				}
			case "key.enroll":
				if got := env.countType(facts.TypePolicyVersion); got != 1 {
					t.Errorf("policy.version events = %d, want 1", got)
				}
				if got := env.countType(facts.TypePersonAdded); got != 1 {
					t.Errorf("person.added events = %d, want 1", got)
				}
				if got := env.countType(facts.TypeCredentialRevoked); got != 0 {
					t.Errorf("credential.revoked events = %d, want 0", got)
				}
			}
		})
	}
}
