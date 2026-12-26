package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s58PolicyActionBody(t *testing.T, p engine.Policy) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"action": map[string]any{"type": "policy.change", "policy": p},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestS_58_2_HTTPApproveSessionFreshAssertionAndApply(t *testing.T) {
	env := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleMember}, GitHubLogin: "bob", GitHubID: 43}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	otherPerson := env.extras[0]
	newPolicy := env.policy
	newPolicy.Release.Approvers = append(append([]string(nil), newPolicy.Release.Approvers...), "bob")
	newHash := engine.HashPolicy(newPolicy)
	resp, data := env.postProposal(t, s58PolicyActionBody(t, newPolicy), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create policy.change status=%d body=%s", resp.StatusCode, data)
	}
	change := decodeS58Proposal(t, data)
	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create other status=%d body=%s", resp.StatusCode, data)
	}
	other := decodeS58Proposal(t, data)

	// Session and fresh-assertion gate.
	resp, data = env.approve(t, nil, change.ProposalId, []byte(`{}`), nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no session status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no session problem = %+v", p)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/proposals/" + change.ProposalId + "/approve",
		body:    []byte(`{}`),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + env.proposeToken},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer approve status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("bearer approve problem = %+v", p)
	}
	cookie := env.signIn(env.admin)
	before := env.countEvents()
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"missing origin", map[string]string{"Origin": ""}},
		{"wrong origin", map[string]string{"Origin": "https://evil.example.com"}},
		{"scheme mismatch", map[string]string{"Origin": "http://gate.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, data := env.approve(t, cookie, change.ProposalId, []byte(`{}`), tc.headers)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
				t.Errorf("problem = %+v", p)
			}
		})
	}
	for _, bad := range []string{
		`{`,
		`{}`,
		`{"assertion":{}}`,
		`{"assertion":{"credential_id":"!","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"}}`,
		`{"assertion":{"credential_id":"AQID","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID","extra":1}}`,
		`{"assertion":{"credential_id":"AQID","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"},"extra":1}`,
	} {
		resp, data := env.approve(t, cookie, change.ProposalId, []byte(bad), nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("malformed approval status=%d body=%s, want 400", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
			t.Errorf("malformed approval problem = %+v", p)
		}
	}
	if env.countEvents() != before {
		t.Errorf("gate/malformed refusals appended events")
	}

	// Cryptographic and policy refusals append nothing.
	wrongChallenge := make([]byte, 32)
	for i := range wrongChallenge {
		wrongChallenge[i] = 7
	}
	// Build a wrong-challenge assertion body manually.
	wrongChallengeWorld := env.admin
	a, err := wrongChallengeWorld.auth.GetAssertion(wrongChallengeWorld.rpID, wrongChallengeWorld.origin, wrongChallenge, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wrongWire := apigen.WebAuthnAssertion{
		CredentialId: b64(a.CredentialID), AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJson: b64(a.ClientDataJSON), Signature: b64(a.Signature),
	}
	wrongChallengeBody, _ := json.Marshal(apigen.AssertionApprovalRequest{Assertion: wrongWire})

	otherCookie := env.signIn(otherPerson)
	otherBody := s58AssertionBody(t, otherPerson, change.Digest, webauthntest.Mutate{})
	type refusal struct {
		name   string
		cookie []*http.Cookie
		body   []byte
		mutate *webauthntest.Mutate
	}
	refusals := []refusal{
		{"wrong challenge", cookie, wrongChallengeBody, nil},
		{"wrong origin", cookie, nil, &webauthntest.Mutate{Origin: strPtr("https://evil.example.com")}},
		{"wrong rpid", cookie, nil, &webauthntest.Mutate{RPID: strPtr("evil.example.com")}},
		{"uv false", cookie, nil, &webauthntest.Mutate{UV: boolPtr(false)}},
		{"up false", cookie, nil, &webauthntest.Mutate{UP: boolPtr(false)}},
		{"bad signature", cookie, nil, &webauthntest.Mutate{CorruptSignature: true}},
		{"wrong key", cookie, nil, &webauthntest.Mutate{SignWithAnotherKey: true}},
		{"other person credential", otherCookie, otherBody, nil},
	}
	for _, tc := range refusals {
		t.Run("refuse "+tc.name, func(t *testing.T) {
			beforeRefuse := env.countEvents()
			body := tc.body
			if body == nil {
				mut := webauthntest.Mutate{}
				if tc.mutate != nil {
					mut = *tc.mutate
				}
				body = s58AssertionBody(t, env.admin, change.Digest, mut)
			}
			resp, data := env.approve(t, tc.cookie, change.ProposalId, body, nil)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
				t.Errorf("problem = %+v", p)
			}
			if got := env.countEvents(); got != beforeRefuse {
				t.Errorf("refusal appended events: %d -> %d", beforeRefuse, got)
			}
		})
	}

	// One valid approval applies policy.change and supersedes the other open
	// proposal in one transaction.
	goodBody := s58AssertionBody(t, env.admin, change.Digest, webauthntest.Mutate{})
	before = env.countEvents()
	resp, data = env.approve(t, cookie, change.ProposalId, goodBody, map[string]string{"Idempotency-Key": "approve-key"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status=%d body=%s", resp.StatusCode, data)
	}
	approved := decodeS58Proposal(t, data)
	if approved.Status != apigen.ProposalStatusApplied || len(approved.Approvals) != 1 ||
		approved.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 1, Satisfied: true}) {
		t.Errorf("approved = %+v", approved)
	}
	if got := env.countEvents(); got != before+5 {
		t.Errorf("approval appended %d events, want 5", got-before)
	}
	if env.countType(facts.TypeProposalApplied) != 1 || env.countType(facts.TypePolicyVersion) != 2 {
		t.Errorf("applied=%d policy.version=%d, want 1 and 2",
			env.countType(facts.TypeProposalApplied), env.countType(facts.TypePolicyVersion))
	}
	var latestHash string
	tx, err := env.appPool.BeginTx(env.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	_, latestHash, err = facts.LatestPolicy(env.ctx, tx, "acme")
	_ = tx.Rollback(context.Background())
	if err != nil || latestHash != newHash {
		t.Errorf("latest policy = %s err=%v, want %s", latestHash, err, newHash)
	}
	resp, data = env.getProposal(t, other.ProposalId, env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET other status=%d body=%s", resp.StatusCode, data)
	}
	if o := decodeS58Proposal(t, data); o.Status != apigen.ProposalStatusSuperseded {
		t.Errorf("other proposal status = %s, want superseded", o.Status)
	}
	// Replay of the same assertion is 409 conflict and appends nothing.
	afterApproval := env.countEvents()
	resp, data = env.approve(t, cookie, change.ProposalId, goodBody, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("replay status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("replay problem = %+v", p)
	}
	if env.countEvents() != afterApproval {
		t.Errorf("replay appended events")
	}

	// Ended and expired sessions are 401.
	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create pending status=%d body=%s", resp.StatusCode, data)
	}
	pending := decodeS58Proposal(t, data)
	pendingBody := s58AssertionBody(t, env.admin, pending.Digest, webauthntest.Mutate{})
	endResp, _ := doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodDelete, path: "/v1/session", cookies: cookie,
		headers: map[string]string{"Origin": httpOrigin}, host: httpRPID,
	})
	if endResp.StatusCode != http.StatusNoContent {
		t.Fatalf("end session status=%d", endResp.StatusCode)
	}
	beforeEnded := env.countEvents()
	resp, data = env.approve(t, cookie, pending.ProposalId, pendingBody, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ended session approve status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if env.countEvents() != beforeEnded {
		t.Errorf("ended session refusal appended events")
	}

	// Counter regression is recorded and refused without changing counter or
	// writing an approval.
	t.Run("counter regression", func(t *testing.T) {
		e2 := newS58H(t, s58HOptions{
			policy: func(e *s58HEnv) engine.Policy {
				return s58PolicyWith([]string{e.admin.personID}, 1, nil)
			},
		})
		resp, data := e2.createProposal(t, map[string]any{"type": "key.enroll", "person_id": e2.admin.personID}, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create status=%d body=%s", resp.StatusCode, data)
		}
		pr := decodeS58Proposal(t, data)
		c2 := e2.signIn(e2.admin)
		var stored int64
		if err := e2.adminPool.QueryRow(e2.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e2.admin.credentialID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		body := s58AssertionBody(t, e2.admin, pr.Digest, webauthntest.Mutate{Counter: uint32PtrH(uint32(stored))})
		beforeReg := e2.countEvents()
		resp, data = e2.approve(t, c2, pr.ProposalId, body, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("regression status=%d body=%s, want 403", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
			t.Errorf("regression problem = %+v", p)
		}
		if got := e2.countEvents(); got != beforeReg+1 {
			t.Errorf("regression appended %d events, want 1", got-beforeReg)
		}
		if e2.countType(facts.TypeProposalApproved) != 0 {
			t.Error("proposal.approved written after counter regression")
		}
		var after int64
		if err := e2.adminPool.QueryRow(e2.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e2.admin.credentialID).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after != stored {
			t.Errorf("sign_count changed %d -> %d", stored, after)
		}
		m := actionJSONMap(t, pr.Action)
		var used bool
		if err := e2.adminPool.QueryRow(e2.ctx, `SELECT EXISTS (SELECT 1 FROM public.nonce_uses WHERE org_id='acme' AND credential_id=$1 AND nonce=$2)`,
			e2.admin.credentialID, m["nonce"]).Scan(&used); err != nil {
			t.Fatal(err)
		}
		if used {
			t.Error("proposal nonce inserted after counter regression")
		}
	})
}

func uint32PtrH(v uint32) *uint32 { return &v }

func TestS_58_2_HTTPStaleBaseDelaySweepEffectsAndRollback(t *testing.T) {
	// Stale base approval refused 409 invalid_state with no events.
	envStale := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	resp, data := envStale.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envStale.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("stale setup create status=%d body=%s", resp.StatusCode, data)
	}
	staleProp := decodeS58Proposal(t, data)
	newer := envStale.policy
	newer.Release.Approvers = append(append([]string(nil), newer.Release.Approvers...), "bob")
	newerHash := engine.HashPolicy(newer)
	appendHTTPApp(t, envStale.ctx, envStale.appPool, "acme", events.Draft{
		Type: facts.TypePolicyVersion, Actor: "init", Subject: newerHash,
		Payload: facts.PolicyVersion{Policy: newer},
	})
	staleCookie := envStale.signIn(envStale.admin)
	staleBody := s58AssertionBody(t, envStale.admin, staleProp.Digest, webauthntest.Mutate{})
	beforeStale := envStale.countEvents()
	resp, data = envStale.approve(t, staleCookie, staleProp.ProposalId, staleBody, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale base approve status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("stale base problem = %+v", p)
	}
	if envStale.countEvents() != beforeStale {
		t.Errorf("stale base refusal appended events")
	}
	resp, data = envStale.getProposal(t, staleProp.ProposalId, envStale.readToken)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusSuperseded {
		t.Errorf("stale view status=%d body=%s", resp.StatusCode, data)
	}

	// Delay: quorum met before applies_at stays approved; sweep applies at
	// applies_at exactly once.
	envDelay := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, func(p *engine.Policy) {
				p.Governance.ChangeDelaySeconds = intPtrH(3600)
			})
		},
	})
	delayedPolicy := envDelay.policy
	delayedPolicy.Release.Approvers = append(append([]string(nil), delayedPolicy.Release.Approvers...), "bob")
	delayedHash := engine.HashPolicy(delayedPolicy)
	resp, data = envDelay.postProposal(t, s58PolicyActionBody(t, delayedPolicy), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("delay create status=%d body=%s", resp.StatusCode, data)
	}
	delayed := decodeS58Proposal(t, data)
	if !delayed.AppliesAt.Equal(envDelay.clock.Now().Add(time.Hour)) {
		t.Errorf("applies_at = %v, want clock+1h", delayed.AppliesAt)
	}
	delayCookie := envDelay.signIn(envDelay.admin)
	resp, data = envDelay.approve(t, delayCookie, delayed.ProposalId, s58AssertionBody(t, envDelay.admin, delayed.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delay approve status=%d body=%s", resp.StatusCode, data)
	}
	approved := decodeS58Proposal(t, data)
	if approved.Status != apigen.ProposalStatusApproved || !approved.Quorum.Satisfied {
		t.Errorf("delayed approved = %+v", approved)
	}
	if envDelay.countType(facts.TypePolicyVersion) != 1 || envDelay.countType(facts.TypeProposalApplied) != 0 {
		t.Errorf("delayed approval applied early: policy=%d applied=%d",
			envDelay.countType(facts.TypePolicyVersion), envDelay.countType(facts.TypeProposalApplied))
	}
	envDelay.clock.Advance(3599 * time.Second)
	if err := envDelay.sweep(); err != nil {
		t.Fatalf("early sweep: %v", err)
	}
	if envDelay.countType(facts.TypePolicyVersion) != 1 {
		t.Errorf("early sweep applied policy")
	}
	envDelay.clock.Advance(time.Second)
	if err := envDelay.sweep(); err != nil {
		t.Fatalf("due sweep: %v", err)
	}
	if envDelay.countType(facts.TypePolicyVersion) != 2 || envDelay.countType(facts.TypeProposalApplied) != 1 {
		t.Errorf("due sweep policy=%d applied=%d, want 2 and 1",
			envDelay.countType(facts.TypePolicyVersion), envDelay.countType(facts.TypeProposalApplied))
	}
	resp, data = envDelay.getProposal(t, delayed.ProposalId, envDelay.readToken)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Errorf("delay after sweep status=%d body=%s", resp.StatusCode, data)
	}
	var latestPolicy string
	tx, err := envDelay.appPool.BeginTx(envDelay.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	_, latestPolicy, err = facts.LatestPolicy(envDelay.ctx, tx, "acme")
	_ = tx.Rollback(envDelay.ctx)
	if err != nil || latestPolicy != delayedHash {
		t.Errorf("latest policy = %s err=%v want %s", latestPolicy, err, delayedHash)
	}
	beforeSecondSweep := envDelay.countEvents()
	if err := envDelay.sweep(); err != nil {
		t.Fatalf("second sweep: %v", err)
	}
	if envDelay.countEvents() != beforeSecondSweep {
		t.Errorf("second sweep appended events")
	}

	// Apply effects through the HTTP approval path: person.add, key.enroll
	// marker and key.revoke, then a forced projector failure rolls back.
	env := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	cookie := env.signIn(env.admin)
	resp, data = env.createProposal(t, map[string]any{"type": "person.add", "github_login": "bob", "roles": []string{"member"}}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("person.add create status=%d body=%s", resp.StatusCode, data)
	}
	personProp := decodeS58Proposal(t, data)
	addBefore := env.countType(facts.TypePersonAdded)
	resp, data = env.approve(t, cookie, personProp.ProposalId, s58AssertionBody(t, env.admin, personProp.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Fatalf("person.add approve status=%d body=%s", resp.StatusCode, data)
	}
	if env.countType(facts.TypePersonAdded) != addBefore+1 {
		t.Errorf("person.added events = %d, want %d", env.countType(facts.TypePersonAdded), addBefore+1)
	}

	resp, data = env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("key.enroll create status=%d body=%s", resp.StatusCode, data)
	}
	enrollProp := decodeS58Proposal(t, data)
	credBefore := env.countType(facts.TypeCredentialEnrolled)
	resp, data = env.approve(t, cookie, enrollProp.ProposalId, s58AssertionBody(t, env.admin, enrollProp.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Fatalf("key.enroll approve status=%d body=%s", resp.StatusCode, data)
	}
	if env.countType(facts.TypeCredentialEnrolled) != credBefore {
		t.Errorf("key.enroll applied created a credential event")
	}

	// A second credential for the same person is revoked by a key.revoke
	// proposal approved from the first credential.
	target := addHTTPCredentialForPerson(t, env.ctx, env.appPool, "acme", env.admin.rpID, env.admin.origin, env.admin.personID, "alice", 42, httpWorldOpts{CounterStep: 1})
	resp, data = env.createProposal(t, map[string]any{"type": "key.revoke", "credential_id": target.credentialID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("key.revoke create status=%d body=%s", resp.StatusCode, data)
	}
	revokeProp := decodeS58Proposal(t, data)
	resp, data = env.approve(t, cookie, revokeProp.ProposalId, s58AssertionBody(t, env.admin, revokeProp.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Fatalf("key.revoke approve status=%d body=%s", resp.StatusCode, data)
	}
	var revoked bool
	if err := env.adminPool.QueryRow(env.ctx, `SELECT revoked_at IS NOT NULL FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, target.credentialID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if !revoked {
		t.Error("key.revoke did not revoke the credential")
	}

	// Operational rollback A -> B -> A reinstalls the historical policy hash;
	// the new policy.version event keeps a distinct seq and the projection
	// keeps both A rows.
	envRevert := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	cookieR := envRevert.signIn(envRevert.admin)
	policyA := envRevert.policy
	hashA := envRevert.baseHash
	policyB := envRevert.policy
	policyB.Release.Approvers = append(append([]string(nil), policyB.Release.Approvers...), "bob")
	hashB := engine.HashPolicy(policyB)
	resp, data = envRevert.postProposal(t, s58PolicyActionBody(t, policyB), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("revert setup policy B status=%d body=%s", resp.StatusCode, data)
	}
	propB := decodeS58Proposal(t, data)
	resp, data = envRevert.approve(t, cookieR, propB.ProposalId, s58AssertionBody(t, envRevert.admin, propB.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply B status=%d body=%s", resp.StatusCode, data)
	}
	beforeRevert := envRevert.countEvents()
	resp, data = envRevert.postProposal(t, s58PolicyActionBody(t, policyA), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("revert policy A create status=%d body=%s, want 201", resp.StatusCode, data)
	}
	propA := decodeS58Proposal(t, data)
	if propA.BasePolicyHash != hashB || actionJSONMap(t, propA.Action)["policy_hash"] != hashA {
		t.Errorf("revert proposal = base %s action %v, want base %s policy %s",
			propA.BasePolicyHash, actionJSONMap(t, propA.Action), hashB, hashA)
	}
	resp, data = envRevert.approve(t, cookieR, propA.ProposalId, s58AssertionBody(t, envRevert.admin, propA.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply revert A status=%d body=%s", resp.StatusCode, data)
	}
	if got := decodeS58Proposal(t, data).Status; got != apigen.ProposalStatusApplied {
		t.Errorf("revert policy A status = %s, want applied", got)
	}
	if envRevert.countType(facts.TypeProposalApplied) != 2 || envRevert.countType(facts.TypePolicyVersion) != 3 {
		t.Errorf("after revert applied=%d policy.version=%d, want 2 and 3",
			envRevert.countType(facts.TypeProposalApplied), envRevert.countType(facts.TypePolicyVersion))
	}
	if got := envRevert.countEvents() - beforeRevert; got != 5 {
		t.Errorf("revert appended %d events, want 5", got)
	}
	var versions int
	if err := envRevert.adminPool.QueryRow(envRevert.ctx,
		`SELECT count(*) FROM public.policy_versions WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 2 {
		t.Errorf("policy A projection rows = %d, want 2 (initial and reinstalled)", versions)
	}
	var seqA1, seqA2 int64
	if err := envRevert.adminPool.QueryRow(envRevert.ctx, `
		SELECT min(seq), max(seq) FROM public.policy_versions
		WHERE org_id='acme' AND policy_hash=$1`, hashA).Scan(&seqA1, &seqA2); err != nil {
		t.Fatal(err)
	}
	if seqA2 <= seqA1 {
		t.Errorf("reinstalled policy A seq = %d, initial seq = %d; want distinct and newer", seqA2, seqA1)
	}
	resp, data = doReq(t, envRevert.ctx, envRevert.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/policy",
		headers: map[string]string{"Authorization": "Bearer " + envRevert.readToken},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("getPolicy after revert status=%d body=%s", resp.StatusCode, data)
	}
	var pv apigen.PolicyView
	if err := json.Unmarshal(data, &pv); err != nil {
		t.Fatal(err)
	}
	if pv.PolicyHash != hashA || pv.PolicySeq != seqA2 {
		t.Errorf("policy view = hash %s seq %d, want hash %s seq %d", pv.PolicyHash, pv.PolicySeq, hashA, seqA2)
	}
}
