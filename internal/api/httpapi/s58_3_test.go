package httpapi_test

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sort"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_58_3_HTTPQuorumTwoKeysOnePersonAndRefusals(t *testing.T) {
	// Quorum 2, two keys of one person count once, another admin applies.
	env := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleAdmin}, GitHubLogin: "bob", GitHubID: 43, CounterStep: 1}},
		policy: func(e *s58HEnv) engine.Policy {
			admins := []string{e.admin.personID, e.extras[0].personID}
			sort.Strings(admins)
			return s58PolicyWith(admins, 2, nil)
		},
	})
	bob := env.extras[0]
	aliceSecond := addHTTPCredentialForPerson(t, env.ctx, env.appPool, "acme", env.admin.rpID, env.admin.origin, env.admin.personID, "alice", 42, httpWorldOpts{CounterStep: 1})
	resp, data := env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": env.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create quorum proposal status=%d body=%s", resp.StatusCode, data)
	}
	prop := decodeS58Proposal(t, data)
	if prop.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 0, Satisfied: false}) {
		t.Fatalf("initial quorum = %+v", prop.Quorum)
	}
	aCookie := env.signIn(env.admin)
	a2Cookie := env.signIn(aliceSecond)
	bCookie := env.signIn(bob)
	resp, data = env.approve(t, aCookie, prop.ProposalId, s58AssertionBody(t, env.admin, prop.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first approval status=%d body=%s", resp.StatusCode, data)
	}
	after1 := decodeS58Proposal(t, data)
	if after1.Status != apigen.ProposalStatusPending ||
		after1.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("after first = %+v", after1)
	}
	resp, data = env.approve(t, a2Cookie, prop.ProposalId, s58AssertionBody(t, aliceSecond, prop.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second key same person status=%d body=%s", resp.StatusCode, data)
	}
	after2 := decodeS58Proposal(t, data)
	if after2.Status != apigen.ProposalStatusPending || len(after2.Approvals) != 2 ||
		after2.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("two keys one person = %+v", after2)
	}
	resp, data = env.approve(t, bCookie, prop.ProposalId, s58AssertionBody(t, bob, prop.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bob approval status=%d body=%s", resp.StatusCode, data)
	}
	after3 := decodeS58Proposal(t, data)
	if after3.Status != apigen.ProposalStatusApplied ||
		after3.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Fatalf("after quorum = %+v", after3)
	}

	// Non-admin refused.
	envNon := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleMember}, GitHubLogin: "bob", GitHubID: 43}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	member := envNon.extras[0]
	memberCookie := envNon.signIn(member)
	resp, data = envNon.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envNon.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("non-admin setup create status=%d body=%s", resp.StatusCode, data)
	}
	prNon := decodeS58Proposal(t, data)
	beforeNon := envNon.countEvents()
	resp, data = envNon.approve(t, memberCookie, prNon.ProposalId, s58AssertionBody(t, member, prNon.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
		t.Errorf("non-admin problem = %+v", p)
	}
	if envNon.countEvents() != beforeNon {
		t.Error("non-admin refusal appended events")
	}

	// Initiator rule: a session-created proposal cannot be approved by that
	// person unless allow_initiators is set.
	createAsSession := func(t *testing.T, e *s58HEnv, cookie []*http.Cookie) apigen.Proposal {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"action": map[string]any{"type": "key.enroll", "person_id": e.admin.personID}})
		resp, data := doReq(t, e.ctx, e.baseURL, reqOpts{
			method: http.MethodPost, path: "/v1/proposals", body: body, cookies: cookie,
			headers: map[string]string{"Content-Type": "application/json", "Origin": httpOrigin},
			host:    httpRPID,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("session create status=%d body=%s", resp.StatusCode, data)
		}
		return decodeS58Proposal(t, data)
	}
	envInit := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	initCookie := envInit.signIn(envInit.admin)
	prInit := createAsSession(t, envInit, initCookie)
	beforeInit := envInit.countEvents()
	resp, data = envInit.approve(t, initCookie, prInit.ProposalId, s58AssertionBody(t, envInit.admin, prInit.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("initiator status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
		t.Errorf("initiator problem = %+v", p)
	}
	if envInit.countEvents() != beforeInit {
		t.Error("initiator refusal appended events")
	}
	envInitAllow := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, func(p *engine.Policy) {
				p.Release.AllowInitiators = true
			})
		},
	})
	initCookie2 := envInitAllow.signIn(envInitAllow.admin)
	prInit2 := createAsSession(t, envInitAllow, initCookie2)
	resp, data = envInitAllow.approve(t, initCookie2, prInit2.ProposalId, s58AssertionBody(t, envInitAllow.admin, prInit2.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allow_initiators status=%d body=%s", resp.StatusCode, data)
	}

	// Synced passkey refused unless allow_synced_passkeys is true.
	envSync := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleAdmin}, GitHubLogin: "bob", GitHubID: 43, BackupEligible: true, CounterStep: 1}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.extras[0].personID}, 1, nil)
		},
	})
	sync := envSync.extras[0]
	syncCookie := envSync.signIn(sync)
	resp, data = envSync.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envSync.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("sync create status=%d body=%s", resp.StatusCode, data)
	}
	prSync := decodeS58Proposal(t, data)
	resp, data = envSync.approve(t, syncCookie, prSync.ProposalId, s58AssertionBody(t, sync, prSync.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("synced passkey status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
		t.Errorf("synced problem = %+v", p)
	}
	envSyncAllow := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleAdmin}, GitHubLogin: "bob", GitHubID: 43, BackupEligible: true, CounterStep: 1}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.extras[0].personID}, 1, func(p *engine.Policy) {
				p.Release.AllowSyncedPasskeys = true
			})
		},
	})
	sync2 := envSyncAllow.extras[0]
	sync2Cookie := envSyncAllow.signIn(sync2)
	resp, data = envSyncAllow.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envSyncAllow.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("sync allow create status=%d body=%s", resp.StatusCode, data)
	}
	prSync2 := decodeS58Proposal(t, data)
	resp, data = envSyncAllow.approve(t, sync2Cookie, prSync2.ProposalId, s58AssertionBody(t, sync2, prSync2.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allow_synced status=%d body=%s", resp.StatusCode, data)
	}

	// AAGUID allowlist: unlisted refused, listed passes.
	aaguid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	listed := hex.EncodeToString(aaguid[:])
	envA := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleAdmin}, GitHubLogin: "bob", GitHubID: 43, AAGUID: aaguid, CounterStep: 1}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.extras[0].personID}, 1, func(p *engine.Policy) {
				p.Release.AAGUIDs = []string{"00000000000000000000000000000000"}
			})
		},
	})
	bobA := envA.extras[0]
	bobACookie := envA.signIn(bobA)
	resp, data = envA.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envA.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("aaguid create status=%d body=%s", resp.StatusCode, data)
	}
	prA := decodeS58Proposal(t, data)
	resp, data = envA.approve(t, bobACookie, prA.ProposalId, s58AssertionBody(t, bobA, prA.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unlisted AAGUID status=%d body=%s, want 403", resp.StatusCode, data)
	}
	envA2 := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleAdmin}, GitHubLogin: "bob", GitHubID: 43, AAGUID: aaguid, CounterStep: 1}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.extras[0].personID}, 1, func(p *engine.Policy) {
				p.Release.AAGUIDs = []string{listed}
			})
		},
	})
	bobA2 := envA2.extras[0]
	bobA2Cookie := envA2.signIn(bobA2)
	resp, data = envA2.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envA2.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("aaguid allow create status=%d body=%s", resp.StatusCode, data)
	}
	prA2 := decodeS58Proposal(t, data)
	resp, data = envA2.approve(t, bobA2Cookie, prA2.ProposalId, s58AssertionBody(t, bobA2, prA2.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("listed AAGUID status=%d body=%s", resp.StatusCode, data)
	}

	// Not-yet-usable credential refused until usable_after passes.
	future := s58BaseTime.Add(time.Hour).Unix()
	envU := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{{Roles: []string{facts.RoleAdmin}, GitHubLogin: "bob", GitHubID: 43, UsableAfter: future, CounterStep: 1}},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.extras[0].personID}, 1, nil)
		},
	})
	bobU := envU.extras[0]
	bobUCookie := envU.signIn(bobU)
	resp, data = envU.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envU.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("usable create status=%d body=%s", resp.StatusCode, data)
	}
	prU := decodeS58Proposal(t, data)
	resp, data = envU.approve(t, bobUCookie, prU.ProposalId, s58AssertionBody(t, bobU, prU.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("not-yet-usable status=%d body=%s, want 403", resp.StatusCode, data)
	}
	envU.clock.Advance(2 * time.Hour)
	resp, data = envU.approve(t, bobUCookie, prU.ProposalId, s58AssertionBody(t, bobU, prU.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("usable approval status=%d body=%s", resp.StatusCode, data)
	}

	// Expired proposal refused 409 invalid_state; revoked credential session
	// is 401 unauthenticated; neither appends events.
	envExp := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	expCookie := envExp.signIn(envExp.admin)
	resp, data = envExp.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envExp.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expired create status=%d body=%s", resp.StatusCode, data)
	}
	prExp := decodeS58Proposal(t, data)
	expBody := s58AssertionBody(t, envExp.admin, prExp.Digest, webauthntest.Mutate{})
	envExp.clock.Advance(25 * time.Hour)
	beforeExp := envExp.countEvents()
	resp, data = envExp.approve(t, expCookie, prExp.ProposalId, expBody, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expired approval status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("expired problem = %+v", p)
	}
	if envExp.countEvents() != beforeExp {
		t.Error("expired refusal appended events")
	}

	envRev := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	revCookie := envRev.signIn(envRev.admin)
	resp, data = envRev.createProposal(t, map[string]any{"type": "key.enroll", "person_id": envRev.admin.personID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("revoked create status=%d body=%s", resp.StatusCode, data)
	}
	prRev := decodeS58Proposal(t, data)
	revBody := s58AssertionBody(t, envRev.admin, prRev.Digest, webauthntest.Mutate{})
	revokeHTTPCredential(t, envRev.ctx, envRev.appPool, "acme", envRev.admin.credentialID)
	beforeRev := envRev.countEvents()
	resp, data = envRev.approve(t, revCookie, prRev.ProposalId, revBody, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked credential approval status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("revoked problem = %+v", p)
	}
	if envRev.countEvents() != beforeRev {
		t.Error("revoked refusal appended events")
	}

	// A signature over one proposal's digest never verifies for another
	// proposal, and approvals never combine across proposals.
	envSep := newS58H(t, s58HOptions{
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID}, 1, nil)
		},
	})
	sepCookie := envSep.signIn(envSep.admin)
	resp, data = envSep.createProposal(t, map[string]any{"type": "person.add", "github_login": "bob", "roles": []string{"member"}}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("sep A create status=%d body=%s", resp.StatusCode, data)
	}
	sepA := decodeS58Proposal(t, data)
	resp, data = envSep.createProposal(t, map[string]any{"type": "person.add", "github_login": "carol", "roles": []string{"member"}}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("sep B create status=%d body=%s", resp.StatusCode, data)
	}
	sepB := decodeS58Proposal(t, data)
	bodyA := s58AssertionBody(t, envSep.admin, sepA.Digest, webauthntest.Mutate{})
	beforeSep := envSep.countEvents()
	resp, data = envSep.approve(t, sepCookie, sepB.ProposalId, bodyA, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-proposal signature status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if envSep.countEvents() != beforeSep {
		t.Error("cross-proposal refusal appended events")
	}
	resp, data = envSep.getProposal(t, sepB.ProposalId, envSep.readToken)
	if resp.StatusCode != http.StatusOK || len(decodeS58Proposal(t, data).Approvals) != 0 {
		t.Errorf("proposal B approvals after cross-request attempt = %s", data)
	}
	// The same body still verifies for its own proposal A.
	resp, data = envSep.approve(t, sepCookie, sepA.ProposalId, bodyA, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("original proposal approval status=%d body=%s", resp.StatusCode, data)
	}
	if got := decodeS58Proposal(t, data); got.Status != apigen.ProposalStatusApplied || len(got.Approvals) != 1 {
		t.Errorf("proposal A after own approval = %+v", got)
	}

	// Another org's proposal is 404 not_found.
	otherToken := issueTokenLong(t, envExp.ctx, envExp.appPool, "other", api.ScopeRead)
	resp, data = envExp.getProposal(t, prExp.ProposalId, otherToken)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other-org GET status=%d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("other-org problem = %+v", p)
	}
}
