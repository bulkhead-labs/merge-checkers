package httpapi_test

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_56_2_ApproveRequiresSessionAndFreshAssertion(t *testing.T) {
	e := newS56Env(t, s56Options{})
	view := e.createOpenRelease(t)
	body := s56DigestBody(t, e.world, view.Digest, webauthntest.Mutate{})

	// Without a session the approval is 401; bearer tokens are 403.
	resp, data := doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests/" + view.ReleaseRequestId + "/approve",
		body: body, headers: map[string]string{"Content-Type": "application/json", "Origin": httpOrigin},
		host: httpRPID,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no session status = %d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no session problem = %+v", p)
	}
	for _, tok := range []string{e.readToken, e.proposeToken} {
		resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
			method: http.MethodPost, path: "/v1/release-requests/" + view.ReleaseRequestId + "/approve",
			body: body, headers: map[string]string{
				"Content-Type": "application/json", "Authorization": "Bearer " + tok,
			},
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("bearer approve status = %d body=%s, want 403", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
			t.Errorf("bearer approve problem = %+v", p)
		}
	}

	cookie := e.signIn(e.world)

	// Missing or wrong Origin is 403 forbidden and appends nothing.
	before := e.countEvents()
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"missing origin", map[string]string{"Content-Type": "application/json"}},
		{"wrong origin", map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example.com"}},
		{"scheme mismatch", map[string]string{"Content-Type": "application/json", "Origin": "http://gate.example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, data := doReq(t, e.ctx, e.baseURL, reqOpts{
				method: http.MethodPost, path: "/v1/release-requests/" + view.ReleaseRequestId + "/approve",
				body: body, headers: tc.headers, cookies: cookie, host: httpRPID,
			})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d body=%s, want 403", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
				t.Errorf("problem = %+v", p)
			}
		})
	}
	if got := e.countEvents(); got != before {
		t.Errorf("Origin refusals appended events: %d -> %d", before, got)
	}

	// Malformed approval bodies/assertions are 400 invalid_parameter before
	// any state change.
	for _, bad := range []string{
		`{`,
		`{}`,
		`{"assertion":{}}`,
		`{"assertion":{"credential_id":"!","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"}}`,
		`{"assertion":{"credential_id":"AQID","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID","extra":1}}`,
		`{"assertion":{"credential_id":"AQID","authenticator_data":"AQID","client_data_json":"AQID","signature":"AQID"},"extra":1}`,
	} {
		t.Run("bad approval body "+bad, func(t *testing.T) {
			resp, data := e.approveReq(t, cookie, view.ReleaseRequestId, []byte(bad), nil)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
				t.Errorf("problem = %+v", p)
			}
		})
	}
	if got := e.countEvents(); got != before {
		t.Errorf("malformed bodies appended events: %d -> %d", before, got)
	}

	// A credential belonging to another person is refused 403 and appends
	// nothing.
	otherPerson := seedExtraHTTPKeyPerson(t, e.ctx, e.appPool, "acme", e.world.rpID, e.world.origin, httpWorldOpts{
		GitHubLogin: "mallory", GitHubID: 99, CounterStep: 1,
	})
	before = e.countEvents()

	type refusal struct {
		name   string
		body   []byte
		mutate *webauthntest.Mutate
	}
	wrongChallenge := make([]byte, 32)
	for i := range wrongChallenge {
		wrongChallenge[i] = 9
	}
	refusals := []refusal{
		{"wrong challenge", s56SignBody(t, e.world, wrongChallenge, webauthntest.Mutate{}), nil},
		{"wrong origin", nil, &webauthntest.Mutate{Origin: s56StringPtr("https://evil.example.com")}},
		{"wrong rpid", nil, &webauthntest.Mutate{RPID: s56StringPtr("evil.example.com")}},
		{"uv false", nil, &webauthntest.Mutate{UV: s56BoolPtr(false)}},
		{"up false", nil, &webauthntest.Mutate{UP: s56BoolPtr(false)}},
		{"bad signature", nil, &webauthntest.Mutate{CorruptSignature: true}},
		{"wrong key", nil, &webauthntest.Mutate{SignWithAnotherKey: true}},
		{"other person credential", s56DigestBody(t, otherPerson, view.Digest, webauthntest.Mutate{}), nil},
	}
	for _, tc := range refusals {
		t.Run("refuse "+tc.name, func(t *testing.T) {
			b := tc.body
			if b == nil {
				b = s56DigestBody(t, e.world, view.Digest, *tc.mutate)
			}
			beforeCall := e.countEvents()
			resp, data := e.approveReq(t, cookie, view.ReleaseRequestId, b, nil)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d body=%s, want 403", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
				t.Errorf("problem = %+v", p)
			}
			if got := e.countEvents(); got != beforeCall {
				t.Errorf("refusal appended events: %d -> %d", beforeCall, got)
			}
			if n := e.countEventsType(facts.TypeReleaseRecorded, e.decisionID); n != 0 {
				t.Errorf("release.recorded events = %d, want 0", n)
			}
		})
	}
	if got := e.countEvents(); got != before {
		t.Errorf("credential refusals appended events: %d -> %d", before, got)
	}

	// One valid approval writes one credential.asserted and one
	// release.recorded, adjacent in one transaction.
	goodBody := s56DigestBody(t, e.world, view.Digest, webauthntest.Mutate{})
	before = e.countEvents()
	resp, data = e.approveReq(t, cookie, view.ReleaseRequestId, goodBody, map[string]string{"Idempotency-Key": "approve-key-1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve status = %d body=%s, want 200", resp.StatusCode, data)
	}
	approved := decodeS56Release(t, data)
	if approved.Status != apigen.ReleaseRequestStatusReleased || len(approved.Approvals) != 1 ||
		approved.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 1, Satisfied: true}) {
		t.Fatalf("approved view = %+v", approved)
	}
	a := approved.Approvals[0]
	if a.PersonId != e.world.personID || a.CredentialId != e.world.credentialID ||
		!a.SignedAt.Equal(time.Unix(e.clock.Now().Unix(), 0).UTC()) || a.Seq < 1 {
		t.Errorf("approval = %+v", a)
	}
	if got := e.countEvents(); got != before+2 {
		t.Errorf("approval appended %d events, want 2", got-before)
	}
	assertSeq, assertBody := e.lastEventBody(facts.TypeCredentialAsserted)
	releaseSeq, releaseBody := e.lastEventBody(facts.TypeReleaseRecorded)
	if releaseSeq != assertSeq+1 {
		t.Errorf("release.recorded seq %d does not follow credential.asserted seq %d", releaseSeq, assertSeq)
	}
	asserted, err := facts.DecodeCredentialAsserted(assertBody)
	if err != nil {
		t.Fatalf("decode credential.asserted: %v", err)
	}
	if asserted.CredentialID != e.world.credentialID || asserted.PersonID != e.world.personID ||
		asserted.Nonce != approved.Action.Nonce || asserted.Purpose != facts.PurposeRelease ||
		asserted.Action != e.decisionID || asserted.SignCount <= 0 {
		t.Errorf("credential.asserted = %+v", asserted)
	}
	var currentCount int64
	if err := e.adminPool.QueryRow(e.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e.world.credentialID).Scan(&currentCount); err != nil {
		t.Fatal(err)
	}
	if asserted.SignCount != currentCount {
		t.Errorf("asserted sign_count = %d, projected = %d", asserted.SignCount, currentCount)
	}
	rec, err := facts.DecodeReleaseRecorded(releaseBody)
	if err != nil {
		t.Fatalf("decode release.recorded: %v", err)
	}
	if rec.Action != engineAction(view.Action) || len(rec.Assertions) != 1 {
		t.Errorf("release.recorded = %+v", rec)
	}
	if _, err := facts.DecodeReleaseAssertion(rec.Assertions[0]); err != nil {
		t.Errorf("release.recorded assertion invalid: %v", err)
	}
	if n := e.countEventsType(facts.TypeReleaseRecorded, e.decisionID); n != 1 {
		t.Errorf("release.recorded events = %d, want 1", n)
	}

	// Same Idempotency-Key + same body replays the current view 200 without
	// events; the same key with a different body is 409 conflict.
	afterApproval := e.countEvents()
	resp, data = e.approveReq(t, cookie, view.ReleaseRequestId, goodBody, map[string]string{"Idempotency-Key": "approve-key-1"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approval replay status = %d body=%s, want 200", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.ReleaseRequestId != approved.ReleaseRequestId || got.Status != apigen.ReleaseRequestStatusReleased {
		t.Errorf("approval replay = %+v", got)
	}
	altBody := s56DigestBody(t, e.world, view.Digest, webauthntest.Mutate{})
	resp, data = e.approveReq(t, cookie, view.ReleaseRequestId, altBody, map[string]string{"Idempotency-Key": "approve-key-1"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("idempotency conflict status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("idempotency conflict problem = %+v", p)
	}
	if got := e.countEvents(); got != afterApproval {
		t.Errorf("idempotent approval requests appended events: %d -> %d", afterApproval, got)
	}

	// Replaying the same approval without a key is refused 409 conflict from
	// nonce reuse without a counter regression.
	resp, data = e.approveReq(t, cookie, view.ReleaseRequestId, goodBody, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("replay status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("replay problem = %+v", p)
	}
	if got := e.countEvents(); got != afterApproval {
		t.Errorf("replay appended events: %d -> %d", afterApproval, got)
	}

	// A counter regression is recorded and refused without changing the
	// counter, inserting a nonce or recording a release.
	t.Run("counter regression", func(t *testing.T) {
		e2 := newS56Env(t, s56Options{})
		v2 := e2.createOpenRelease(t)
		c2 := e2.signIn(e2.world)
		before := e2.countEvents()
		var stored int64
		if err := e2.adminPool.QueryRow(e2.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e2.world.credentialID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if stored != 1 {
			t.Fatalf("stored sign_count = %d after sign-in, want 1", stored)
		}
		regBody := s56DigestBody(t, e2.world, v2.Digest, webauthntest.Mutate{Counter: s56Uint32Ptr(1)})
		resp, data := e2.approveReq(t, c2, v2.ReleaseRequestId, regBody, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("regression status = %d body=%s, want 403", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
			t.Errorf("regression problem = %+v", p)
		}
		if got := e2.countEvents(); got != before+1 {
			t.Errorf("regression appended %d events, want 1", got-before)
		}
		_, regBodyEv := e2.lastEventBody(facts.TypeCredentialCounterRegression)
		reg, err := facts.DecodeCredentialCounterRegression(regBodyEv)
		if err != nil {
			t.Fatalf("decode regression: %v", err)
		}
		if reg.CredentialID != e2.world.credentialID || reg.PersonID != e2.world.personID ||
			reg.Nonce != v2.Action.Nonce || reg.PresentedSignCount != 1 || reg.StoredSignCount != 1 ||
			reg.Purpose != facts.PurposeRelease || reg.Action != e2.decisionID {
			t.Errorf("regression = %+v", reg)
		}
		var afterCounter int64
		if err := e2.adminPool.QueryRow(e2.ctx, `SELECT sign_count FROM public.credentials WHERE org_id='acme' AND credential_id=$1`, e2.world.credentialID).Scan(&afterCounter); err != nil {
			t.Fatal(err)
		}
		if afterCounter != stored {
			t.Errorf("sign_count changed after regression: %d -> %d", stored, afterCounter)
		}
		var nonceUsed bool
		if err := e2.adminPool.QueryRow(e2.ctx, `
			SELECT EXISTS (SELECT 1 FROM public.nonce_uses WHERE org_id='acme' AND credential_id=$1 AND nonce=$2)`,
			e2.world.credentialID, v2.Action.Nonce).Scan(&nonceUsed); err != nil {
			t.Fatal(err)
		}
		if nonceUsed {
			t.Error("nonce inserted after counter regression")
		}
		if n := e2.countEventsType(facts.TypeReleaseRecorded, e2.decisionID); n != 0 {
			t.Errorf("release.recorded after regression = %d, want 0", n)
		}
	})
}

func TestS_56_2_OneReleasePerApprovalAndQuorum(t *testing.T) {
	env := newS56Env(t, s56Options{
		extraPeople: []httpWorldOpts{{GitHubLogin: "bob", GitHubID: 43, CounterStep: 1}},
		mutatePolicy: func(p *engine.Policy) {
			p.Release.Required = 2
		},
	})
	p1 := env.world
	p2 := env.extraWorlds[0]
	view := env.createOpenRelease(t)
	if view.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 0, Satisfied: false}) {
		t.Fatalf("initial quorum = %+v", view.Quorum)
	}
	cookie1 := env.signIn(p1)
	cookie2 := env.signIn(p2)

	// First person approves: quorum pending, status open, and exactly one
	// credential.asserted + one release.recorded in one transaction.
	body1 := s56DigestBody(t, p1, view.Digest, webauthntest.Mutate{})
	resp, data := env.approveReq(t, cookie1, view.ReleaseRequestId, body1, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("p1 approve status = %d body=%s", resp.StatusCode, data)
	}
	after1 := decodeS56Release(t, data)
	if after1.Status != apigen.ReleaseRequestStatusOpen || len(after1.Approvals) != 1 ||
		after1.Approvals[0].PersonId != p1.personID || after1.Approvals[0].CredentialId != p1.credentialID ||
		after1.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("after p1 = %+v", after1)
	}
	if n := env.countEventsType(facts.TypeReleaseRecorded, env.decisionID); n != 1 {
		t.Fatalf("release.recorded events = %d, want 1", n)
	}
	assertSeq, assertBody := env.lastEventBody(facts.TypeCredentialAsserted)
	relSeq, relBody := env.lastEventBody(facts.TypeReleaseRecorded)
	if relSeq != assertSeq+1 {
		t.Errorf("release seq %d not adjacent to asserted seq %d", relSeq, assertSeq)
	}
	asserted, err := facts.DecodeCredentialAsserted(assertBody)
	if err != nil {
		t.Fatal(err)
	}
	if asserted.Purpose != facts.PurposeRelease || asserted.Action != env.decisionID ||
		asserted.Nonce != view.Action.Nonce || asserted.PersonID != p1.personID ||
		asserted.CredentialID != p1.credentialID {
		t.Errorf("asserted = %+v", asserted)
	}
	rec, err := facts.DecodeReleaseRecorded(relBody)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Action != engineAction(view.Action) || len(rec.Assertions) != 1 {
		t.Errorf("release.recorded = %+v", rec)
	}
	// The decision is still recorded once (held) and a combine job was
	// enqueued with a release trigger.
	_, decisionBody := env.lastEventBody(facts.TypeDecisionRecorded)
	decisionRec, err := facts.DecodeDecisionRecorded(decisionBody)
	if err != nil {
		t.Fatal(err)
	}
	if decisionRec.Passes || decisionRec.Outcome != engine.OutcomeHeld {
		t.Errorf("decision.recorded = %+v", decisionRec)
	}
	var combineJobs int
	if err := env.adminPool.QueryRow(env.ctx, `
		SELECT count(*) FROM public.river_job
		WHERE kind='decision.combine' AND args->>'org'=$1 AND args->>'decision_id'=$2 AND args->>'trigger'=$3`,
		"acme", env.decisionID, fmt.Sprintf("release:%d", relSeq)).Scan(&combineJobs); err != nil {
		t.Fatal(err)
	}
	if combineJobs < 1 {
		t.Errorf("release combine jobs = %d, want >= 1", combineJobs)
	}

	// A second key of the same person records but counts once.
	secondKey := addHTTPCredentialForPerson(t, env.ctx, env.appPool, "acme", p1.rpID, p1.origin,
		p1.personID, p1.githubLogin, p1.githubID, httpWorldOpts{CounterStep: 1})
	bodySame := s56DigestBody(t, secondKey, view.Digest, webauthntest.Mutate{})
	resp, data = env.approveReq(t, cookie1, view.ReleaseRequestId, bodySame, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("p1 second key status = %d body=%s", resp.StatusCode, data)
	}
	after2 := decodeS56Release(t, data)
	if after2.Status != apigen.ReleaseRequestStatusOpen || len(after2.Approvals) != 2 ||
		after2.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("after p1 second key = %+v", after2)
	}
	if after2.Approvals[0].CredentialId == after2.Approvals[1].CredentialId {
		t.Errorf("two keys of one person recorded same credential: %+v", after2.Approvals)
	}

	// Second person approves: distinct people meet quorum and the request is
	// released.
	body2 := s56DigestBody(t, p2, view.Digest, webauthntest.Mutate{})
	resp, data = env.approveReq(t, cookie2, view.ReleaseRequestId, body2, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("p2 approve status = %d body=%s", resp.StatusCode, data)
	}
	after3 := decodeS56Release(t, data)
	if after3.Status != apigen.ReleaseRequestStatusReleased || len(after3.Approvals) != 3 ||
		after3.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Fatalf("after p2 = %+v", after3)
	}
	if n := env.countEventsType(facts.TypeReleaseRecorded, env.decisionID); n != 3 {
		t.Errorf("release.recorded events = %d, want 3", n)
	}

	// Two people signing different requests never add up: one short of
	// quorum on each request and the decision is not released. A second
	// request event is seeded directly so both requests are open at once.
	t.Run("different requests never combine", func(t *testing.T) {
		e := newS56Env(t, s56Options{
			extraPeople:  []httpWorldOpts{{GitHubLogin: "bob", GitHubID: 43, CounterStep: 1}},
			mutatePolicy: func(p *engine.Policy) { p.Release.Required = 2 },
		})
		p1, p2 := e.world, e.extraWorlds[0]
		c1, c2 := e.signIn(p1), e.signIn(p2)
		req1 := e.createOpenRelease(t)
		body1 := s56DigestBody(t, p1, req1.Digest, webauthntest.Mutate{})
		resp, data := e.approveReq(t, c1, req1.ReleaseRequestId, body1, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req1 p1 status = %d body=%s", resp.StatusCode, data)
		}
		if got := decodeS56Release(t, data); got.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
			t.Fatalf("req1 quorum = %+v", got.Quorum)
		}
		secondID, err := release.NewReleaseRequestID()
		if err != nil {
			t.Fatal(err)
		}
		secondNonce, err := release.NewNonce()
		if err != nil {
			t.Fatal(err)
		}
		action2 := engineAction(req1.Action)
		action2.Nonce = secondNonce
		action2.Expires = e.clock.Now().Add(time.Hour).Unix()
		tx, err := e.appPool.Begin(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := release.NewWriter(nil).AppendReleaseRequested(e.ctx, tx, "acme", "app",
			facts.ReleaseRequested{ReleaseRequestID: secondID, Action: action2}, e.clock.Now().UTC().Truncate(time.Microsecond)); err != nil {
			_ = tx.Rollback(e.ctx)
			t.Fatalf("seed second release request: %v", err)
		}
		if err := tx.Commit(e.ctx); err != nil {
			t.Fatal(err)
		}
		resp, data = e.getRelease(t, secondID, e.readToken)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET req2 status = %d body=%s", resp.StatusCode, data)
		}
		req2 := decodeS56Release(t, data)
		if req2.Action.Nonce == req1.Action.Nonce {
			t.Fatalf("second request reused nonce: %+v", req2)
		}
		body2 := s56DigestBody(t, p2, req2.Digest, webauthntest.Mutate{})
		resp, data = e.approveReq(t, c2, req2.ReleaseRequestId, body2, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("req2 p2 status = %d body=%s", resp.StatusCode, data)
		}
		if got := decodeS56Release(t, data); got.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
			t.Fatalf("req2 quorum = %+v", got.Quorum)
		}
		resp, data = e.getRelease(t, req1.ReleaseRequestId, e.readToken)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET req1 status = %d body=%s", resp.StatusCode, data)
		}
		v1 := decodeS56Release(t, data)
		if v1.Status != apigen.ReleaseRequestStatusOpen || len(v1.Approvals) != 1 ||
			v1.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
			t.Errorf("req1 view = %+v", v1)
		}
		if n := e.countEventsType(facts.TypeReleaseRecorded, e.decisionID); n != 2 {
			t.Errorf("release.recorded events = %d, want 2", n)
		}
		_, decBody := e.lastEventBody(facts.TypeDecisionRecorded)
		dec, err := facts.DecodeDecisionRecorded(decBody)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Passes {
			t.Error("decision passed from two different release requests")
		}
	})
}

func TestS_56_2_PolicyRefusals(t *testing.T) {
	type attempt struct {
		name       string
		opts       s56Options
		between    func(t *testing.T, e *s56Env, view apigen.ReleaseRequest)
		signWorld  func(t *testing.T, e *s56Env) httpKeyWorld
		mutate     webauthntest.Mutate
		wantStatus int
		wantCode   apigen.ProblemCode
		wantOK     bool
	}
	aaguid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	cases := []attempt{
		{
			name:       "usable_after in the future refused",
			opts:       s56Options{world: httpWorldOpts{UsableAfter: s56BaseTime.Unix() + 100}},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name:   "usable_after at signing time allowed",
			opts:   s56Options{world: httpWorldOpts{UsableAfter: s56BaseTime.Unix()}},
			wantOK: true,
		},
		{
			name:       "synced passkey refused",
			opts:       s56Options{world: httpWorldOpts{BackupEligible: true}},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name: "synced passkey allowed by policy",
			opts: s56Options{
				world: httpWorldOpts{BackupEligible: true},
				mutatePolicy: func(p *engine.Policy) {
					p.Release.AllowSyncedPasskeys = true
				},
			},
			wantOK: true,
		},
		{
			name:       "initiator refused",
			opts:       s56Options{world: httpWorldOpts{GitHubID: 101}},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name: "initiator allowed by policy",
			opts: s56Options{
				world: httpWorldOpts{GitHubID: 101},
				mutatePolicy: func(p *engine.Policy) {
					p.Release.AllowInitiators = true
				},
			},
			wantOK: true,
		},
		{
			name: "not an approver refused",
			opts: s56Options{mutatePolicy: func(p *engine.Policy) {
				p.Release.Approvers = []string{"per_" + strings.Repeat("9", 32)}
				p.Release.Required = 1
			}},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name: "aaguid unlisted refused",
			opts: s56Options{
				world: httpWorldOpts{AAGUID: aaguid},
				mutatePolicy: func(p *engine.Policy) {
					p.Release.AAGUIDs = []string{strings.Repeat("ff", 16)}
				},
			},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name: "aaguid listed allowed",
			opts: s56Options{
				world: httpWorldOpts{AAGUID: aaguid},
				mutatePolicy: func(p *engine.Policy) {
					p.Release.AAGUIDs = []string{hex.EncodeToString(aaguid[:])}
				},
			},
			wantOK: true,
		},
		{
			name:       "signed before complete refused",
			opts:       s56Options{decision: httpDecisionOpts{VerdictAt: s56BaseTime.Unix() + 100}},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name: "initiators incomplete refused",
			opts: s56Options{decision: httpDecisionOpts{
				Initiators: []int64{101}, InitiatorsComplete: false,
			}},
			wantStatus: http.StatusForbidden, wantCode: apigen.ProblemCodeForbidden,
		},
		{
			name: "initiators incomplete allowed by policy",
			opts: s56Options{
				decision: httpDecisionOpts{Initiators: []int64{101}, InitiatorsComplete: false},
				mutatePolicy: func(p *engine.Policy) {
					p.Release.AllowInitiators = true
				},
			},
			wantOK: true,
		},
		{
			name:       "expired request refused",
			opts:       s56Options{ttl: 60},
			between:    func(t *testing.T, e *s56Env, _ apigen.ReleaseRequest) { e.clock.Advance(61 * time.Second) },
			wantStatus: http.StatusConflict, wantCode: apigen.ProblemCodeInvalidState,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newS56Env(t, tc.opts)
			view := e.createOpenRelease(t)
			if tc.between != nil {
				tc.between(t, e, view)
			}
			signWorld := e.world
			if tc.signWorld != nil {
				signWorld = tc.signWorld(t, e)
			}
			cookie := e.signIn(e.world)
			body := s56DigestBody(t, signWorld, view.Digest, tc.mutate)
			before := e.countEvents()
			resp, data := e.approveReq(t, cookie, view.ReleaseRequestId, body, nil)
			if tc.wantOK {
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d body=%s, want 200", resp.StatusCode, data)
				}
				got := decodeS56Release(t, data)
				if got.Status != apigen.ReleaseRequestStatusReleased || len(got.Approvals) != 1 || !got.Quorum.Satisfied {
					t.Errorf("allowed approval view = %+v", got)
				}
				if n := e.countEventsType(facts.TypeReleaseRecorded, e.decisionID); n != 1 {
					t.Errorf("release.recorded = %d, want 1", n)
				}
				_, assertBody := e.lastEventBody(facts.TypeCredentialAsserted)
				asserted, err := facts.DecodeCredentialAsserted(assertBody)
				if err != nil || asserted.Purpose != facts.PurposeRelease || asserted.Action != e.decisionID {
					t.Errorf("allowed credential.asserted = %+v, err %v", asserted, err)
				}
				return
			}
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d body=%s, want %d", resp.StatusCode, data, tc.wantStatus)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != tc.wantCode {
				t.Errorf("problem = %+v, want %s", p, tc.wantCode)
			}
			if got := e.countEvents(); got != before {
				t.Errorf("refusal appended events: %d -> %d", before, got)
			}
			if n := e.countEventsType(facts.TypeReleaseRecorded, e.decisionID); n != 0 {
				t.Errorf("release.recorded after refusal = %d, want 0", n)
			}
		})
	}

	// A revoked credential is refused 403 with no events.
	t.Run("revoked credential refused", func(t *testing.T) {
		e := newS56Env(t, s56Options{})
		view := e.createOpenRelease(t)
		second := addHTTPCredentialForPerson(t, e.ctx, e.appPool, "acme", e.world.rpID, e.world.origin,
			e.world.personID, e.world.githubLogin, e.world.githubID, httpWorldOpts{CounterStep: 1})
		revokeHTTPCredential(t, e.ctx, e.appPool, "acme", second.credentialID)
		cookie := e.signIn(e.world)
		body := s56DigestBody(t, second, view.Digest, webauthntest.Mutate{})
		before := e.countEvents()
		resp, data := e.approveReq(t, cookie, view.ReleaseRequestId, body, nil)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("revoked status = %d body=%s, want 403", resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
			t.Errorf("revoked problem = %+v", p)
		}
		if got := e.countEvents(); got != before {
			t.Errorf("revoked refusal appended events: %d -> %d", before, got)
		}
	})

}

func TestS_56_2_ExpiredApprovalDoesNotPoisonDecision(t *testing.T) {
	env := newS56Env(t, s56Options{
		ttl:         60,
		extraPeople: []httpWorldOpts{{GitHubLogin: "bob", GitHubID: 43, CounterStep: 1}},
		mutatePolicy: func(p *engine.Policy) {
			p.Release.Required = 2
		},
	})
	p1, p2 := env.world, env.extraWorlds[0]
	c1, c2 := env.signIn(p1), env.signIn(p2)

	// Request 1 gets one pre-expiry approval (quorum 1/2), then expires.
	old := env.createOpenRelease(t)
	resp, data := env.approveReq(t, c1, old.ReleaseRequestId, s56DigestBody(t, p1, old.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-expiry approval status = %d body=%s", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.Status != apigen.ReleaseRequestStatusOpen ||
		got.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Fatalf("pre-expiry approval view = %+v", got)
	}
	env.clock.Advance(61 * time.Second)
	resp, data = env.getRelease(t, old.ReleaseRequestId, env.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET expired request status = %d body=%s", resp.StatusCode, data)
	}
	expired := decodeS56Release(t, data)
	if expired.Status != apigen.ReleaseRequestStatusExpired || len(expired.Approvals) != 1 ||
		expired.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Errorf("expired request view = %+v", expired)
	}

	// The expired approval does not poison a fresh create: new id, nonce and
	// expiry.
	resp, data = env.createRelease(t, map[string]string{"Authorization": "Bearer " + env.proposeToken})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("fresh create status = %d body=%s, want 201", resp.StatusCode, data)
	}
	fresh := decodeS56Release(t, data)
	if fresh.ReleaseRequestId == old.ReleaseRequestId || fresh.Action.Nonce == old.Action.Nonce ||
		!fresh.ExpiresAt.Equal(env.clock.Now().Add(60*time.Second)) ||
		fresh.Status != apigen.ReleaseRequestStatusOpen ||
		fresh.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 0, Satisfied: false}) {
		t.Errorf("fresh request = %+v, old = %+v", fresh, old)
	}

	// A different person signs the fresh request: one signature, not the
	// expired request's person added in.
	resp, data = env.approveReq(t, c2, fresh.ReleaseRequestId, s56DigestBody(t, p2, fresh.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh p2 approval status = %d body=%s", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.Status != apigen.ReleaseRequestStatusOpen || len(got.Approvals) != 1 ||
		got.Approvals[0].PersonId != p2.personID ||
		got.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 1, Satisfied: false}) {
		t.Errorf("fresh request after p2 = %+v, want quorum 1/2 without old approval", got)
	}

	// Fresh quorum on the new request releases normally.
	resp, data = env.approveReq(t, c1, fresh.ReleaseRequestId, s56DigestBody(t, p1, fresh.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fresh p1 approval status = %d body=%s", resp.StatusCode, data)
	}
	released := decodeS56Release(t, data)
	if released.Status != apigen.ReleaseRequestStatusReleased || len(released.Approvals) != 2 ||
		released.Quorum != (apigen.QuorumState{RequiredPeople: 2, ApprovedPeople: 2, Satisfied: true}) {
		t.Errorf("fresh request after quorum = %+v", released)
	}
}
