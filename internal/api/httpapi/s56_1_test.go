package httpapi_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/release"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func engineAction(a apigen.ReleaseAction) engine.ReleaseAction {
	return engine.ReleaseAction{
		Action: string(a.Action), Org: a.Org, Repo: a.Repo, PR: a.Pr, Head: a.Head,
		Base: a.Base, Decision: a.Decision, PolicyHash: a.PolicyHash, Nonce: a.Nonce, Expires: a.Expires,
		BaseRef: "main",
	}
}

func TestS_56_1_CreateGetReleaseRequest(t *testing.T) {
	e := newS56Env(t, s56Options{})
	proposeAuth := map[string]string{"Authorization": "Bearer " + e.proposeToken}
	readAuth := map[string]string{"Authorization": "Bearer " + e.readToken}

	resp, data := e.createRelease(t, proposeAuth)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create release status = %d body=%s, want 201", resp.StatusCode, data)
	}
	view := decodeS56Release(t, data)
	if !strings.HasPrefix(view.ReleaseRequestId, "rrq_") || len(view.ReleaseRequestId) != 36 {
		t.Errorf("release_request_id = %q", view.ReleaseRequestId)
	}
	wantAction := engine.ReleaseAction{
		Action: "release", Org: "acme", Repo: "app", PR: 1,
		Head:     "0000000000000000000000000000000000000001",
		Base:     strings.Repeat("b", 40),
		Decision: e.decisionID, PolicyHash: e.policyHash,
		Nonce: view.Action.Nonce, Expires: e.clock.Now().Unix() + 3600,
		BaseRef: "main",
	}
	if raw, err := facts.DecodeCanonicalBase64URL(wantAction.Nonce, 32, 32); err != nil || len(raw) != 32 {
		t.Errorf("nonce %q is not canonical 32-byte base64url: %v", wantAction.Nonce, err)
	}
	gotAction := engineAction(view.Action)
	if gotAction != wantAction {
		t.Errorf("action = %+v, want %+v", gotAction, wantAction)
	}
	sum, err := wantAction.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); view.Digest != want {
		t.Errorf("digest = %q, want %q", view.Digest, want)
	}
	if view.Display != release.Display(wantAction) {
		t.Errorf("display = %q, want %q", view.Display, release.Display(wantAction))
	}
	if view.ApproveUrl != "/release-requests/"+view.ReleaseRequestId {
		t.Errorf("approve_url = %q", view.ApproveUrl)
	}
	if !view.CreatedAt.Equal(e.clock.Now().UTC()) || !view.ExpiresAt.Equal(time.Unix(wantAction.Expires, 0).UTC()) {
		t.Errorf("created_at=%v expires_at=%v, want %v and %v", view.CreatedAt, view.ExpiresAt, e.clock.Now().UTC(), time.Unix(wantAction.Expires, 0).UTC())
	}
	if view.Status != apigen.ReleaseRequestStatusOpen {
		t.Errorf("status = %q, want open", view.Status)
	}
	if view.Approvals == nil || len(view.Approvals) != 0 {
		t.Errorf("approvals = %+v, want empty array", view.Approvals)
	}
	if view.Quorum != (apigen.QuorumState{RequiredPeople: 1, ApprovedPeople: 0, Satisfied: false}) {
		t.Errorf("quorum = %+v", view.Quorum)
	}

	// GET with a read token returns the same request.
	resp, data = e.getRelease(t, view.ReleaseRequestId, e.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get release status = %d body=%s", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.ReleaseRequestId != view.ReleaseRequestId || got.Action != view.Action ||
		got.Digest != view.Digest || got.Status != apigen.ReleaseRequestStatusOpen {
		t.Errorf("GET release = %+v, want %+v", got, view)
	}

	// Duplicate create returns the open request 200 with no new event.
	beforeEvents := e.countEvents()
	resp, data = e.createRelease(t, proposeAuth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("duplicate create status = %d body=%s, want 200", resp.StatusCode, data)
	}
	dup := decodeS56Release(t, data)
	if dup.ReleaseRequestId != view.ReleaseRequestId || dup.Action != view.Action || dup.ExpiresAt != view.ExpiresAt {
		t.Errorf("duplicate create = %+v, want same request %+v", dup, view)
	}
	if got := e.countEvents(); got != beforeEvents {
		t.Errorf("duplicate create appended events: %d -> %d", beforeEvents, got)
	}
	if n := e.countEventsType(facts.TypeReleaseRequested, view.ReleaseRequestId); n != 1 {
		t.Errorf("release.requested events = %d, want 1", n)
	}

	// Idempotency-Key: replay same body returns the same resource without new
	// events; a different body with the same key is 409 conflict.
	beforeEvents = e.countEvents()
	resp, data = e.createRelease(t, map[string]string{
		"Authorization": "Bearer " + e.proposeToken, "Idempotency-Key": "create-key-1",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent duplicate status = %d body=%s", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.ReleaseRequestId != view.ReleaseRequestId {
		t.Errorf("idempotent duplicate id = %q, want %q", got.ReleaseRequestId, view.ReleaseRequestId)
	}
	resp, data = e.createRelease(t, map[string]string{
		"Authorization": "Bearer " + e.proposeToken, "Idempotency-Key": "create-key-1",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("idempotent replay status = %d body=%s", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.ReleaseRequestId != view.ReleaseRequestId {
		t.Errorf("idempotent replay id = %q", got.ReleaseRequestId)
	}
	if got := e.countEvents(); got != beforeEvents {
		t.Errorf("idempotent replay appended events: %d -> %d", beforeEvents, got)
	}
	otherBody, _ := json.Marshal(apigen.CreateReleaseRequestJSONBody{DecisionId: strings.Repeat("0", 64)})
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests", body: otherBody,
		headers: map[string]string{
			"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken,
			"Idempotency-Key": "create-key-1",
		},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("idempotency conflict status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("idempotency conflict problem = %+v", p)
	}

	// Authorization: read token cannot create, bearer cannot approve.
	resp, data = e.createRelease(t, readAuth)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read token create status = %d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("read token create problem = %+v", p)
	}
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests/" + view.ReleaseRequestId + "/approve",
		body: []byte(`{"assertion":{}}`),
		headers: map[string]string{
			"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken,
		},
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("bearer approve status = %d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
		t.Errorf("bearer approve problem = %+v", p)
	}

	// Bad bodies, decision ids and Idempotency-Keys are 400 invalid_parameter.
	for _, tc := range []struct {
		name string
		body string
		hdr  map[string]string
	}{
		{"missing content type", `{"decision_id":"` + e.decisionID + `"}`, map[string]string{}},
		{"wrong content type", `{"decision_id":"` + e.decisionID + `"}`, map[string]string{"Content-Type": "text/plain"}},
		{"malformed json", `{`, map[string]string{"Content-Type": "application/json"}},
		{"extra field", `{"decision_id":"` + e.decisionID + `","x":1}`, map[string]string{"Content-Type": "application/json"}},
		{"short decision id", `{"decision_id":"abc"}`, map[string]string{"Content-Type": "application/json"}},
		{"uppercase decision id", `{"decision_id":"` + strings.Repeat("A", 64) + `"}`, map[string]string{"Content-Type": "application/json"}},
		{"empty idempotency key", `{"decision_id":"` + e.decisionID + `"}`, map[string]string{"Content-Type": "application/json", "Idempotency-Key": ""}},
		{"long idempotency key", `{"decision_id":"` + e.decisionID + `"}`, map[string]string{"Content-Type": "application/json", "Idempotency-Key": strings.Repeat("k", 129)}},
	} {
		t.Run("bad create "+tc.name, func(t *testing.T) {
			h := map[string]string{"Authorization": "Bearer " + e.proposeToken}
			for k, v := range tc.hdr {
				h[k] = v
			}
			resp, data := doReq(t, e.ctx, e.baseURL, reqOpts{
				method: http.MethodPost, path: "/v1/release-requests", body: []byte(tc.body), headers: h,
			})
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
				t.Errorf("problem = %+v", p)
			}
		})
	}

	// Unknown and other-org decisions are 404 not_found.
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests",
		body:    []byte(`{"decision_id":"` + strings.Repeat("0", 64) + `"}`),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown decision status = %d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("unknown decision problem = %+v", p)
	}
	otherID := seedHTTPDecision(t, e.ctx, e.appPool, e.signerPool, httpDecisionOpts{
		Org: "other", Repo: "app", PR: 9, Policy: e.policy, PolicyHash: e.policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny, Recorded: true,
	})
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests",
		body:    []byte(`{"decision_id":"` + otherID + `"}`),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other-org decision status = %d body=%s, want 404", resp.StatusCode, data)
	}

	// A deciding decision, an approved (already passing) decision and a stale
	// decision are 409 invalid_state.
	decidingID := seedHTTPDecision(t, e.ctx, e.appPool, e.signerPool, httpDecisionOpts{
		Org: "acme", Repo: "app", PR: 2, Policy: e.policy, PolicyHash: e.policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny, Recorded: false,
	})
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests",
		body:    []byte(`{"decision_id":"` + decidingID + `"}`),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("deciding decision status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("deciding decision problem = %+v", p)
	}
	approvedID := seedHTTPDecision(t, e.ctx, e.appPool, e.signerPool, httpDecisionOpts{
		Org: "acme", Repo: "app", PR: 3, Policy: e.policy, PolicyHash: e.policyHash,
		Outcome: engine.OutcomeApproved, VerdictKind: engine.VerdictPass, Recorded: true,
	})
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests",
		body:    []byte(`{"decision_id":"` + approvedID + `"}`),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("approved decision status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("approved decision problem = %+v", p)
	}
	staleID := seedHTTPDecision(t, e.ctx, e.appPool, e.signerPool, httpDecisionOpts{
		Org: "acme", Repo: "app", PR: 4, Policy: e.policy, PolicyHash: e.policyHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny, Recorded: true,
	})
	appendHTTPApp(t, e.ctx, e.appPool, "acme", events.Draft{
		Type:    facts.TypePRSnapshot,
		Actor:   "ingest",
		Subject: "app#4",
		Payload: facts.PRSnapshot{
			Repo: "app", PR: 4, Head: strings.Repeat("f", 40), Base: strings.Repeat("b", 40),
			Entries: []facts.SnapshotEntry{{Status: "modified", Path: "docs/readme.md"}},
			Links:   []facts.SnapshotLink{}, Complete: true, Initiators: []int64{101}, InitiatorsComplete: true,
			BaseRef: "main",
		},
	})
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests",
		body:    []byte(`{"decision_id":"` + staleID + `"}`),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + e.proposeToken},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale decision status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("stale decision problem = %+v", p)
	}
}

func TestS_56_1_RequestLifetimeIsPolicyClock(t *testing.T) {
	e := newS56Env(t, s56Options{ttl: 60})
	view := e.createOpenRelease(t)
	wantExpires := e.clock.Now().Add(60 * time.Second)
	if !view.ExpiresAt.Equal(wantExpires) {
		t.Errorf("expires_at = %v, want %v", view.ExpiresAt, wantExpires)
	}
	// Equal to expires is still open; one second later it is expired.
	e.clock.Advance(60 * time.Second)
	resp, data := e.getRelease(t, view.ReleaseRequestId, e.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET at expiry status = %d body=%s", resp.StatusCode, data)
	}
	if got := decodeS56Release(t, data); got.Status != apigen.ReleaseRequestStatusOpen {
		t.Errorf("status at expiry = %q, want open", got.Status)
	}
	e.clock.Advance(time.Second)
	resp, data = e.getRelease(t, view.ReleaseRequestId, e.readToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET expired status = %d body=%s", resp.StatusCode, data)
	}
	expired := decodeS56Release(t, data)
	if expired.Status != apigen.ReleaseRequestStatusExpired {
		t.Errorf("status after expiry = %q, want expired", expired.Status)
	}

	// Approving an expired request is 409 invalid_state and appends nothing.
	cookie := e.signIn(e.world)
	body := s56DigestBody(t, e.world, view.Digest, webauthntest.Mutate{})
	before := e.countEvents()
	resp, data = e.approveReq(t, cookie, view.ReleaseRequestId, body, nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("approve expired status = %d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("approve expired problem = %+v", p)
	}
	if got := e.countEvents(); got != before {
		t.Errorf("approve expired appended events: %d -> %d", before, got)
	}

	// A new create after expiry gets a new request id, nonce and expiry.
	resp, data = e.createRelease(t, map[string]string{"Authorization": "Bearer " + e.proposeToken})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("new create status = %d body=%s, want 201", resp.StatusCode, data)
	}
	fresh := decodeS56Release(t, data)
	if fresh.ReleaseRequestId == view.ReleaseRequestId || fresh.Action.Nonce == view.Action.Nonce ||
		!fresh.ExpiresAt.After(view.ExpiresAt) {
		t.Errorf("fresh request = %+v, old = %+v", fresh, view)
	}
	if want := e.clock.Now().Add(60 * time.Second); !fresh.ExpiresAt.Equal(want) {
		t.Errorf("fresh expires_at = %v, want %v", fresh.ExpiresAt, want)
	}
}
