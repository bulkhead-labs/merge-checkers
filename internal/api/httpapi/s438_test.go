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
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS438_HTTPSessionAndOriginOnly(t *testing.T) {
	e := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{
			{Roles: []string{"admin"}, GitHubLogin: "bob", UsableAfter: s58BaseTime.Add(time.Hour).Unix()},
			{Roles: []string{"member"}, GitHubLogin: "carol", GitHubID: 44},
		},
		policy: func(e *s58HEnv) engine.Policy {
			return s58PolicyWith([]string{e.admin.personID, e.extras[0].personID}, 1, nil)
		},
	})
	alice, otherSession, bob, carol := e.signIn(e.admin), e.signIn(e.admin), e.signIn(e.extras[0]), e.signIn(e.extras[1])
	create := func(action map[string]any) apigen.Proposal {
		t.Helper()
		resp, data := e.createProposal(t, action, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create = %d %s", resp.StatusCode, data)
		}
		return decodeS58Proposal(t, data)
	}
	call := func(id, step string, body []byte, cookie []*http.Cookie, headers map[string]string) (*http.Response, []byte) {
		t.Helper()
		h := map[string]string{"Origin": httpOrigin, "Content-Type": "application/json"}
		for k, v := range headers {
			if v == "" {
				delete(h, k)
				continue
			}
			h[k] = v
		}
		return doReq(t, e.ctx, e.baseURL, reqOpts{
			method: http.MethodPost, path: "/v1/proposals/" + id + "/reject/" + step, body: body, headers: h, cookies: cookie, host: httpRPID,
		})
	}
	change := create(map[string]any{"type": "key.enroll", "person_id": e.admin.personID})
	own := create(map[string]any{"type": "key.revoke", "credential_id": e.admin.credentialID})
	resp, data := call(change.ProposalId, "begin", nil, alice, nil)
	var begun apigen.RejectBeginResponse
	if err := json.Unmarshal(data, &begun); err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("begin = %d %s, Cache-Control %q", resp.StatusCode, data, resp.Header.Get("Cache-Control"))
	}
	finish := s58AssertionBody(t, e.admin, begun.Options.Challenge, webauthntest.Mutate{})
	before := e.countEvents()

	refused := func(label, id, step string, body []byte, cookie []*http.Cookie, headers map[string]string, status int, code apigen.ProblemCode, detail string) {
		t.Helper()
		resp, data := call(id, step, body, cookie, headers)
		p := decodeProblemBody(t, resp, data)
		if resp.StatusCode != status || p.Code != code {
			t.Errorf("%s = %d %s, want %d %s", label, resp.StatusCode, data, status, code)
		}
		if detail != "" && (p.Detail == nil || !strings.Contains(*p.Detail, detail)) {
			t.Errorf("%s = %s, want detail %q", label, data, detail)
		}
	}
	for step, body := range map[string][]byte{"begin": nil, "finish": finish} {
		for _, tc := range []struct {
			label   string
			cookie  []*http.Cookie
			headers map[string]string
			status  int
			code    apigen.ProblemCode
		}{
			{"no session", nil, nil, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated},
			{"read token", nil, map[string]string{"Authorization": "Bearer " + e.readToken}, http.StatusForbidden, apigen.ProblemCodeInsufficientScope},
			{"propose token", nil, map[string]string{"Authorization": "Bearer " + e.proposeToken}, http.StatusForbidden, apigen.ProblemCodeInsufficientScope},
			{"session and token", alice, map[string]string{"Authorization": "Bearer " + e.proposeToken}, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
			{"no Origin", alice, map[string]string{"Origin": ""}, http.StatusForbidden, apigen.ProblemCodeForbidden},
			{"wrong Origin", alice, map[string]string{"Origin": "https://evil.example.com"}, http.StatusForbidden, apigen.ProblemCodeForbidden},
			{"cross-site", alice, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden, apigen.ProblemCodeForbidden},
			{"a long Idempotency-Key", alice, map[string]string{"Idempotency-Key": strings.Repeat("k", 300)}, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		} {
			refused(step+" with "+tc.label, change.ProposalId, step, body, tc.cookie, tc.headers, tc.status, tc.code, "")
		}
		refused(step+" of a malformed id", "prp_x", step, body, alice, nil, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "")
		refused(step+" by a member", change.ProposalId, step, body, carol, nil, http.StatusForbidden, apigen.ProblemCodeForbidden, "")
	}
	refused("begin of an unknown change", "prp_"+strings.Repeat("0", 32), "begin", nil, alice, nil, http.StatusNotFound, apigen.ProblemCodeNotFound, "")
	refused("begin with a waiting key", change.ProposalId, "begin", nil, bob, nil, http.StatusConflict, apigen.ProblemCodeInvalidState,
		"Every key you could reject with was still waiting before it could be used. My keys shows until when.")
	refused("begin of the own key's revocation", own.ProposalId, "begin", nil, alice, nil, http.StatusForbidden, apigen.ProblemCodeForbidden,
		"This change removes your own key or your place on the admin list, and nobody can reject that for themselves.")
	refused("finish in another session", change.ProposalId, "finish", finish, otherSession, nil, http.StatusConflict, apigen.ProblemCodeInvalidState,
		"The gate had no open reject of this change from this sign-in. It may have run out, been used or replaced, or the gate may have restarted. Start again.")

	// Finish takes the assertion alone: no caller may say what was signed.
	withAction := append([]byte(`{"action":{"action":"proposal.reject"},`), finish[1:]...)
	for label, body := range map[string][]byte{"an action": withAction, "no body": nil, "no assertion": []byte(`{}`)} {
		refused("finish with "+label, change.ProposalId, "finish", body, alice, nil, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "")
	}
	if got := e.countEvents(); got != before {
		t.Errorf("refused calls wrote %d events", got-before)
	}

	// None of them used up the begun reject.
	resp, data = call(change.ProposalId, "finish", finish, alice, map[string]string{"Idempotency-Key": "once"})
	if got := decodeS58Proposal(t, data); resp.StatusCode != http.StatusOK || got.Status != apigen.ProposalStatusRejected ||
		got.Rejection == nil || got.Rejection.PersonId != e.admin.personID {
		t.Fatalf("finish = %d %s, want the rejected change", resp.StatusCode, data)
	}
	if got := e.countEvents(); got != before+2 || e.countType(facts.TypeProposalRejected) != 1 {
		t.Errorf("new events = %d, want the signature and the reject", got-before)
	}
	refused("the same finish again", change.ProposalId, "finish", finish, alice, nil, http.StatusConflict, apigen.ProblemCodeInvalidState, "does not allow")
}
