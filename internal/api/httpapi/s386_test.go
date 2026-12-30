package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

const s386HPath = "/v1/prs/acme/app/1/deny/"

func (e *s56Env) deny(t *testing.T, path string, body []byte, cookie []*http.Cookie, headers map[string]string) (*http.Response, []byte) {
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
		method: http.MethodPost, path: path, body: body, headers: h, cookies: cookie, host: httpRPID,
	})
}

func (e *s56Env) beginDeny(t *testing.T, cookie []*http.Cookie, reason string) apigen.DenyBeginResponse {
	t.Helper()
	body, err := json.Marshal(apigen.DenyBeginRequest{Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	resp, data := e.deny(t, s386HPath+"begin", body, cookie, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("begin = %d %s, Cache-Control %q", resp.StatusCode, data, resp.Header.Get("Cache-Control"))
	}
	var out apigen.DenyBeginResponse
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestS386_2_HTTPSessionAndOriginOnly(t *testing.T) {
	e := newS56Env(t, s56Options{extraPeople: []httpWorldOpts{{
		Roles: []string{"member"}, GitHubLogin: "carol", GitHubID: 43, UsableAfter: s56BaseTime.Add(time.Hour).Unix(),
	}}})
	cookie := e.signIn(e.world)
	carol := e.signIn(e.extraWorlds[0])
	otherSession := e.signIn(e.world)
	begun := e.beginDeny(t, cookie, "It sends the token to the log.")
	finish := s56DigestBody(t, e.world, begun.Options.Challenge, webauthntest.Mutate{})
	begin := []byte(`{"reason":"Not safe."}`)
	before := e.countEvents()

	refused := func(label, path string, body []byte, cookie []*http.Cookie, headers map[string]string, status int, code apigen.ProblemCode, detail string) {
		t.Helper()
		resp, data := e.deny(t, path, body, cookie, headers)
		p := decodeProblemBody(t, resp, data)
		if resp.StatusCode != status || p.Code != code {
			t.Errorf("%s = %d %s, want %d %s", label, resp.StatusCode, data, status, code)
		}
		if detail != "" && (p.Detail == nil || !strings.Contains(*p.Detail, detail)) {
			t.Errorf("%s = %s, want detail %q", label, data, detail)
		}
	}
	for step, body := range map[string][]byte{"begin": begin, "finish": finish} {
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
			{"session and token", cookie, map[string]string{"Authorization": "Bearer " + e.proposeToken}, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
			{"no Origin", cookie, map[string]string{"Origin": ""}, http.StatusForbidden, apigen.ProblemCodeForbidden},
			{"wrong Origin", cookie, map[string]string{"Origin": "https://evil.example.com"}, http.StatusForbidden, apigen.ProblemCodeForbidden},
			{"cross-site", cookie, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden, apigen.ProblemCodeForbidden},
			{"a long Idempotency-Key", cookie, map[string]string{"Idempotency-Key": strings.Repeat("k", 300)}, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
			{"a form body", cookie, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter},
		} {
			refused(step+" with "+tc.label, s386HPath+step, body, tc.cookie, tc.headers, tc.status, tc.code, "")
		}
		refused(step+" for another org", "/v1/prs/other/app/1/deny/"+step, body, cookie, nil, http.StatusNotFound, apigen.ProblemCodeNotFound, "")
	}

	// Finish takes the assertion alone: no caller may say what was signed.
	withAction := append([]byte(`{"action":{"action":"release"},`), finish[1:]...)
	withReason := append([]byte(`{"reason":"Something else.",`), finish[1:]...)
	for label, body := range map[string][]byte{"an action": withAction, "a reason": withReason, "no body": nil, "no assertion": []byte(`{}`)} {
		refused("finish with "+label, s386HPath+"finish", body, cookie, nil, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "")
	}
	for label, body := range map[string]string{
		"no reason": `{}`, "an empty reason": `{"reason":""}`, "a number": `{"reason":1}`, "an action": `{"reason":"x","action":{}}`,
		"a long reason": `{"reason":"` + strings.Repeat("a", 501) + `"}`,
	} {
		refused("begin with "+label, s386HPath+"begin", []byte(body), cookie, nil, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter, "")
	}
	refused("begin with a waiting key", s386HPath+"begin", begin, carol, nil, http.StatusConflict, apigen.ProblemCodeInvalidState, "still waiting")
	refused("finish in another session", s386HPath+"finish", finish, otherSession, nil, http.StatusConflict, apigen.ProblemCodeInvalidState, "Start again")
	if got := e.countEvents(); got != before {
		t.Errorf("refused calls wrote %d events", got-before)
	}

	// None of them used up the begun deny.
	resp, data := e.deny(t, s386HPath+"finish", finish, cookie, map[string]string{"Idempotency-Key": "once"})
	var done apigen.DenyFinishResponse
	if err := json.Unmarshal(data, &done); err != nil || resp.StatusCode != http.StatusOK || done.DenyId != begun.DenyId {
		t.Fatalf("finish = %d %s, want deny %s", resp.StatusCode, data, begun.DenyId)
	}
	if n := e.countEventsType(facts.TypeDenyRecorded, "app#1"); n != 1 || e.countEvents() != before+2 {
		t.Errorf("deny.recorded = %d, new events = %d, want 1 and 2", n, e.countEvents()-before)
	}
	refused("the same finish again", s386HPath+"finish", finish, cookie, map[string]string{"Idempotency-Key": "once"},
		http.StatusConflict, apigen.ProblemCodeInvalidState, "Start again")
}
