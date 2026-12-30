package httpapi_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func (e *s58HEnv) addKey(t *testing.T, step string, body []byte, cookie []*http.Cookie, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	h := map[string]string{"Origin": httpOrigin}
	if body != nil {
		h["Content-Type"] = "application/json"
	}
	for k, v := range headers {
		if v == "" {
			delete(h, k)
			continue
		}
		h[k] = v
	}
	return doReq(t, e.ctx, e.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/add/" + step,
		body: body, headers: h, cookies: cookie, host: httpRPID,
	})
}

// addKeyOK runs one step and decodes its answer.
func addKeyOK[T any](t *testing.T, e *s58HEnv, step string, body []byte, cookie []*http.Cookie, status int) T {
	t.Helper()
	resp, data := e.addKey(t, step, body, cookie, nil)
	if resp.StatusCode != status {
		t.Fatalf("%s status=%d body=%s, want %d", step, resp.StatusCode, data, status)
	}
	if ct, cc := resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"); ct != "application/json" || cc != "no-store" {
		t.Errorf("%s Content-Type=%q Cache-Control=%q", step, ct, cc)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func s359HOpen(t *testing.T, e *s58HEnv, cookie []*http.Cookie) apigen.AddKeyConfirmResponse {
	t.Helper()
	begin := addKeyOK[apigen.AddKeyBeginResponse](t, e, "begin", nil, cookie, http.StatusOK)
	if begin.Confirm == nil {
		t.Fatalf("begin = %+v, want a confirmation", begin)
	}
	return addKeyOK[apigen.AddKeyConfirmResponse](t, e, "confirm",
		s58AssertionBody(t, e.admin, begin.Confirm.Options.Challenge, webauthntest.Mutate{}), cookie, http.StatusOK)
}

func s359HFinishBody(t *testing.T, window apigen.AddKeyConfirmResponse, opts webauthntest.Options) (credentialID string, body []byte) {
	t.Helper()
	opts.UV, opts.UP, opts.CounterStep = true, true, 1
	auth, err := webauthntest.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(window.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(httpRPID, httpOrigin, challenge, []byte("user-handle"))
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	body, err = json.Marshal(map[string]any{"attestation": map[string]any{
		"credential_id":      b64(reg.CredentialID),
		"client_data_json":   b64(reg.ClientDataJSON),
		"attestation_object": b64(reg.AttestationObject),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return b64(reg.CredentialID), body
}

func TestS_359_1_HTTP(t *testing.T) {
	e := newS58H(t, s58HOptions{})
	cookie := e.signIn(e.admin)
	window := s359HOpen(t, e, cookie)
	if approved := e.countType("proposal.approved"); approved != 1 {
		t.Errorf("approvals = %d, want the one signature", approved)
	}

	// Malformed calls are refused and leave the window open.
	id, body := s359HFinishBody(t, window, webauthntest.Options{})
	for _, bad := range []string{``, `{}`, `{"attestation":{}}`, `{"attestation":null}`, string(body[:len(body)-1]) + `,"person_id":"per_x"}`} {
		resp, data := e.addKey(t, "finish", []byte(bad), cookie, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("finish %q status=%d body=%s, want 400", bad, resp.StatusCode, data)
		}
	}
	for _, step := range []string{"begin", "confirm", "finish"} {
		resp, data := e.addKey(t, step, body, cookie, map[string]string{"Idempotency-Key": strings.Repeat("k", 129)})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s with a long idempotency key status=%d body=%s, want 400", step, resp.StatusCode, data)
		}
	}
	// A refused kind of key says why.
	_, synced := s359HFinishBody(t, window, webauthntest.Options{BackupEligible: true})
	resp, data := e.addKey(t, "finish", synced, cookie, nil)
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden || p.Detail == nil || !strings.Contains(*p.Detail, "synced passkey") {
		t.Errorf("synced passkey problem = %s", data)
	}

	added := addKeyOK[apigen.EnrollRegisterResponse](t, e, "finish", body, cookie, http.StatusCreated)
	if want := e.clock.Now().Unix() + engine.DefaultEnrollmentDelaySeconds; added.Credential.CredentialId != id ||
		added.Credential.UsableAfter.Unix() != want || added.Person.PersonId != e.admin.personID {
		t.Errorf("finish = %+v, want key %s usable at %d", added, id, want)
	}
	resp, data = e.addKey(t, "finish", body, cookie, nil)
	if p := decodeProblemBody(t, resp, data); resp.StatusCode != http.StatusConflict || p.Code != apigen.ProblemCodeInvalidState ||
		p.Detail == nil || !strings.Contains(*p.Detail, "Start again") {
		t.Errorf("finish again = %d %s, want 409 start again", resp.StatusCode, data)
	}
	resp, data = doReq(t, e.ctx, e.baseURL, reqOpts{method: http.MethodGet, path: "/v1/keys", cookies: cookie})
	var list apigen.KeyList
	if err := json.Unmarshal(data, &list); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("listKeys = %d %s", resp.StatusCode, data)
	}
	if !slices.ContainsFunc(list.Items, func(k apigen.CredentialSummary) bool { return k.CredentialId == id }) {
		t.Errorf("listKeys = %s, want the new key", data)
	}
}

func TestS_359_7_HTTPWaitingKeyAndKeyModel(t *testing.T) {
	e := newS58H(t, s58HOptions{extra: []httpWorldOpts{{
		Roles: []string{"member"}, GitHubLogin: "carol", GitHubID: 43, UsableAfter: s58BaseTime.Add(time.Hour).Unix(),
	}}, policy: func(e *s58HEnv) engine.Policy {
		p := checks.M1Policy([]string{e.admin.personID}, []string{"acme/app"})
		// The admin's own model is listed, so that they can approve.
		p.Release.AAGUIDs = []string{strings.Repeat("0", 32)}
		return p
	}})
	resp, data := e.addKey(t, "begin", nil, e.signIn(e.extras[0]), nil)
	if p := decodeProblemBody(t, resp, data); resp.StatusCode != http.StatusConflict || p.Code != apigen.ProblemCodeInvalidState ||
		p.Detail == nil || !strings.Contains(*p.Detail, "still waiting") {
		t.Errorf("begin with a waiting key = %d %s, want 409 still waiting", resp.StatusCode, data)
	}
	cookie := e.signIn(e.admin)
	_, body := s359HFinishBody(t, s359HOpen(t, e, cookie), webauthntest.Options{AAGUID: [16]byte{1}})
	resp, data = e.addKey(t, "finish", body, cookie, nil)
	if p := decodeProblemBody(t, resp, data); resp.StatusCode != http.StatusForbidden || p.Detail == nil || !strings.Contains(*p.Detail, "this kind of key") {
		t.Errorf("unlisted key model = %d %s, want 403 with the reason", resp.StatusCode, data)
	}
}

func TestS_359_5_HTTPCredentialsAndOrigin(t *testing.T) {
	e := newS58H(t, s58HOptions{})
	cookie := e.signIn(e.admin)
	window := s359HOpen(t, e, cookie)
	_, finish := s359HFinishBody(t, window, webauthntest.Options{})
	confirm := s58AssertionBody(t, e.admin, window.Options.Challenge, webauthntest.Mutate{})
	before := e.countEvents()
	for step, body := range map[string][]byte{"begin": nil, "confirm": confirm, "finish": finish} {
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
		} {
			resp, data := e.addKey(t, step, body, tc.cookie, tc.headers)
			if p := decodeProblemBody(t, resp, data); resp.StatusCode != tc.status || p.Code != tc.code {
				t.Errorf("%s with %s = %d %s, want %d %s", step, tc.label, resp.StatusCode, data, tc.status, tc.code)
			}
		}
	}
	if got := e.countEvents(); got != before {
		t.Errorf("refused calls wrote %d events", got-before)
	}
	// Another browser of the same person has no window; this one still does.
	resp, data := e.addKey(t, "finish", finish, e.signIn(e.admin), nil)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("finish in another browser = %d %s, want 409", resp.StatusCode, data)
	}
	addKeyOK[apigen.EnrollRegisterResponse](t, e, "finish", finish, cookie, http.StatusCreated)
}
