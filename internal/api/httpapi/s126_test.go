package httpapi_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func s126HApplyKeyEnroll(t *testing.T, env *s58HEnv, targetPersonID string) apigen.Proposal {
	t.Helper()
	resp, data := env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": targetPersonID}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create key.enroll status=%d body=%s", resp.StatusCode, data)
	}
	pr := decodeS58Proposal(t, data)
	cookie := env.signIn(env.admin)
	resp, data = env.approve(t, cookie, pr.ProposalId, s58AssertionBody(t, env.admin, pr.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Fatalf("approve key.enroll status=%d body=%s", resp.StatusCode, data)
	}
	return decodeS58Proposal(t, data)
}

func s126HInvite(t *testing.T, env *s58HEnv, cookie []*http.Cookie, body []byte, extra map[string]string) (*http.Response, []byte) {
	t.Helper()
	headers := map[string]string{
		"Content-Type": "application/json",
		"Origin":       httpOrigin,
	}
	for k, v := range extra {
		if v == "" {
			delete(headers, k)
			continue
		}
		headers[k] = v
	}
	return doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/invites",
		body: body, headers: headers, cookies: cookie, host: httpRPID,
	})
}

func s126HInviteBody(proposalID string) []byte {
	raw, _ := json.Marshal(map[string]string{"proposal_id": proposalID})
	return raw
}

func s126HInviteToken(t *testing.T, inviteURL string) string {
	t.Helper()
	u, err := url.Parse(inviteURL)
	if err != nil {
		t.Fatalf("parse invite URL: %v", err)
	}
	if u.Scheme != "https" || u.Host != httpRPID || u.Path != "/enroll" || u.RawQuery != "" {
		t.Fatalf("invite URL shape = %q", inviteURL)
	}
	token := strings.TrimPrefix(u.Fragment, "token=")
	if !strings.HasPrefix(u.Fragment, "token=") || utokenInvalid(token) {
		t.Fatalf("invite URL fragment is not token=<43 base64url chars>")
	}
	return token
}

func utokenInvalid(token string) bool {
	if len(token) != 43 {
		return true
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return true
	}
	return false
}

func s126HCountInvitesForProposal(t *testing.T, env *s58HEnv, proposalID string) int {
	t.Helper()
	var n int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.enroll_invites WHERE org_id = 'acme' AND proposal_id = $1`,
		proposalID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestS_126_1_HTTPCreateEnrollInvite(t *testing.T) {
	env := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{
			{Roles: []string{"member"}, GitHubLogin: "carol", GitHubID: 43, CounterStep: 1},
			{Roles: []string{"member"}, GitHubLogin: "dave", GitHubID: 44, CounterStep: 1},
		},
	})
	carol := env.extras[0]
	dave := env.extras[1]
	unlinked := seedExtraHTTPKeyPerson(t, env.ctx, env.appPool, "acme", env.admin.rpID, env.admin.origin,
		httpWorldOpts{Roles: []string{"member"}, CounterStep: 1})
	adminCookie := env.signIn(env.admin)
	carolCookie := env.signIn(carol)
	daveCookie := env.signIn(dave)

	applied := s126HApplyKeyEnroll(t, env, carol.personID)
	beforeEvents := env.countEvents()
	resp, data := s126HInvite(t, env, adminCookie, s126HInviteBody(applied.ProposalId), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("createEnrollInvite status=%d body=%s, want 201", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	var inv apigen.EnrollmentInvite
	if err := json.Unmarshal(data, &inv); err != nil {
		t.Fatalf("decode EnrollmentInvite %s: %v", data, err)
	}
	if !strings.HasPrefix(inv.InviteId, "inv_") || len(inv.InviteId) != 36 {
		t.Errorf("invite_id = %q", inv.InviteId)
	}
	if inv.Person.PersonId != carol.personID || inv.Person.GithubLogin != "carol" {
		t.Errorf("invite person = %+v", inv.Person)
	}
	wantExpiry := env.clock.Now().UTC().Truncate(time.Microsecond).Add(enroll.DefaultInviteTTL)
	if !inv.ExpiresAt.Equal(wantExpiry) {
		t.Errorf("expires_at = %s, want %s", inv.ExpiresAt, wantExpiry)
	}
	token := s126HInviteToken(t, inv.Url)
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("invite creation appended events: %d -> %d", beforeEvents, got)
	}
	sum := sha256.Sum256([]byte(token))
	var storedHash []byte
	var storedProposal, createdBy, login, kind string
	if err := env.adminPool.QueryRow(env.ctx, `
		SELECT token_hash, proposal_id, created_by, approved_github_login, kind
		FROM public.enroll_invites WHERE org_id = 'acme' AND invite_id = $1`, inv.InviteId).
		Scan(&storedHash, &storedProposal, &createdBy, &login, &kind); err != nil {
		t.Fatalf("load invite row: %v", err)
	}
	if !bytes.Equal(storedHash, sum[:]) || kind != "enroll" || storedProposal != applied.ProposalId ||
		createdBy != env.admin.personID || login != "carol" {
		t.Errorf("stored invite = hash match %v kind %q proposal %q by %q login %q",
			bytes.Equal(storedHash, sum[:]), kind, storedProposal, createdBy, login)
	}
	var hits int
	if err := env.adminPool.QueryRow(env.ctx,
		`SELECT count(*) FROM public.events WHERE org_id = 'acme' AND position($1::bytea in body) > 0`,
		[]byte(token)).Scan(&hits); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("token appears in %d event bodies", hits)
	}

	// A proposal-bound invite cannot be redeemed without the sealed browser
	// sign-in proof cookie; without proof it fails closed and appends nothing.
	redeemBody, _ := json.Marshal(map[string]string{"invite_token": token})
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/redeem",
		body: redeemBody, headers: map[string]string{"Content-Type": "application/json"},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("redeem without proof status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("redeem without proof problem = %+v", p)
	}
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("refused redemption appended events: %d -> %d", beforeEvents, got)
	}

	// Repeat is 409 invalid_state and creates no second row or URL.
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody(applied.ProposalId), nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("repeat status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("repeat problem = %+v", p)
	}
	if n := s126HCountInvitesForProposal(t, env, applied.ProposalId); n != 1 {
		t.Errorf("invites for proposal = %d, want 1", n)
	}
	if got := env.countEvents(); got != beforeEvents {
		t.Errorf("repeat appended events: %d -> %d", beforeEvents, got)
	}

	// Target session mints for a fresh proposal; valid Idempotency-Key accepted.
	targetProp := s126HApplyKeyEnroll(t, env, carol.personID)
	resp, data = s126HInvite(t, env, carolCookie, s126HInviteBody(targetProp.ProposalId), map[string]string{"Idempotency-Key": "idem-valid"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("target invite status=%d body=%s", resp.StatusCode, data)
	}
	if strings.Contains(string(data), "carol") == false {
		t.Errorf("target invite body = %s", data)
	}

	// Non-admin non-target caller is 403 forbidden with no row.
	callerProp := s126HApplyKeyEnroll(t, env, carol.personID)
	beforeCaller := env.countEvents()
	resp, data = s126HInvite(t, env, daveCookie, s126HInviteBody(callerProp.ProposalId), nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin caller status=%d body=%s, want 403", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
		t.Errorf("non-admin caller problem = %+v", p)
	}
	if n := s126HCountInvitesForProposal(t, env, callerProp.ProposalId); n != 0 {
		t.Errorf("forbidden caller created %d invites", n)
	}
	if got := env.countEvents(); got != beforeCaller {
		t.Errorf("forbidden caller appended events")
	}

	// Bearer tokens are refused insufficient_scope; no credential is 401.
	validBody := s126HInviteBody(callerProp.ProposalId)
	for label, tok := range map[string]string{"read": env.readToken, "propose": env.proposeToken} {
		resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
			method: http.MethodPost, path: "/v1/enroll/invites", body: validBody,
			headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + tok},
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s bearer status=%d body=%s, want 403", label, resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
			t.Errorf("%s bearer problem = %+v", label, p)
		}
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/enroll/invites", body: validBody,
		headers: map[string]string{"Content-Type": "application/json"},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no credential status=%d body=%s", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no credential problem = %+v", p)
	}

	// Ended session is 401.
	endedToken, _, _ := httpSignIn(t, env.ctx, env.baseURL, env.admin)
	endedCookie := []*http.Cookie{sessionCookieReq(endedToken)}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodDelete, path: "/v1/session", cookies: endedCookie,
		host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("end session status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = s126HInvite(t, env, endedCookie, validBody, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ended session status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("ended session problem = %+v", p)
	}

	// Origin/CSRF refusals change nothing.
	beforeCSRF := env.countEvents()
	for _, tc := range []struct {
		name    string
		headers map[string]string
	}{
		{"missing origin", map[string]string{"Origin": ""}},
		{"wrong origin", map[string]string{"Origin": "https://evil.example.com"}},
		{"multiple origins", map[string]string{"Origin": httpOrigin}},
		{"cross site", map[string]string{"Sec-Fetch-Site": "cross-site"}},
	} {
		t.Run("csrf "+tc.name, func(t *testing.T) {
			body := s126HInviteBody(callerProp.ProposalId)
			if tc.name == "multiple origins" {
				// doReq sets one header; exercise duplicate Origin directly.
				req, err := http.NewRequestWithContext(env.ctx, http.MethodPost, env.baseURL+"/v1/enroll/invites", bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				req.Host = httpRPID
				req.Header.Set("Content-Type", "application/json")
				req.Header.Add("Origin", httpOrigin)
				req.Header.Add("Origin", httpOrigin)
				req.AddCookie(adminCookie[0])
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status = %d, want 403", resp.StatusCode)
				}
				return
			}
			resp, data := s126HInvite(t, env, adminCookie, body, tc.headers)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
				t.Errorf("problem = %+v", p)
			}
		})
	}
	if n := s126HCountInvitesForProposal(t, env, callerProp.ProposalId); n != 0 {
		t.Errorf("CSRF refusals created %d invites", n)
	}
	if got := env.countEvents(); got != beforeCSRF {
		t.Errorf("CSRF refusals appended events: %d -> %d", beforeCSRF, got)
	}

	// Body/header validation.
	beforeBad := env.countEvents()
	badCases := []struct {
		name    string
		body    []byte
		headers map[string]string
	}{
		{"no body", nil, nil},
		{"malformed", []byte("{"), nil},
		{"empty object", []byte(`{}`), nil},
		{"null", []byte(`null`), nil},
		{"extra field", []byte(`{"proposal_id":"` + callerProp.ProposalId + `","x":1}`), nil},
		{"duplicate field", []byte(`{"proposal_id":"` + callerProp.ProposalId + `","proposal_id":"` + callerProp.ProposalId + `"}`), nil},
		{"trailing data", []byte(`{"proposal_id":"` + callerProp.ProposalId + `"}{}`), nil},
		{"wrong type", []byte(`{"proposal_id":1}`), nil},
		{"bad proposal id", []byte(`{"proposal_id":"nope"}`), nil},
		{"wrong content type", s126HInviteBody(callerProp.ProposalId), map[string]string{"Content-Type": "text/plain"}},
		{"empty idempotency key", s126HInviteBody(callerProp.ProposalId), map[string]string{"Idempotency-Key": ""}},
		{"129-byte idempotency key", s126HInviteBody(callerProp.ProposalId), map[string]string{"Idempotency-Key": strings.Repeat("k", 129)}},
		{"oversized body", bytes.Repeat([]byte("a"), 256<<10+1), nil},
	}
	for _, tc := range badCases {
		t.Run("bad "+tc.name, func(t *testing.T) {
			var resp *http.Response
			var data []byte
			if tc.name == "empty idempotency key" {
				resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
					method: http.MethodPost, path: "/v1/enroll/invites", body: tc.body,
					headers: map[string]string{
						"Content-Type": "application/json", "Origin": httpOrigin, "Idempotency-Key": "",
					},
					cookies: adminCookie, host: httpRPID,
				})
			} else {
				resp, data = s126HInvite(t, env, adminCookie, tc.body, tc.headers)
			}
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
				t.Errorf("problem = %+v", p)
			}
		})
	}
	if got := env.countEvents(); got != beforeBad {
		t.Errorf("invalid requests appended events: %d -> %d", beforeBad, got)
	}

	// Missing and other-org proposals are 404 not_found.
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody("prp_"+strings.Repeat("0", 32)), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing proposal status=%d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("missing proposal problem = %+v", p)
	}
	otherPersonID, err := keys.NewPersonID()
	if err != nil {
		t.Fatal(err)
	}
	otherTx, err := env.appPool.Begin(env.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.NewWriter(nil).AddPerson(env.ctx, otherTx, "other", "init", otherPersonID, []string{"admin"}); err != nil {
		t.Fatal(err)
	}
	if err := otherTx.Commit(env.ctx); err != nil {
		t.Fatal(err)
	}
	seedHTTPPolicy(t, env.ctx, env.appPool, "other")
	otherProposeToken := issueToken(t, env.ctx, env.appPool, "other", api.ScopePropose, 30*24*time.Hour)
	otherBody, _ := json.Marshal(map[string]any{"action": map[string]any{"type": "key.enroll", "person_id": otherPersonID}})
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/proposals", body: otherBody,
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + otherProposeToken},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("other org proposal status=%d body=%s", resp.StatusCode, data)
	}
	otherProp := decodeS58Proposal(t, data)
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody(otherProp.ProposalId), nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other-org proposal status=%d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("other-org proposal problem = %+v", p)
	}

	// Pending, wrong action and unlinked target are 409 invalid_state.
	pendingResp, pendingData := env.createProposal(t, map[string]any{"type": "key.enroll", "person_id": carol.personID}, nil)
	if pendingResp.StatusCode != http.StatusCreated {
		t.Fatalf("create pending key.enroll status=%d body=%s", pendingResp.StatusCode, pendingData)
	}
	pending := decodeS58Proposal(t, pendingData)
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody(pending.ProposalId), nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("pending status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("pending problem = %+v", p)
	}
	personAddResp, personAddData := env.createProposal(t, map[string]any{"type": "person.add", "github_login": "erin", "roles": []string{"member"}}, nil)
	if personAddResp.StatusCode != http.StatusCreated {
		t.Fatalf("create person.add status=%d body=%s", personAddResp.StatusCode, personAddData)
	}
	personAdd := decodeS58Proposal(t, personAddData)
	resp, data = env.approve(t, adminCookie, personAdd.ProposalId, s58AssertionBody(t, env.admin, personAdd.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Fatalf("approve person.add status=%d body=%s", resp.StatusCode, data)
	}
	// The applied person.add carries default one-round first_key, so its
	// signed login authorizes one first-key invite.
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody(personAdd.ProposalId), nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("person.add first_key invite status=%d body=%s, want 201", resp.StatusCode, data)
	}
	var firstInv apigen.EnrollmentInvite
	if err := json.Unmarshal(data, &firstInv); err != nil {
		t.Fatal(err)
	}
	if firstInv.Person.GithubLogin != "erin" || firstInv.Person.PersonId == "" {
		t.Errorf("person.add first_key invite person = %+v, want erin", firstInv.Person)
	}
	unlinkedProp := s126HApplyKeyEnroll(t, env, unlinked.personID)
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody(unlinkedProp.ProposalId), nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unlinked target status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("unlinked target problem = %+v", p)
	}
	if n := s126HCountInvitesForProposal(t, env, unlinkedProp.ProposalId); n != 0 {
		t.Errorf("unlinked target created %d invites", n)
	}

	// Tampered proposal is 500 chain_invalid and creates no invite.
	tamperProp := s126HApplyKeyEnroll(t, env, dave.personID)
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.proposals SET action_body = $2 WHERE org_id = 'acme' AND proposal_id = $1`,
		tamperProp.ProposalId, []byte(`{"tampered":true}`)); err != nil {
		t.Fatal(err)
	}
	resp, data = s126HInvite(t, env, adminCookie, s126HInviteBody(tamperProp.ProposalId), nil)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered status=%d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered problem = %+v", p)
	}
	if n := s126HCountInvitesForProposal(t, env, tamperProp.ProposalId); n != 0 {
		t.Errorf("tampered proposal created %d invites", n)
	}
	reports, err := events.Verify(env.ctx, env.adminPool, "acme")
	if err != nil || len(reports) != 1 || !reports[0].OK() {
		t.Errorf("events.Verify = %+v err=%v", reports, err)
	}
}

func TestS_126_2_HTTPRevokeKey(t *testing.T) {
	env := newS58H(t, s58HOptions{
		extra: []httpWorldOpts{
			{Roles: []string{"member"}, GitHubLogin: "dave", GitHubID: 44, CounterStep: 1},
			{Roles: []string{"member"}, GitHubLogin: "erin", GitHubID: 45, CounterStep: 1},
		},
	})
	dave := env.extras[0]
	erin := env.extras[1]
	adminCookie := env.signIn(env.admin)
	daveCookie := env.signIn(dave)
	beforeEvents := env.countEvents()

	resp, data := doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + dave.credentialID + "/revoke",
		cookies: daveCookie, host: httpRPID,
		headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("revokeKey status=%d body=%s, want 201", resp.StatusCode, data)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	var view apigen.Proposal
	if err := json.Unmarshal(data, &view); err != nil {
		t.Fatalf("decode Proposal %s: %v", data, err)
	}
	action := actionJSONMap(t, view.Action)
	if action["action"] != "key.revoke" || action["credential_id"] != dave.credentialID ||
		view.Status != apigen.ProposalStatusPending || view.ApproveUrl != "/proposals/"+view.ProposalId {
		t.Errorf("revokeKey proposal = %+v action=%v", view, action)
	}
	if got := env.countEvents(); got != beforeEvents+1 {
		t.Errorf("revokeKey appended %d events, want 1", got-beforeEvents)
	}
	if env.countType(facts.TypeCredentialRevoked) != 0 {
		t.Error("credential.revoked appended before approval")
	}

	// Repeat returns 200 with the same open proposal and no new event.
	beforeRepeat := env.countEvents()
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + dave.credentialID + "/revoke",
		cookies: adminCookie, host: httpRPID,
		headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("repeat revokeKey status=%d body=%s, want 200", resp.StatusCode, data)
	}
	var dup apigen.Proposal
	if err := json.Unmarshal(data, &dup); err != nil {
		t.Fatal(err)
	}
	if dup.ProposalId != view.ProposalId {
		t.Errorf("repeat proposal = %q, want %q", dup.ProposalId, view.ProposalId)
	}
	if got := env.countEvents(); got != beforeRepeat {
		t.Errorf("repeat revokeKey appended events: %d -> %d", beforeRepeat, got)
	}

	// Idempotency-Key: same key/action replays 200; same key different
	// credential 409 conflict; bad header 400.
	erin2 := addHTTPCredentialForPerson(t, env.ctx, env.appPool, "acme", env.admin.rpID, env.admin.origin, erin.personID, "erin", 45, httpWorldOpts{CounterStep: 1})
	revokeWithKey := func(credentialID, key string) (*http.Response, []byte) {
		return doReq(t, env.ctx, env.baseURL, reqOpts{
			method: http.MethodPost, path: "/v1/keys/" + credentialID + "/revoke",
			cookies: adminCookie, host: httpRPID,
			headers: map[string]string{"Origin": httpOrigin, "Idempotency-Key": key},
		})
	}
	resp, data = revokeWithKey(erin2.credentialID, "idem-revoke")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("keyed revoke status=%d body=%s", resp.StatusCode, data)
	}
	var keyed apigen.Proposal
	if err := json.Unmarshal(data, &keyed); err != nil {
		t.Fatal(err)
	}
	resp, data = revokeWithKey(erin2.credentialID, "idem-revoke")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("keyed replay status=%d body=%s, want 200", resp.StatusCode, data)
	}
	var replay apigen.Proposal
	if err := json.Unmarshal(data, &replay); err != nil {
		t.Fatal(err)
	}
	if replay.ProposalId != keyed.ProposalId {
		t.Errorf("keyed replay proposal = %q, want %q", replay.ProposalId, keyed.ProposalId)
	}
	resp, data = revokeWithKey(erin.credentialID, "idem-revoke")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("idempotency conflict status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeConflict {
		t.Errorf("idempotency conflict problem = %+v", p)
	}
	resp, data = revokeWithKey(erin.credentialID, strings.Repeat("k", 129))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad idempotency key status=%d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("bad idempotency key problem = %+v", p)
	}

	// Missing credential 404, malformed path 400.
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/AQID/revoke", cookies: adminCookie, host: httpRPID,
		headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing credential status=%d body=%s, want 404", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeNotFound {
		t.Errorf("missing credential problem = %+v", p)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + strings.Repeat("A", 1366) + "/revoke",
		cookies: adminCookie, host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed credential status=%d body=%s, want 400", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidParameter {
		t.Errorf("malformed credential problem = %+v", p)
	}

	// Bearer refused, no credential 401, ended session 401.
	for label, tok := range map[string]string{"read": env.readToken, "propose": env.proposeToken} {
		resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
			method: http.MethodPost, path: "/v1/keys/" + erin.credentialID + "/revoke",
			headers: map[string]string{"Authorization": "Bearer " + tok},
		})
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s bearer status=%d body=%s, want 403", label, resp.StatusCode, data)
		}
		if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInsufficientScope {
			t.Errorf("%s bearer problem = %+v", label, p)
		}
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + erin.credentialID + "/revoke",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no credential status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("no credential problem = %+v", p)
	}
	endedToken, _, _ := httpSignIn(t, env.ctx, env.baseURL, env.admin)
	endedCookie := []*http.Cookie{sessionCookieReq(endedToken)}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodDelete, path: "/v1/session", cookies: endedCookie,
		host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("end session status=%d body=%s", resp.StatusCode, data)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + erin.credentialID + "/revoke",
		cookies: endedCookie, host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ended session status=%d body=%s, want 401", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("ended session problem = %+v", p)
	}

	// Origin/CSRF failures write nothing.
	beforeCSRF := env.countEvents()
	for _, tc := range []struct {
		name    string
		origin  string
		fetch   string
		wantRow bool
	}{
		{"missing origin", "", "", false},
		{"wrong origin", "https://evil.example.com", "", false},
		{"cross site", httpOrigin, "cross-site", false},
	} {
		t.Run("csrf "+tc.name, func(t *testing.T) {
			headers := map[string]string{"Origin": tc.origin}
			if tc.fetch != "" {
				headers["Sec-Fetch-Site"] = tc.fetch
			}
			resp, data := doReq(t, env.ctx, env.baseURL, reqOpts{
				method: http.MethodPost, path: "/v1/keys/" + erin.credentialID + "/revoke",
				cookies: adminCookie, host: httpRPID, headers: headers,
			})
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status=%d body=%s, want 403", resp.StatusCode, data)
			}
			if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeForbidden {
				t.Errorf("problem = %+v", p)
			}
		})
	}
	if got := env.countEvents(); got != beforeCSRF {
		t.Errorf("CSRF failures appended events: %d -> %d", beforeCSRF, got)
	}

	// Tampered proposal facts fail closed 500 chain_invalid.
	tamperResp, tamperData := doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + erin.credentialID + "/revoke",
		cookies: adminCookie, host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if tamperResp.StatusCode != http.StatusCreated {
		t.Fatalf("create tamper revoke status=%d body=%s", tamperResp.StatusCode, tamperData)
	}
	var tamperProp apigen.Proposal
	if err := json.Unmarshal(tamperData, &tamperProp); err != nil {
		t.Fatal(err)
	}
	if _, err := env.adminPool.Exec(env.ctx,
		`UPDATE public.proposals SET action_body = $2 WHERE org_id = 'acme' AND proposal_id = $1`,
		tamperProp.ProposalId, []byte(`{"tampered":true}`)); err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + erin.credentialID + "/revoke",
		cookies: adminCookie, host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("tampered status=%d body=%s, want 500", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeChainInvalid {
		t.Errorf("tampered problem = %+v", p)
	}

	// Approve the open key.revoke proposal: credential.revoked applies, the
	// projection shows revoked and a fresh revoke is 409 invalid_state.
	resp, data = env.approve(t, adminCookie, view.ProposalId, s58AssertionBody(t, env.admin, view.Digest, webauthntest.Mutate{}), nil)
	if resp.StatusCode != http.StatusOK || decodeS58Proposal(t, data).Status != apigen.ProposalStatusApplied {
		t.Fatalf("approve key.revoke status=%d body=%s", resp.StatusCode, data)
	}
	if n := env.countType(facts.TypeCredentialRevoked); n != 1 {
		t.Errorf("credential.revoked events = %d, want 1", n)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodGet, path: "/v1/keys",
		headers: map[string]string{"Authorization": "Bearer " + env.readToken},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("listKeys status=%d body=%s", resp.StatusCode, data)
	}
	var keys apigen.KeyList
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatal(err)
	}
	foundRevoked := false
	for _, item := range keys.Items {
		if item.CredentialId == dave.credentialID {
			foundRevoked = true
			if item.Status != apigen.Revoked || item.RevokedAt == nil {
				t.Errorf("revoked key summary = %+v", item)
			}
		}
	}
	if !foundRevoked {
		t.Errorf("listKeys missing revoked credential %s", dave.credentialID)
	}
	resp, data = doReq(t, env.ctx, env.baseURL, reqOpts{
		method: http.MethodPost, path: "/v1/keys/" + dave.credentialID + "/revoke",
		cookies: adminCookie, host: httpRPID, headers: map[string]string{"Origin": httpOrigin},
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("revoke revoked key status=%d body=%s, want 409", resp.StatusCode, data)
	}
	if p := decodeProblemBody(t, resp, data); p.Code != apigen.ProblemCodeInvalidState {
		t.Errorf("revoke revoked key problem = %+v", p)
	}
	reports, err := events.Verify(env.ctx, env.adminPool, "acme")
	if err != nil || len(reports) != 1 || !reports[0].OK() {
		t.Errorf("events.Verify = %+v err=%v", reports, err)
	}
}
