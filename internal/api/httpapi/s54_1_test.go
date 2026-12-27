package httpapi_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_54_1_HTTPEnrollmentEndpointsAndCookie(t *testing.T) {
	admin, app, ctx := testDB(t)
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	gh := ghfaketest.Start(t)
	alice, _ := gh.User(t, "alice")
	gh.User(t, "bob")
	appGH := gh.NewApp(t, ghfaketest.DesignPermissions())
	origin := httpOrigin
	redirect := origin + "/enroll/github/callback"
	clientID, secret := gh.EnableOAuth(t, appGH, []string{redirect})
	oauth, err := github.NewOAuth(gh.APIURL, gh.URL, clientID, []byte(secret), nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
		Org: "acme", Actor: "init", GitHubLogin: "alice",
		RPID: httpRPID, Origin: origin, Now: clock.Now,
		InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	code, ok := enroll.NormalizeSetupCode(strings.TrimPrefix(res.InviteURL, origin+"/create-organization#code="))
	if !ok || !strings.HasPrefix(res.InviteURL, origin+"/create-organization#code=") {
		t.Fatalf("Bootstrap URL %q is not a setup link", res.InviteURL)
	}
	token := code
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, OAuth: oauth, InviteTTL: 15 * time.Minute,
		EnrollChallengeTTL: 10 * time.Minute, OAuthCookieTTL: 10 * time.Minute,
	})
	post := func(path string, body any, cookie *http.Cookie) (*http.Response, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp, data
	}
	// Unknown invite is 401 unauthenticated with problem+json and no-store.
	resp, data := post("/v1/enroll/redeem", map[string]string{
		"invite_token": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown invite status = %d body=%s", resp.StatusCode, data)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Content-Type") != "application/problem+json" {
		t.Errorf("error headers cache=%q content-type=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Content-Type"))
	}
	var problem apigen.Problem
	if err := json.Unmarshal(data, &problem); err != nil || problem.Code != apigen.ProblemCodeUnauthenticated {
		t.Errorf("unknown invite problem = %+v err=%v", problem, err)
	}

	// Malformed/unknown body fields are 400 invalid_parameter.
	resp, data = post("/v1/enroll/github/start", map[string]string{
		"invite_token": token, "extra": "nope",
	}, nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("extra field status = %d body=%s", resp.StatusCode, data)
	}

	// begin returns authorize URL and sets the sealed __Host-mc_oauth cookie.
	resp, data = post("/v1/enroll/github/start", map[string]string{"invite_token": token}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("begin status = %d body=%s", resp.StatusCode, data)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("begin Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
	var begin apigen.EnrollGitHubStartResponse
	if err := json.Unmarshal(data, &begin); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(begin.AuthorizeUrl, "code_challenge_method=S256") || strings.Contains(begin.AuthorizeUrl, "scope=") {
		t.Errorf("authorize_url = %q", begin.AuthorizeUrl)
	}
	var oauthCookie *http.Cookie
	var rawCookie string
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, enroll.OAuthCookieName+"=") {
			rawCookie = h
		}
	}
	for _, c := range resp.Cookies() {
		if c.Name == enroll.OAuthCookieName {
			oauthCookie = c
		}
	}
	if oauthCookie == nil || oauthCookie.Value == "" {
		t.Fatalf("no %s cookie; headers=%v", enroll.OAuthCookieName, resp.Header.Values("Set-Cookie"))
	}
	for _, want := range []string{"__Host-mc_oauth=", "Path=/", "Max-Age=600", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(rawCookie, want) {
			t.Errorf("oauth cookie missing %q: %s", want, rawCookie)
		}
	}
	if strings.Contains(strings.ToLower(rawCookie), "domain=") {
		t.Errorf("oauth cookie has Domain: %s", rawCookie)
	}
	if strings.Contains(oauthCookie.Value, token) {
		t.Errorf("sealed OAuth cookie contains plaintext invite token")
	}
	callback := gh.OAuthSignIn(t, begin.AuthorizeUrl, "alice")
	code, state := callback.Query().Get("code"), callback.Query().Get("state")

	// Missing cookie is 401.
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": state,
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("finish without cookie status = %d body=%s", resp.StatusCode, data)
	}
	// Wrong state is 401 and appends nothing.
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": "wrong",
	}, oauthCookie)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("finish wrong state status = %d body=%s", resp.StatusCode, data)
	}
	var linkCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypePersonGitHubLinked).Scan(&linkCount); err != nil {
		t.Fatal(err)
	}
	if linkCount != 0 {
		t.Errorf("failed finish appended %d person.github_linked events", linkCount)
	}
	// Happy path finish links alice and clears the cookie.
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": state,
	}, oauthCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("finish status = %d body=%s", resp.StatusCode, data)
	}
	var finish apigen.EnrollGitHubFinishResponse
	if err := json.Unmarshal(data, &finish); err != nil {
		t.Fatal(err)
	}
	if finish.Person.PersonId != res.PersonID || finish.Person.GithubLogin != "alice" ||
		finish.Person.GithubId == nil || *finish.Person.GithubId != alice.ID {
		t.Errorf("finish person = %+v", finish.Person)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), enroll.OAuthCookieName+"=;") {
		t.Errorf("finish did not clear OAuth cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	// Finish sets the sealed browser sign-in proof cookie with __Host- rules.
	var rawProof string
	for _, h := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(h, enroll.ProofCookieName+"=") {
			rawProof = h
		}
	}
	proofCookie := requireProofCookie(t, resp)
	for _, want := range []string{"__Host-mc_enroll=", "Path=/", "Max-Age=600", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(rawProof, want) {
			t.Errorf("proof cookie missing %q: %s", want, rawProof)
		}
	}
	if strings.Contains(strings.ToLower(rawProof), "domain=") {
		t.Errorf("proof cookie has Domain: %s", rawProof)
	}
	if strings.Contains(proofCookie.Value, token) {
		t.Errorf("sealed proof cookie contains plaintext invite token")
	}

	// Redeem requires the proof cookie for this invite.
	resp, data = post("/v1/enroll/redeem", map[string]string{"invite_token": token}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("redeem without proof status = %d body=%s, want 401", resp.StatusCode, data)
	}
	var noProofProblem apigen.Problem
	if err := json.Unmarshal(data, &noProofProblem); err != nil || noProofProblem.Code != apigen.ProblemCodeUnauthenticated ||
		noProofProblem.Detail == nil || *noProofProblem.Detail != "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one." {
		t.Errorf("redeem without proof problem = %+v body=%s", noProofProblem, data)
	}

	// redeem then register (201) through the HTTP contract.
	resp, data = post("/v1/enroll/redeem", map[string]string{"invite_token": token}, proofCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem status = %d body=%s", resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
	}
	if redeem.Options.RpId != httpRPID || redeem.ChallengeId == "" {
		t.Errorf("redeem = %+v", redeem)
	}
	challenge, _ := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	handle, _ := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(httpRPID, origin, challenge, handle)
	if err != nil {
		t.Fatal(err)
	}
	registerBody := apigen.EnrollRegisterRequest{
		InviteToken: token,
		ChallengeId: redeem.ChallengeId,
		Attestation: apigen.WebAuthnAttestation{
			CredentialId:      base64.RawURLEncoding.EncodeToString(reg.CredentialID),
			ClientDataJson:    base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
			AttestationObject: base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		},
	}
	resp, data = post("/v1/enroll/register", registerBody, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("register without proof status = %d body=%s, want 401", resp.StatusCode, data)
	}
	resp, data = post("/v1/enroll/register", registerBody, proofCookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d body=%s", resp.StatusCode, data)
	}
	if !strings.Contains(strings.Join(resp.Header.Values("Set-Cookie"), "\n"), enroll.ProofCookieName+"=;") {
		t.Errorf("register did not clear proof cookie: %v", resp.Header.Values("Set-Cookie"))
	}
	var enrolled apigen.EnrollRegisterResponse
	if err := json.Unmarshal(data, &enrolled); err != nil {
		t.Fatal(err)
	}
	if enrolled.Credential.CredentialId != registerBody.Attestation.CredentialId ||
		!enrolled.Credential.UsableAfter.Equal(enrolled.Credential.EnrolledAt) {
		t.Errorf("enrolled = %+v", enrolled)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("register Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
	// Replaying the consumed invite is 401.
	resp, data = post("/v1/enroll/register", registerBody, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed register status = %d body=%s", resp.StatusCode, data)
	}
}
