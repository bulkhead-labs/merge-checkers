package httpapi_test

import (
	"bytes"
	"crypto/sha256"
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

const (
	s201WrongAccount = "This isn't the GitHub account the invite was made for. Switch accounts and try again."
	s201LinkUnavail  = "This link has expired, was already used or isn't valid. Ask an admin for a new link."
	s201SignInFailed = "GitHub sign-in didn't finish. Open the invite link again. If it still fails, ask for a new one."
)

func TestS_201_5_HTTPEnrollmentErrorMessagesAndInviteLifecycle(t *testing.T) {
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
	if !strings.HasPrefix(res.InviteURL, origin+"/create-organization#code=") {
		t.Fatalf("Bootstrap URL %q is not a setup link", res.InviteURL)
	}
	code, ok := enroll.NormalizeSetupCode(strings.TrimPrefix(res.InviteURL, origin+"/create-organization#code="))
	if !ok {
		t.Fatalf("Bootstrap URL %q has an invalid setup code", res.InviteURL)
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
	decodeProblem := func(status int, data []byte) apigen.Problem {
		t.Helper()
		var p apigen.Problem
		if err := json.Unmarshal(data, &p); err != nil {
			t.Fatalf("decode problem: %v body=%s", err, data)
		}
		if p.Detail == nil {
			t.Fatalf("problem has no detail: %+v", p)
		}
		return p
	}
	beginAndCookie := func(inviteToken string) (*http.Cookie, string) {
		t.Helper()
		resp, data := post("/v1/enroll/github/start", map[string]string{"invite_token": inviteToken}, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("begin status=%d body=%s", resp.StatusCode, data)
		}
		var begin apigen.EnrollGitHubStartResponse
		if err := json.Unmarshal(data, &begin); err != nil {
			t.Fatal(err)
		}
		var cookie *http.Cookie
		for _, c := range resp.Cookies() {
			if c.Name == enroll.OAuthCookieName {
				cookie = c
			}
		}
		if cookie == nil {
			t.Fatal("begin did not set OAuth cookie")
		}
		return cookie, begin.AuthorizeUrl
	}

	// Wrong GitHub account is 403 with the fixed message (never naming the
	// expected login), links nothing, and leaves the invite valid.
	cookie, authorize := beginAndCookie(token)
	cb := gh.OAuthSignIn(t, authorize, "bob")
	code, state := cb.Query().Get("code"), cb.Query().Get("state")
	resp, data := post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": state,
	}, cookie)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong account status=%d body=%s, want 403", resp.StatusCode, data)
	}
	problem := decodeProblem(resp.StatusCode, data)
	if problem.Code != apigen.ProblemCodeForbidden || *problem.Detail != s201WrongAccount {
		t.Errorf("wrong account problem = %+v detail=%q", problem, *problem.Detail)
	}
	if strings.Contains(*problem.Detail, "alice") {
		t.Errorf("wrong account detail names expected login: %q", *problem.Detail)
	}
	var links int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypePersonGitHubLinked).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if links != 0 {
		t.Fatalf("wrong account linked %d people", links)
	}

	// GitHub sign-in cancelled/failed state and missing cookie are 401 with
	// the fixed message.
	cookie, authorize = beginAndCookie(token)
	cb = gh.OAuthSignIn(t, authorize, "alice")
	code, state = cb.Query().Get("code"), cb.Query().Get("state")
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": "wrong",
	}, cookie)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong state status=%d body=%s", resp.StatusCode, data)
	}
	problem = decodeProblem(resp.StatusCode, data)
	if problem.Code != apigen.ProblemCodeUnauthenticated || *problem.Detail != s201SignInFailed {
		t.Errorf("wrong state problem = %+v detail=%q, want %q", problem, *problem.Detail, s201SignInFailed)
	}
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": state,
	}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing cookie status=%d body=%s", resp.StatusCode, data)
	}
	problem = decodeProblem(resp.StatusCode, data)
	if problem.Code != apigen.ProblemCodeUnauthenticated || *problem.Detail != s201SignInFailed {
		t.Errorf("missing cookie problem = %+v detail=%q, want %q", problem, *problem.Detail, s201SignInFailed)
	}

	// The same invite still works for alice after the refusals.
	cookie, authorize = beginAndCookie(token)
	cb = gh.OAuthSignIn(t, authorize, "alice")
	code, state = cb.Query().Get("code"), cb.Query().Get("state")
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": token, "code": code, "state": state,
	}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("right account status=%d body=%s", resp.StatusCode, data)
	}
	var finish apigen.EnrollGitHubFinishResponse
	if err := json.Unmarshal(data, &finish); err != nil {
		t.Fatal(err)
	}
	if finish.Person.PersonId != res.PersonID || finish.Person.GithubLogin != "alice" ||
		finish.Person.GithubId == nil || *finish.Person.GithubId != alice.ID {
		t.Errorf("finish person = %+v", finish.Person)
	}
	proofCookie := requireProofCookie(t, resp)

	// Redeem and register require the browser sign-in proof cookie. Missing
	// proof is 401 sign-in-failed for a still-valid invite.
	resp, data = post("/v1/enroll/redeem", map[string]string{"invite_token": token}, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("redeem without proof status=%d body=%s, want 401", resp.StatusCode, data)
	}
	problem = decodeProblem(resp.StatusCode, data)
	if problem.Code != apigen.ProblemCodeUnauthenticated || *problem.Detail != s201SignInFailed {
		t.Errorf("redeem without proof problem = %+v detail=%q, want %q", problem, *problem.Detail, s201SignInFailed)
	}
	resp, data = post("/v1/enroll/redeem", map[string]string{"invite_token": token}, proofCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem status=%d body=%s", resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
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
		t.Fatalf("register without proof status=%d body=%s, want 401", resp.StatusCode, data)
	}
	problem = decodeProblem(resp.StatusCode, data)
	if problem.Code != apigen.ProblemCodeUnauthenticated || *problem.Detail != s201SignInFailed {
		t.Errorf("register without proof problem = %+v detail=%q, want %q", problem, *problem.Detail, s201SignInFailed)
	}
	resp, data = post("/v1/enroll/register", registerBody, proofCookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", resp.StatusCode, data)
	}
	if cleared := responseCookie(t, resp, enroll.ProofCookieName); cleared == nil || cleared.MaxAge >= 0 {
		t.Errorf("register did not clear proof cookie: %v", resp.Header.Values("Set-Cookie"))
	}

	// Expired, used and unknown links give identical 401 bodies.
	unknown := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6b}, 32))
	expired := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x6c}, 32))
	expiredSum := sha256.Sum256([]byte(expired))
	expiredHash := expiredSum[:]
	now := clock.Now().UTC().Truncate(time.Microsecond)
	if _, err := admin.Exec(ctx, `
		INSERT INTO public.enroll_invites (
			org_id, invite_id, token_hash, kind, person_id, approved_github_login,
			expires_at, created_at, created_by
		) VALUES ('acme', $1, $2, 'enroll', $3, 'alice', $4, $5, 'test')`,
		"inv_"+strings.Repeat("e", 32), expiredHash[:], res.PersonID,
		now.Add(-time.Minute), now.Add(-16*time.Minute)); err != nil {
		t.Fatalf("insert expired invite: %v", err)
	}
	bodies := map[string][]byte{}
	for name, tok := range map[string]string{"expired": expired, "used": token, "unknown": unknown} {
		resp, data := post("/v1/enroll/redeem", map[string]string{"invite_token": tok}, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s redeem status=%d body=%s, want 401", name, resp.StatusCode, data)
		}
		problem := decodeProblem(resp.StatusCode, data)
		if problem.Code != apigen.ProblemCodeUnauthenticated || *problem.Detail != s201LinkUnavail {
			t.Errorf("%s problem = %+v detail=%q, want %q", name, problem, *problem.Detail, s201LinkUnavail)
		}
		bodies[name] = bytes.TrimSpace(data)
	}
	if !bytes.Equal(bodies["expired"], bodies["used"]) || !bytes.Equal(bodies["used"], bodies["unknown"]) {
		t.Errorf("expired/used/unknown bodies differ:\nexpired=%s\nused=%s\nunknown=%s",
			bodies["expired"], bodies["used"], bodies["unknown"])
	}
}
