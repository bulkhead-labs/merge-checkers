package httpapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

func TestS_198_18_SyncedFirstKeyApprovesPolicyAndReleasesPR(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, store.RoleApp)
	signer := db.PoolAs(t, store.RoleSigner)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	gh := ghfaketest.Start(t)
	gh.User(t, "alice")
	gh.User(t, "bob")
	appGH := gh.NewApp(t, ghfaketest.DesignPermissions())
	clientID, secret := gh.EnableOAuth(t, appGH, []string{httpOrigin + "/enroll/github/callback"})
	oauth, err := github.NewOAuth(gh.APIURL, gh.URL, clientID, []byte(secret), nil)
	if err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock(time.Now().UTC().Truncate(time.Second))
	res, err := enroll.Bootstrap(ctx, app, enroll.BootstrapOptions{
		Org: "acme", Actor: "init", GitHubLogin: "alice",
		RPID: httpRPID, Origin: httpOrigin, Now: clock.Now, InviteTTL: 15 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	producer, err := queue.NewProducer(app)
	if err != nil {
		t.Fatal(err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		Now: clock.Now, OAuth: oauth, InviteTTL: 15 * time.Minute,
		EnrollChallengeTTL: 10 * time.Minute, OAuthCookieTTL: 10 * time.Minute,
		Producer: producer, PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})
	post := func(path string, body any, cookies ...*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: path, body: raw,
			headers: map[string]string{"Content-Type": "application/json"}, cookies: cookies,
		})
	}
	postAuth := func(path string, body []byte, cookie *http.Cookie) (*http.Response, []byte) {
		t.Helper()
		return doReq(t, ctx, srv.URL, reqOpts{
			method: http.MethodPost, path: path, body: body,
			headers: map[string]string{"Content-Type": "application/json", "Origin": httpOrigin},
			cookies: []*http.Cookie{cookie}, host: httpRPID,
		})
	}
	responseCookie := func(resp *http.Response, name string) *http.Cookie {
		t.Helper()
		for _, c := range resp.Cookies() {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("response has no %s cookie", name)
		return nil
	}
	latestPolicy := func() (engine.Policy, string, error) {
		t.Helper()
		tx, err := app.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return engine.Policy{}, "", err
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		return facts.LatestPolicy(ctx, tx, "acme")
	}

	// Enroll the first key as a synced passkey over the real HTTP enrollment
	// path.
	code, ok := enroll.NormalizeSetupCode(strings.TrimPrefix(res.InviteURL, httpOrigin+"/create-organization#code="))
	if !ok {
		t.Fatalf("bootstrap URL %q has no setup code", res.InviteURL)
	}
	resp, data := post("/v1/enroll/github/start", map[string]string{"invite_token": code})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("github start status=%d body=%s", resp.StatusCode, data)
	}
	oauthCookie := responseCookie(resp, enroll.OAuthCookieName)
	var begin apigen.EnrollGitHubStartResponse
	if err := json.Unmarshal(data, &begin); err != nil {
		t.Fatal(err)
	}
	callback := gh.OAuthSignIn(t, begin.AuthorizeUrl, "alice")
	resp, data = post("/v1/enroll/github/finish", map[string]string{
		"invite_token": code,
		"code":         callback.Query().Get("code"),
		"state":        callback.Query().Get("state"),
	}, oauthCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("github finish status=%d body=%s", resp.StatusCode, data)
	}
	proofCookie := responseCookie(resp, enroll.ProofCookieName)
	resp, data = post("/v1/enroll/redeem", map[string]string{"invite_token": code}, proofCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redeem status=%d body=%s", resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		t.Fatal(err)
	}
	syncedAuth, err := webauthntest.New(webauthntest.Options{
		UV: true, UP: true, CounterStep: 1, BackupEligible: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := syncedAuth.MakeCredential(redeem.Options.RpId, httpOrigin, challenge, handle)
	if err != nil {
		t.Fatal(err)
	}
	credentialID := base64.RawURLEncoding.EncodeToString(reg.CredentialID)
	resp, data = post("/v1/enroll/register", map[string]any{
		"invite_token": code,
		"challenge_id": redeem.ChallengeId,
		"attestation": map[string]string{
			"credential_id":      credentialID,
			"client_data_json":   base64.RawURLEncoding.EncodeToString(reg.ClientDataJSON),
			"attestation_object": base64.RawURLEncoding.EncodeToString(reg.AttestationObject),
		},
	}, proofCookie)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register synced first key status=%d body=%s", resp.StatusCode, data)
	}
	var enrolled apigen.EnrollRegisterResponse
	if err := json.Unmarshal(data, &enrolled); err != nil {
		t.Fatal(err)
	}
	if !enrolled.Credential.BackupEligible {
		t.Fatal("first credential is not marked backup-eligible (synced passkey)")
	}

	// The seeded first policy allows synced passkeys and still omits the
	// enrollment delay (24h default); checks.M1Policy itself stays strict.
	firstPolicy, firstHash, err := latestPolicy()
	if err != nil {
		t.Fatalf("LatestPolicy: %v", err)
	}
	if !firstPolicy.Release.AllowSyncedPasskeys {
		t.Error("first policy allow_synced_passkeys = false, want true by default")
	}
	if len(firstPolicy.Release.Approvers) != 1 || firstPolicy.Release.Approvers[0] != res.PersonID {
		t.Errorf("first policy approvers = %v, want [%s]", firstPolicy.Release.Approvers, res.PersonID)
	}
	if firstPolicy.Governance == nil || len(firstPolicy.Governance.Admins) != 1 || firstPolicy.Governance.Admins[0] != res.PersonID {
		t.Errorf("first policy governance = %+v", firstPolicy.Governance)
	}
	if firstHash == "" || engine.HashPolicy(firstPolicy) != firstHash {
		t.Error("first policy hash mismatch")
	}
	if legacy := checks.M1Policy([]string{res.PersonID}, nil); legacy.Release.AllowSyncedPasskeys {
		t.Error("checks.M1Policy now allows synced passkeys; stored legacy hashes would change")
	}

	// Sign in with the synced key and check the Session carries the org.
	world := httpKeyWorld{
		org: "acme", rpID: httpRPID, origin: httpOrigin,
		personID: res.PersonID, credentialID: credentialID, auth: syncedAuth,
	}
	sessionBegin := httpBeginSignIn(t, ctx, srv.URL)
	signInBody := finishSignInBody(t, syncedAuth, httpRPID, httpOrigin, sessionBegin, webauthntest.Mutate{})
	resp, data = postFinishSignIn(t, ctx, srv.URL, signInBody, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("synced sign-in status=%d body=%s", resp.StatusCode, data)
	}
	var session apigen.Session
	if err := json.Unmarshal(data, &session); err != nil {
		t.Fatal(err)
	}
	if session.Org != "acme" || session.Person.PersonId != res.PersonID {
		t.Errorf("session = %+v, want org acme person %s", session, res.PersonID)
	}
	sessionToken, _ := sessionSetCookie(t, resp)
	sessionCookie := sessionCookieReq(sessionToken)

	// The browser shows the plain starter summary only for this exact policy,
	// so its copy must match what a new install really serves (S-259-6).
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodGet, path: "/v1/policy", cookies: []*http.Cookie{sessionCookie},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get first policy status=%d body=%s", resp.StatusCode, data)
	}
	requireWebFirstPolicy(t, data, res.PersonID)

	// Approve a policy.change with the synced first key.
	proposeToken := issueToken(t, ctx, app, "acme", api.ScopePropose, time.Hour)
	nextPolicy := firstPolicy
	nextPolicy.Repos = []string{"acme/app"}
	nextHash := engine.HashPolicy(nextPolicy)
	rawProp, err := json.Marshal(map[string]any{
		"action": map[string]any{"type": "policy.change", "policy": nextPolicy},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/proposals", body: rawProp,
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + proposeToken},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create policy.change status=%d body=%s", resp.StatusCode, data)
	}
	var prop apigen.Proposal
	if err := json.Unmarshal(data, &prop); err != nil {
		t.Fatal(err)
	}
	resp, data = postAuth("/v1/proposals/"+prop.ProposalId+"/approve",
		s58AssertionBody(t, world, prop.Digest, webauthntest.Mutate{}), sessionCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("approve policy with synced key status=%d body=%s", resp.StatusCode, data)
	}
	var applied apigen.Proposal
	if err := json.Unmarshal(data, &applied); err != nil {
		t.Fatal(err)
	}
	if applied.Status != apigen.ProposalStatusApplied {
		t.Fatalf("policy proposal status = %s, want applied", applied.Status)
	}
	current, currentHash, err := latestPolicy()
	if err != nil || currentHash != nextHash || len(current.Repos) != 1 || current.Repos[0] != "acme/app" {
		t.Fatalf("applied policy hash=%q err=%v repos=%v, want %q acme/app", currentHash, err, current.Repos, nextHash)
	}

	// Seed a held PR decision under the applied policy and release it with a
	// fresh synced-key assertion.
	decisionID := seedHTTPDecision(t, ctx, app, signer, httpDecisionOpts{
		Org: "acme", Repo: "app", PR: 1, Policy: current, PolicyHash: currentHash,
		Outcome: engine.OutcomeHeld, VerdictKind: engine.VerdictDeny,
		Recorded: true, InitiatorsComplete: true,
	})
	releaseReqBody, _ := json.Marshal(map[string]string{"decision_id": decisionID})
	resp, data = doReq(t, ctx, srv.URL, reqOpts{
		method: http.MethodPost, path: "/v1/release-requests", body: releaseReqBody,
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + proposeToken},
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("create release request status=%d body=%s", resp.StatusCode, data)
	}
	var relReq apigen.ReleaseRequest
	if err := json.Unmarshal(data, &relReq); err != nil {
		t.Fatal(err)
	}
	resp, data = postAuth("/v1/release-requests/"+relReq.ReleaseRequestId+"/approve",
		s58AssertionBody(t, world, relReq.Digest, webauthntest.Mutate{}), sessionCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("release with synced first key status=%d body=%s", resp.StatusCode, data)
	}
	var released apigen.ReleaseRequest
	if err := json.Unmarshal(data, &released); err != nil {
		t.Fatal(err)
	}
	if released.Status != apigen.ReleaseRequestStatusReleased {
		t.Fatalf("release status = %s, want released", released.Status)
	}
	var recorded int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1 AND subject=$2`,
		facts.TypeReleaseRecorded, decisionID).Scan(&recorded); err != nil {
		t.Fatal(err)
	}
	if recorded != 1 {
		t.Errorf("release.recorded events = %d, want 1", recorded)
	}
	var keyCount int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM public.events WHERE org_id='acme' AND type=$1`, facts.TypeCredentialEnrolled).Scan(&keyCount); err != nil || keyCount != 1 {
		t.Errorf("credential.enrolled events = %d, %v; want 1", keyCount, err)
	}
}
