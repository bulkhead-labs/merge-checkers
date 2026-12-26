//go:build e2e

package stack

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/webauthn/webauthntest"
)

type s235Install struct {
	name         string
	org          string
	st           *devstacktest.Stack
	baseURL      string
	appPool      *pgxpool.Pool
	readToken    string
	proposeToken string
	policyHash   string
	proposalID   string
}

func s235StartInstall(t *testing.T, org string) *s235Install {
	t.Helper()
	st := devstacktest.StartStack(t, devstacktest.Options{
		Bin:   mcBin,
		Root:  repoRootDir,
		Roles: []string{"serve"},
	})
	sf := st.File()
	if sf.App == nil || sf.App.URL == "" {
		t.Fatalf("install %s has no app URL", org)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("app DSN: %v", err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open app pool: %v", err)
	}
	t.Cleanup(pool.Close)
	personID, err := keys.NewPersonID()
	if err != nil {
		t.Fatalf("NewPersonID: %v", err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin person seed: %v", err)
	}
	if _, err := keys.NewWriter(nil).AddPerson(ctx, tx, org, "init", personID, []string{facts.RoleAdmin}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("AddPerson %s: %v", org, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit person seed: %v", err)
	}
	quorum := 1
	policy := checks.M1Policy([]string{personID}, []string{org + "/app"})
	policy.Governance = &engine.Governance{Admins: []string{personID}, AdminQuorum: &quorum}
	policyHash, err := policystore.SeedFirst(ctx, pool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org: org, Actor: "init", Policy: policy,
	})
	if err != nil {
		t.Fatalf("SeedFirst %s: %v", org, err)
	}
	readToken, err := apitest.IssueToken(ctx, pool, org, api.ScopeRead, "e2e-separation", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken read %s: %v", org, err)
	}
	proposeToken, err := apitest.IssueToken(ctx, pool, org, api.ScopePropose, "e2e-separation", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken propose %s: %v", org, err)
	}
	st.AddRedactSecret(readToken)
	st.AddRedactSecret(proposeToken)
	inst := &s235Install{
		name: sf.Name, org: org, st: st, baseURL: strings.TrimRight(sf.App.URL, "/"),
		appPool: pool, readToken: readToken, proposeToken: proposeToken, policyHash: policyHash,
	}
	if resp, data := inst.request(t, http.MethodGet, "/v1/policy", inst.readToken, nil, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("%s seeded policy status=%d body=%s", org, resp.StatusCode, data)
	}
	body, _ := json.Marshal(map[string]any{"action": map[string]any{
		"type": "person.add", "github_login": "new-" + org, "roles": []string{"member"},
	}})
	resp, data := inst.request(t, http.MethodPost, "/v1/proposals", inst.proposeToken, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s create proposal status=%d body=%s", org, resp.StatusCode, data)
	}
	var prop apigen.Proposal
	if err := json.Unmarshal(data, &prop); err != nil {
		t.Fatalf("decode proposal: %v", err)
	}
	inst.proposalID = prop.ProposalId
	return inst
}

func (i *s235Install) request(t *testing.T, method, path, token string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, i.baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s %s: %v", i.org, method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

func s235Count(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	if err := pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}

func TestS_235_7_SeparateStacksCannotReachEachOther(t *testing.T) {
	a := s235StartInstall(t, "acme")
	b := s235StartInstall(t, "beta")
	if a.name == b.name || a.baseURL == b.baseURL {
		t.Fatalf("separate installs share identity/url: %q %q / %q %q", a.name, b.name, a.baseURL, b.baseURL)
	}

	// Each install serves only its own policy under its own token.
	for _, inst := range []*s235Install{a, b} {
		resp, data := inst.request(t, http.MethodGet, "/v1/policy", inst.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s policy status=%d body=%s", inst.org, resp.StatusCode, data)
		}
		var view apigen.PolicyView
		if err := json.Unmarshal(data, &view); err != nil {
			t.Fatal(err)
		}
		if view.PolicyHash != inst.policyHash {
			t.Errorf("%s policy hash = %q, want %q", inst.org, view.PolicyHash, inst.policyHash)
		}
		if !strings.Contains(string(data), inst.org+"/app") {
			t.Errorf("%s policy missing own repo: %s", inst.org, data)
		}
		// The stack's bootstrap "local" org data is not visible to this org.
		if strings.Contains(string(data), `"local"`) {
			t.Errorf("%s policy leaked local org data: %s", inst.org, data)
		}

		// Event page contains only this org's events, not local/bootstrap or
		// any other org.
		resp, data = inst.request(t, http.MethodGet, "/v1/events?after=0&limit=500", inst.readToken, nil, map[string]string{"Accept": "application/json"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s events status=%d body=%s", inst.org, resp.StatusCode, data)
		}
		var page apigen.EventsPage
		if err := json.Unmarshal(data, &page); err != nil {
			t.Fatal(err)
		}
		if len(page.Events) == 0 || page.Head != int64(len(page.Events)) {
			t.Errorf("%s events page head=%d len=%d", inst.org, page.Head, len(page.Events))
		}
		for _, ev := range page.Events {
			if ev.Org != inst.org {
				t.Errorf("%s events page saw org %q", inst.org, ev.Org)
			}
		}
		otherOrg := "beta"
		if inst.org == "beta" {
			otherOrg = "acme"
		}
		if strings.Contains(string(data), `"org":"`+otherOrg+`"`) || strings.Contains(string(data), otherOrg+"/app") {
			t.Errorf("%s events page leaked %s: %s", inst.org, otherOrg, data)
		}

		// Own proposal is readable.
		resp, data = inst.request(t, http.MethodGet, "/v1/proposals/"+inst.proposalID, inst.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s own proposal status=%d body=%s", inst.org, resp.StatusCode, data)
		}
	}

	// Tokens from one install never authenticate on the other install.
	for _, tc := range []struct {
		name, from, to string
	}{
		{"acme token on beta", a.readToken, b.baseURL},
		{"acme propose on beta", a.proposeToken, b.baseURL},
		{"beta token on acme", b.readToken, a.baseURL},
		{"beta propose on acme", b.proposeToken, a.baseURL},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.to+"/v1/policy", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tc.from)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
		}
		if strings.Contains(string(data), a.policyHash) || strings.Contains(string(data), b.policyHash) {
			t.Errorf("%s leaked policy hash: %s", tc.name, data)
		}
	}

	// Guessed ids from the other install are 404 on this install.
	resp, data := a.request(t, http.MethodGet, "/v1/proposals/"+b.proposalID, a.readToken, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("acme install read beta proposal id status=%d body=%s, want 404", resp.StatusCode, data)
	}
	resp, data = b.request(t, http.MethodGet, "/v1/proposals/"+a.proposalID, b.readToken, nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("beta install read acme proposal id status=%d body=%s, want 404", resp.StatusCode, data)
	}

	// Databases are separate: each install's API/event/proposal rows contain
	// only its own org (plus its own bootstrap local org), never the other.
	for _, tc := range []struct {
		inst  *s235Install
		other string
	}{{a, "beta"}, {b, "acme"}} {
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.api_tokens WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s token rows", tc.inst.org, n, tc.other)
		}
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.events WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s events", tc.inst.org, n, tc.other)
		}
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.proposals WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s proposals", tc.inst.org, n, tc.other)
		}
		if n := s235Count(t, tc.inst.appPool, `SELECT count(*) FROM public.policy_versions WHERE org_id=$1`, tc.other); n != 0 {
			t.Errorf("%s database has %d %s policy versions", tc.inst.org, n, tc.other)
		}
	}

	// Revoking acme's token on acme does not affect beta's token or install.
	if err := apitest.RevokeToken(context.Background(), a.appPool, "acme", a.readToken); err != nil {
		t.Fatalf("revoke acme token: %v", err)
	}
	resp, _ = a.request(t, http.MethodGet, "/v1/policy", a.readToken, nil, nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("revoked acme token status=%d, want 401", resp.StatusCode)
	}
	resp, data = b.request(t, http.MethodGet, "/v1/policy", b.readToken, nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), b.policyHash) {
		t.Errorf("beta token after acme revoke status=%d body=%s", resp.StatusCode, data)
	}
}

type s235LiveInstall struct {
	name           string
	org            string
	origin         string
	baseURL        string
	inviteURL      string
	inviteToken    string
	st             *devstacktest.Stack
	appPool        *pgxpool.Pool
	ghControlURL   string
	ghControlToken string

	auth         *webauthntest.Authenticator
	personID     string
	credentialID string
	sessionToken string
	readToken    string
	proposeToken string
	proposalID   string
}

var s235OAuthPendingRE = regexp.MustCompile(`name="pending_id" value="([^"]+)"`)

func s235StartLiveInstall(t *testing.T) *s235LiveInstall {
	t.Helper()
	st := devstacktest.StartStack(t, devstacktest.Options{
		Bin:   mcBin,
		Root:  repoRootDir,
		Roles: []string{"serve", "signer"},
	})
	sf := st.File()
	if sf.App == nil || sf.App.URL == "" {
		t.Fatal("live install has no app URL")
	}
	inviteURL := st.InviteURL()
	if inviteURL == "" {
		t.Fatal("live install did not print a one-time invite URL")
	}
	_, inviteToken, ok := strings.Cut(inviteURL, "#token=")
	if !ok || len(inviteToken) != 43 {
		t.Fatalf("invite URL %q has no 43-char token", inviteURL)
	}
	st.AddRedactSecret(inviteToken)
	rawControl, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read ghfake control token: %v", err)
	}
	controlToken := strings.TrimSpace(string(rawControl))
	if controlToken == "" {
		t.Fatal("ghfake control token is empty")
	}
	st.AddRedactSecret(controlToken)
	controlURL := strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	// ghfake OAuth needs the persona alice to exist before the picker runs.
	body, _ := json.Marshal(map[string]string{"login": "alice"})
	req, err := http.NewRequest(http.MethodPost, controlURL+"/users", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+controlToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("create ghfake user alice: %v", err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ghfake user alice status=%d body=%s", resp.StatusCode, data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("app DSN: %v", err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open app pool: %v", err)
	}
	t.Cleanup(pool.Close)
	appURL, err := url.Parse(sf.App.URL)
	if err != nil || appURL.Port() == "" {
		t.Fatalf("parse app URL %q: %v", sf.App.URL, err)
	}
	// devstack binds WebAuthn and the bootstrap origin to localhost:<port>
	// even when the ready URL advertises the 127.0.0.1 listener.
	origin := "http://localhost:" + appURL.Port()
	if !strings.HasPrefix(inviteURL, origin+"/enroll#token=") {
		t.Fatalf("invite URL %q does not match localhost origin %q", inviteURL, origin)
	}
	return &s235LiveInstall{
		name: sf.Name, org: "local", origin: origin, baseURL: origin,
		inviteURL: inviteURL, inviteToken: inviteToken, st: st, appPool: pool,
		ghControlURL: controlURL, ghControlToken: controlToken,
	}
}

func (i *s235LiveInstall) request(t *testing.T, method, path, bearer string, body []byte, headers map[string]string, cookies ...*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, i.baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s %s: %v", i.name, method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, data
}

func (i *s235LiveInstall) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n int
	if err := i.appPool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("%s query %q: %v", i.name, query, err)
	}
	return n
}

func s235OAuthSignIn(t *testing.T, authURL, login string) *url.URL {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET authorize status=%d body=%s", resp.StatusCode, body)
	}
	m := s235OAuthPendingRE.FindSubmatch(body)
	if m == nil {
		t.Fatalf("authorize page has no pending_id: %s", body)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{"pending_id": {string(m[1])}, "login": {login}}
	req, err := http.NewRequest(http.MethodPost, u.Scheme+"://"+u.Host+"/login/oauth/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST authorize: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("POST authorize status=%d body=%s", resp2.StatusCode, body2)
	}
	loc := resp2.Header.Get("Location")
	if loc == "" {
		t.Fatal("POST authorize returned no Location")
	}
	callback, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse callback URL: %v", err)
	}
	return callback
}

func s235WireAssertion(a webauthntest.Assertion) apigen.WebAuthnAssertion {
	b64 := base64.RawURLEncoding.EncodeToString
	wire := apigen.WebAuthnAssertion{
		CredentialId:      b64(a.CredentialID),
		AuthenticatorData: b64(a.AuthenticatorData),
		ClientDataJson:    b64(a.ClientDataJSON),
		Signature:         b64(a.Signature),
	}
	if len(a.UserHandle) > 0 {
		uh := b64(a.UserHandle)
		wire.UserHandle = &uh
	}
	return wire
}

func (i *s235LiveInstall) enroll(t *testing.T) {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]string{"invite_token": i.inviteToken})
	resp, data := i.request(t, http.MethodPost, "/v1/enroll/github/start", "", body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s github start status=%d body=%s", i.name, resp.StatusCode, data)
	}
	var begin apigen.EnrollGitHubStartResponse
	if err := json.Unmarshal(data, &begin); err != nil {
		t.Fatal(err)
	}
	var oauthCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "__Host-mc_oauth" && c.Value != "" {
			oauthCookie = &http.Cookie{Name: c.Name, Value: c.Value}
		}
	}
	if oauthCookie == nil {
		t.Fatalf("%s github start set no oauth cookie", i.name)
	}
	cb := s235OAuthSignIn(t, begin.AuthorizeUrl, "alice")
	code, state := cb.Query().Get("code"), cb.Query().Get("state")
	if code == "" || state == "" {
		t.Fatalf("%s OAuth callback missing code/state: %s", i.name, cb)
	}
	body, _ = json.Marshal(map[string]string{"invite_token": i.inviteToken, "code": code, "state": state})
	resp, data = i.request(t, http.MethodPost, "/v1/enroll/github/finish", "", body, nil, oauthCookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s github finish status=%d body=%s", i.name, resp.StatusCode, data)
	}
	body, _ = json.Marshal(map[string]string{"invite_token": i.inviteToken})
	resp, data = i.request(t, http.MethodPost, "/v1/enroll/redeem", "", body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s redeem status=%d body=%s", i.name, resp.StatusCode, data)
	}
	var redeem apigen.EnrollRedeemResponse
	if err := json.Unmarshal(data, &redeem); err != nil {
		t.Fatal(err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(redeem.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	userHandle, err := base64.RawURLEncoding.DecodeString(redeem.Options.UserId)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := webauthntest.New(webauthntest.Options{UV: true, UP: true, CounterStep: 1})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := auth.MakeCredential(redeem.Options.RpId, i.origin, challenge, userHandle)
	if err != nil {
		t.Fatal(err)
	}
	regBody, _ := json.Marshal(apigen.EnrollRegisterRequest{
		InviteToken: i.inviteToken,
		ChallengeId: redeem.ChallengeId,
		Attestation: apigen.WebAuthnAttestation{
			CredentialId:      b64(reg.CredentialID),
			ClientDataJson:    b64(reg.ClientDataJSON),
			AttestationObject: b64(reg.AttestationObject),
		},
	})
	resp, data = i.request(t, http.MethodPost, "/v1/enroll/register", "", regBody, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s register status=%d body=%s", i.name, resp.StatusCode, data)
	}
	var enrolled apigen.EnrollRegisterResponse
	if err := json.Unmarshal(data, &enrolled); err != nil {
		t.Fatal(err)
	}
	i.auth = auth
	i.personID = enrolled.Person.PersonId
	i.credentialID = enrolled.Credential.CredentialId
	i.signIn(t)
}

func (i *s235LiveInstall) signIn(t *testing.T) {
	t.Helper()
	resp, data := i.request(t, http.MethodPost, "/v1/auth/sign-in/begin", "", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s sign-in begin status=%d body=%s", i.name, resp.StatusCode, data)
	}
	var begin apigen.SignInBeginResponse
	if err := json.Unmarshal(data, &begin); err != nil {
		t.Fatal(err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	assertion, err := i.auth.GetAssertion(begin.Options.RpId, i.origin, challenge, webauthntest.Mutate{})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(apigen.SignInFinishRequest{Assertion: s235WireAssertion(assertion)})
	resp, data = i.request(t, http.MethodPost, "/v1/auth/sign-in/finish", "", body, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s sign-in finish status=%d body=%s", i.name, resp.StatusCode, data)
	}
	for _, c := range resp.Cookies() {
		if c.Name == api.SessionCookieName && c.Value != "" {
			i.sessionToken = c.Value
		}
	}
	if i.sessionToken == "" {
		t.Fatalf("%s sign-in set no session cookie", i.name)
	}
	i.st.AddRedactSecret(i.sessionToken)
}

func (i *s235LiveInstall) issueTokens(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var err error
	i.readToken, err = apitest.IssueToken(ctx, i.appPool, i.org, api.ScopeRead, "e2e-e23", time.Hour)
	if err != nil {
		t.Fatalf("%s issue read token: %v", i.name, err)
	}
	i.proposeToken, err = apitest.IssueToken(ctx, i.appPool, i.org, api.ScopePropose, "e2e-e23", time.Hour)
	if err != nil {
		t.Fatalf("%s issue propose token: %v", i.name, err)
	}
	i.st.AddRedactSecret(i.readToken)
	i.st.AddRedactSecret(i.proposeToken)
}

func (i *s235LiveInstall) createProposal(t *testing.T) apigen.Proposal {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"action": map[string]any{
		"type": "person.add", "github_login": "new-" + i.name, "roles": []string{"member"},
	}})
	resp, data := i.request(t, http.MethodPost, "/v1/proposals", i.proposeToken, body, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("%s create proposal status=%d body=%s", i.name, resp.StatusCode, data)
	}
	var p apigen.Proposal
	if err := json.Unmarshal(data, &p); err != nil {
		t.Fatal(err)
	}
	i.proposalID = p.ProposalId
	return p
}

// TestS_235_7_E23_SeparateStacksSessionInviteSignature covers E23 across two
// real mc dev installs that both use the same org name (local) and the same
// RP ID (localhost) on different ports: a session, invite or WebAuthn
// signature from one install fails on the other, and each still works on its
// own install.
func TestS_235_7_E23_SeparateStacksSessionInviteSignature(t *testing.T) {
	a := s235StartLiveInstall(t)
	b := s235StartLiveInstall(t)
	if a.name == b.name || a.origin == b.origin || a.inviteToken == b.inviteToken {
		t.Fatalf("separate installs share identity: names %q/%q origins %q/%q", a.name, b.name, a.origin, b.origin)
	}
	if a.org != b.org || a.org != "local" {
		t.Fatalf("install orgs = %q/%q, want same org name local", a.org, b.org)
	}

	// Invite tokens redeem only on the install that issued them, then still
	// redeem on their own install during enrollment.
	for _, tc := range []struct {
		name         string
		from, target *s235LiveInstall
	}{
		{"acme-install invite on beta-install", a, b},
		{"beta-install invite on acme-install", b, a},
	} {
		body, _ := json.Marshal(map[string]string{"invite_token": tc.from.inviteToken})
		resp, data := tc.target.request(t, http.MethodPost, "/v1/enroll/redeem", "", body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
		}
		for _, secret := range []string{tc.from.inviteToken, tc.from.personID, tc.from.credentialID} {
			if secret != "" && strings.Contains(string(data), secret) {
				t.Errorf("%s leaked %q: %s", tc.name, secret, data)
			}
		}
	}
	a.enroll(t)
	b.enroll(t)
	for _, tc := range []struct {
		inst, other *s235LiveInstall
	}{
		{a, b}, {b, a},
	} {
		if n := tc.inst.count(t, `SELECT count(*) FROM public.credentials WHERE credential_id=$1`, tc.other.credentialID); n != 0 {
			t.Errorf("%s DB has %d rows for other install credential", tc.inst.name, n)
		}
		if n := tc.inst.count(t, `SELECT count(*) FROM public.persons WHERE person_id=$1`, tc.other.personID); n != 0 {
			t.Errorf("%s DB has %d rows for other install person", tc.inst.name, n)
		}
	}

	// Session cookies are install-bound: A's cookie is 401 on B and keeps
	// working on A (and vice versa).
	for _, tc := range []struct {
		name         string
		from, target *s235LiveInstall
	}{
		{"A session on B", a, b},
		{"B session on A", b, a},
	} {
		cookie := &http.Cookie{Name: api.SessionCookieName, Value: tc.from.sessionToken}
		resp, data := tc.target.request(t, http.MethodGet, "/v1/session", "", nil, nil, cookie)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
		}
		for _, c := range resp.Cookies() {
			if c.Name == api.SessionCookieName {
				t.Errorf("%s set a session cookie", tc.name)
			}
		}
		for _, marker := range []string{tc.from.personID, tc.from.credentialID, tc.from.sessionToken} {
			if strings.Contains(string(data), marker) {
				t.Errorf("%s leaked %q: %s", tc.name, marker, data)
			}
		}
		resp, data = tc.from.request(t, http.MethodGet, "/v1/session", "", nil, nil, cookie)
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s own session after cross refusal status=%d body=%s", tc.name, resp.StatusCode, data)
			continue
		}
		var sess apigen.Session
		if err := json.Unmarshal(data, &sess); err != nil {
			t.Fatal(err)
		}
		if sess.Person.PersonId != tc.from.personID || sess.Person.GithubLogin != "alice" {
			t.Errorf("%s own session person = %+v, want %s", tc.name, sess.Person, tc.from.personID)
		}
	}

	// API tokens from one install never authenticate on the other, even
	// though both orgs are named local.
	a.issueTokens(t)
	b.issueTokens(t)
	for _, tc := range []struct {
		name         string
		from, target *s235LiveInstall
	}{
		{"A read token on B", a, b},
		{"A propose token on B", a, b},
		{"B read token on A", b, a},
		{"B propose token on A", b, a},
	} {
		token := tc.from.readToken
		if strings.Contains(tc.name, "propose") {
			token = tc.from.proposeToken
		}
		req, err := http.NewRequest(http.MethodGet, tc.target.baseURL+"/v1/policy", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
		}
		if strings.Contains(string(data), tc.from.personID) || strings.Contains(string(data), tc.from.credentialID) {
			t.Errorf("%s leaked other install identity: %s", tc.name, data)
		}
	}

	// Each install has its own proposal; the other install's guessed proposal
	// id is 404.
	aProp := a.createProposal(t)
	bProp := b.createProposal(t)
	for _, tc := range []struct {
		name         string
		from, target *s235LiveInstall
		id           string
	}{
		{"A reads B proposal", a, b, bProp.ProposalId},
		{"B reads A proposal", b, a, aProp.ProposalId},
	} {
		resp, data := tc.from.request(t, http.MethodGet, "/v1/proposals/"+tc.id, tc.from.readToken, nil, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s status=%d body=%s, want 404", tc.name, resp.StatusCode, data)
		}
	}

	// Sign-in assertion from one install's key is refused by the other, with
	// no session cookie and no credential.asserted/session.started event.
	for _, tc := range []struct {
		name         string
		from, target *s235LiveInstall
	}{
		{"A key signs in on B", a, b},
		{"B key signs in on A", b, a},
	} {
		beginResp, beginData := tc.target.request(t, http.MethodPost, "/v1/auth/sign-in/begin", "", nil, nil)
		if beginResp.StatusCode != http.StatusOK {
			t.Fatalf("%s begin sign-in status=%d body=%s", tc.name, beginResp.StatusCode, beginData)
		}
		var begin apigen.SignInBeginResponse
		if err := json.Unmarshal(beginData, &begin); err != nil {
			t.Fatal(err)
		}
		challenge, err := base64.RawURLEncoding.DecodeString(begin.Options.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		assertion, err := tc.from.auth.GetAssertion(begin.Options.RpId, tc.target.origin, challenge, webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(apigen.SignInFinishRequest{Assertion: s235WireAssertion(assertion)})
		beforeAsserted := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1`, facts.TypeCredentialAsserted)
		beforeStarted := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1`, facts.TypeSessionStarted)
		resp, data := tc.target.request(t, http.MethodPost, "/v1/auth/sign-in/finish", "", body, nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s status=%d body=%s, want 401", tc.name, resp.StatusCode, data)
		}
		for _, c := range resp.Cookies() {
			if c.Name == api.SessionCookieName {
				t.Errorf("%s set session cookie", tc.name)
			}
		}
		for _, marker := range []string{tc.from.personID, tc.from.credentialID} {
			if strings.Contains(string(data), marker) {
				t.Errorf("%s leaked %q: %s", tc.name, marker, data)
			}
		}
		if got := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1`, facts.TypeCredentialAsserted); got != beforeAsserted {
			t.Errorf("%s appended credential.asserted: %d -> %d", tc.name, beforeAsserted, got)
		}
		if got := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1`, facts.TypeSessionStarted); got != beforeStarted {
			t.Errorf("%s appended session.started: %d -> %d", tc.name, beforeStarted, got)
		}
	}

	// Approval with a valid target-install session but the other install's
	// key assertion is refused, appends nothing and leaves the proposal
	// pending.
	for _, tc := range []struct {
		name   string
		signer *s235LiveInstall
		target *s235LiveInstall
	}{
		{"A key approves B proposal with B session", a, b},
		{"B key approves A proposal with A session", b, a},
	} {
		proposal := aProp
		if tc.target == b {
			proposal = bProp
		}
		digest, err := base64.RawURLEncoding.DecodeString(proposal.Digest)
		if err != nil || len(digest) != 32 {
			t.Fatalf("%s proposal digest %q: %v", tc.name, proposal.Digest, err)
		}
		assertion, err := tc.signer.auth.GetAssertion("localhost", tc.target.origin, digest, webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(apigen.AssertionApprovalRequest{Assertion: s235WireAssertion(assertion)})
		before := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local'`)
		resp, data := tc.target.request(t, http.MethodPost, "/v1/proposals/"+proposal.ProposalId+"/approve", "", body,
			map[string]string{"Origin": tc.target.origin},
			&http.Cookie{Name: api.SessionCookieName, Value: tc.target.sessionToken})
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s status=%d body=%s, want 403", tc.name, resp.StatusCode, data)
		}
		if got := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local'`); got != before {
			t.Errorf("%s appended events: %d -> %d", tc.name, before, got)
		}
		for _, marker := range []string{tc.signer.personID, tc.signer.credentialID} {
			if strings.Contains(string(data), marker) {
				t.Errorf("%s leaked %q: %s", tc.name, marker, data)
			}
		}
		resp, data = tc.target.request(t, http.MethodGet, "/v1/proposals/"+proposal.ProposalId, tc.target.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s read proposal after refusal status=%d body=%s", tc.name, resp.StatusCode, data)
		}
		var got apigen.Proposal
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != apigen.ProposalStatusPending {
			t.Errorf("%s proposal status after refusal = %q, want pending", tc.name, got.Status)
		}
	}

	// A foreign signature relabelled with the target's credential id passes the
	// session credential-id check and reaches signature verification; it is
	// refused with 403, appends nothing and leaves the proposal pending.
	for _, tc := range []struct {
		name   string
		signer *s235LiveInstall
		target *s235LiveInstall
	}{
		{"A signature relabelled as B credential approves B proposal", a, b},
		{"B signature relabelled as A credential approves A proposal", b, a},
	} {
		proposal := aProp
		if tc.target == b {
			proposal = bProp
		}
		if tc.signer.credentialID == tc.target.credentialID {
			t.Fatalf("%s and %s share a credential id", tc.signer.name, tc.target.name)
		}
		digest, err := base64.RawURLEncoding.DecodeString(proposal.Digest)
		if err != nil || len(digest) != 32 {
			t.Fatalf("%s proposal digest %q: %v", tc.name, proposal.Digest, err)
		}
		assertion, err := tc.signer.auth.GetAssertion("localhost", tc.target.origin, digest, webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		wire := s235WireAssertion(assertion)
		wire.CredentialId = tc.target.credentialID
		body, _ := json.Marshal(apigen.AssertionApprovalRequest{Assertion: wire})
		before := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local'`)
		resp, data := tc.target.request(t, http.MethodPost, "/v1/proposals/"+proposal.ProposalId+"/approve", "", body,
			map[string]string{"Origin": tc.target.origin},
			&http.Cookie{Name: api.SessionCookieName, Value: tc.target.sessionToken})
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s status=%d body=%s, want 403", tc.name, resp.StatusCode, data)
		}
		if got := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local'`); got != before {
			t.Errorf("%s appended events: %d -> %d", tc.name, before, got)
		}
		for _, marker := range []string{tc.signer.personID, tc.signer.credentialID} {
			if strings.Contains(string(data), marker) {
				t.Errorf("%s leaked %q: %s", tc.name, marker, data)
			}
		}
		resp, data = tc.target.request(t, http.MethodGet, "/v1/proposals/"+proposal.ProposalId, tc.target.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s read proposal after relabelled refusal status=%d body=%s", tc.name, resp.StatusCode, data)
		}
		var got apigen.Proposal
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != apigen.ProposalStatusPending {
			t.Errorf("%s proposal status after relabelled refusal = %q, want pending", tc.name, got.Status)
		}
	}

	// Positive control: the target's own key asserts the same proposal digest
	// with the same session and Origin, gets 200, and the proposal applies.
	for _, tc := range []struct {
		name     string
		target   *s235LiveInstall
		proposal apigen.Proposal
	}{
		{"A own key approves A proposal", a, aProp},
		{"B own key approves B proposal", b, bProp},
	} {
		digest, err := base64.RawURLEncoding.DecodeString(tc.proposal.Digest)
		if err != nil || len(digest) != 32 {
			t.Fatalf("%s proposal digest %q: %v", tc.name, tc.proposal.Digest, err)
		}
		assertion, err := tc.target.auth.GetAssertion("localhost", tc.target.origin, digest, webauthntest.Mutate{})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(apigen.AssertionApprovalRequest{Assertion: s235WireAssertion(assertion)})
		beforeApplied := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1 AND subject=$2`, facts.TypeProposalApplied, tc.proposal.ProposalId)
		beforePersons := tc.target.count(t, `SELECT count(*) FROM public.persons WHERE org_id='local'`)
		resp, data := tc.target.request(t, http.MethodPost, "/v1/proposals/"+tc.proposal.ProposalId+"/approve", "", body,
			map[string]string{"Origin": tc.target.origin},
			&http.Cookie{Name: api.SessionCookieName, Value: tc.target.sessionToken})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status=%d body=%s, want 200", tc.name, resp.StatusCode, data)
		}
		var got apigen.Proposal
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got.Status != apigen.ProposalStatusApplied {
			t.Errorf("%s proposal status = %q, want applied", tc.name, got.Status)
		}
		if got.Quorum.RequiredPeople != 1 || got.Quorum.ApprovedPeople != 1 || !got.Quorum.Satisfied {
			t.Errorf("%s quorum = %+v, want 1/1 satisfied", tc.name, got.Quorum)
		}
		if len(got.Approvals) != 1 || got.Approvals[0].PersonId != tc.target.personID || got.Approvals[0].CredentialId != tc.target.credentialID {
			t.Errorf("%s approvals = %+v, want own person/credential", tc.name, got.Approvals)
		}
		if after := tc.target.count(t, `SELECT count(*) FROM public.events WHERE org_id='local' AND type=$1 AND subject=$2`, facts.TypeProposalApplied, tc.proposal.ProposalId); after != beforeApplied+1 {
			t.Errorf("%s proposal.applied events %d -> %d, want +1", tc.name, beforeApplied, after)
		}
		if n := tc.target.count(t, `SELECT count(*) FROM public.persons WHERE org_id='local'`); n != beforePersons+1 {
			t.Errorf("%s applied persons %d -> %d, want +1", tc.name, beforePersons, n)
		}
		resp, data = tc.target.request(t, http.MethodGet, "/v1/proposals/"+tc.proposal.ProposalId, tc.target.readToken, nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s read applied proposal status=%d body=%s", tc.name, resp.StatusCode, data)
		}
		var readBack apigen.Proposal
		if err := json.Unmarshal(data, &readBack); err != nil {
			t.Fatal(err)
		}
		if readBack.Status != apigen.ProposalStatusApplied {
			t.Errorf("%s read-back proposal status = %q, want applied", tc.name, readBack.Status)
		}
	}
}
