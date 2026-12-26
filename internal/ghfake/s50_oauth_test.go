package ghfake_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/oauth2"
)

var s50PendingIDPattern = regexp.MustCompile(`name="pending_id" value="([^"]+)"`)

func s50HTTPNoRedirect(t *testing.T, method, rawURL string, headers map[string]string, body []byte) httpResult {
	t.Helper()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return httpResult{Status: resp.StatusCode, Header: resp.Header, Body: data}
}

func oauthTestConfig(env *ghfaketest.Env, clientID, secret, redirectURI string) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: secret,
		RedirectURL:  redirectURI,
		Endpoint:     env.OAuthEndpoint(),
	}
}

func manualAuthorizeURL(env *ghfaketest.Env, q url.Values) string {
	return env.URL + "/login/oauth/authorize?" + q.Encode()
}

func oauthBaseAuthorizeQuery(clientID, redirectURI, state, verifier string) url.Values {
	return url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
		"code_challenge_method": {"S256"},
	}
}

func getPendingID(t *testing.T, authURL string) string {
	t.Helper()
	res := s50HTTPNoRedirect(t, http.MethodGet, authURL, nil, nil)
	mustStatus(t, res, http.StatusOK)
	m := s50PendingIDPattern.FindSubmatch(res.Body)
	if m == nil {
		t.Fatalf("picker page has no pending_id: %s", res.Body)
	}
	return string(m[1])
}

func postPicker(t *testing.T, env *ghfaketest.Env, form url.Values) httpResult {
	t.Helper()
	return s50HTTPNoRedirect(t, http.MethodPost, env.URL+"/login/oauth/authorize", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, []byte(form.Encode()))
}

func newPendingID(t *testing.T, env *ghfaketest.Env, clientID, redirectURI, state string) string {
	t.Helper()
	verifier := oauth2.GenerateVerifier()
	q := oauthBaseAuthorizeQuery(clientID, redirectURI, state, verifier)
	return getPendingID(t, manualAuthorizeURL(env, q))
}

func issueOAuthCode(t *testing.T, env *ghfaketest.Env, clientID, redirectURI, login string) (code, verifier string) {
	t.Helper()
	verifier = oauth2.GenerateVerifier()
	q := oauthBaseAuthorizeQuery(clientID, redirectURI, "state-50", verifier)
	callback := env.OAuthSignIn(t, manualAuthorizeURL(env, q), login)
	code = callback.Query().Get("code")
	if code == "" {
		t.Fatalf("OAuth callback has no code: %s", callback)
	}
	return code, verifier
}

func postTokenForm(t *testing.T, env *ghfaketest.Env, form url.Values, headers map[string]string) httpResult {
	t.Helper()
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range headers {
		h[k] = v
	}
	return doHTTP(t, http.MethodPost, env.URL+"/login/oauth/access_token", h, []byte(form.Encode()))
}

func tokenForm(clientID, secret, code, redirectURI, verifier string) url.Values {
	return url.Values{
		"client_id":     {clientID},
		"client_secret": {secret},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
}

func stateOAuthTokenCount(t *testing.T, env *ghfaketest.Env) int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(env.Dir, "state.json"))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	var raw struct {
		Tokens map[string]json.RawMessage `json:"tokens"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("decode state.json: %v", err)
	}
	return len(raw.Tokens)
}

func expectOAuthRetrieveError(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("Exchange succeeded, want *oauth2.RetrieveError with code %q", wantCode)
	}
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) {
		t.Fatalf("error %v is not *oauth2.RetrieveError", err)
	}
	if re.ErrorCode != wantCode {
		t.Fatalf("RetrieveError.ErrorCode = %q, want %q (description=%q)", re.ErrorCode, wantCode, re.ErrorDescription)
	}
	if re.ErrorDescription == "" {
		t.Errorf("RetrieveError.ErrorDescription is empty for %s", wantCode)
	}
	if re.ErrorURI == "" {
		t.Errorf("RetrieveError.ErrorURI is empty for %s", wantCode)
	}
}

const omitVerifier = "\x00omit"

func exchangeExpectOAuthError(t *testing.T, env *ghfaketest.Env, clientID, secret, redirectURI, code, verifier, wantCode string) {
	t.Helper()
	before := stateOAuthTokenCount(t, env)
	cfg := oauthTestConfig(env, clientID, secret, redirectURI)
	var opts []oauth2.AuthCodeOption
	if verifier != omitVerifier {
		opts = append(opts, oauth2.VerifierOption(verifier))
	}
	_, err := cfg.Exchange(context.Background(), code, opts...)
	expectOAuthRetrieveError(t, err, wantCode)
	if got := stateOAuthTokenCount(t, env); got != before {
		t.Fatalf("token count changed from %d to %d after failed exchange", before, got)
	}
}

func validateResponseAgainstSlice(t *testing.T, op string, status int, body []byte) {
	t.Helper()
	sliceRaw, ops := loadSlice(t)
	loc, ok := ops[op]
	if !ok {
		t.Fatalf("operation %s not in slice", op)
	}
	responses, _ := loc.Op["responses"].(map[string]any)
	rawResp, ok := responses[strconv.Itoa(status)]
	if !ok {
		t.Fatalf("%s: status %d not in slice responses", op, status)
	}
	respObj, _ := resolveSliceRef(sliceRaw, rawResp).(map[string]any)
	content, _ := respObj["content"].(map[string]any)
	media, ok := content["application/json"].(map[string]any)
	if !ok {
		t.Fatalf("%s: status %d has no application/json response schema", op, status)
	}
	schemaMap, ok := media["schema"].(map[string]any)
	if !ok {
		t.Fatalf("%s: status %d schema is not an object", op, status)
	}
	docVal, err := jsonschema.UnmarshalJSON(bytes.NewReader(ghfake.SpecSliceForTest()))
	if err != nil {
		t.Fatalf("decode slice for validator: %v", err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(sliceResourceID, docVal); err != nil {
		t.Fatalf("add slice resource: %v", err)
	}
	encoded, err := json.Marshal(absolutizeRefs(schemaMap, sliceResourceID))
	if err != nil {
		t.Fatalf("marshal schema: %v", err)
	}
	val, err := jsonschema.UnmarshalJSON(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("decode schema: %v", err)
	}
	const schemaURL = "https://ghfake.test/s50-response"
	if err := compiler.AddResource(schemaURL, val); err != nil {
		t.Fatalf("add schema: %v", err)
	}
	sch, err := compiler.Compile(schemaURL)
	if err != nil {
		t.Fatalf("compile schema: %v", err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if err := sch.Validate(value); err != nil {
		t.Fatalf("response does not validate against %s: %v; body=%s", op, err, body)
	}
}

// ---- S-50-1 ----

func TestS_50_1_OAuthSignInFlow(t *testing.T) {
	env := startEnv(t)
	alice, _ := env.User(t, "alice")
	bob, _ := env.User(t, "bob")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	const (
		cb      = "http://127.0.0.1:1/oauth/callback"
		cbQuery = "http://127.0.0.1:1/oauth/callback?keep=me&x=2"
	)
	clientID, secret := env.EnableOAuth(t, app, []string{cb, cbQuery})

	verifier := oauth2.GenerateVerifier()
	state := "a+b/c=d%e f"
	cfg := oauthTestConfig(env, clientID, secret, cb)
	authURL := cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(verifier), oauth2.SetAuthURLParam("login", "bob"))

	res := s50HTTPNoRedirect(t, http.MethodGet, authURL, nil, nil)
	mustStatus(t, res, http.StatusOK)
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if got := res.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := res.Header.Get("Content-Security-Policy"); got != "default-src 'none'; form-action 'self' http://127.0.0.1:1" {
		t.Errorf("Content-Security-Policy = %q", got)
	}
	if !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
		t.Errorf("Content-Type = %q, want text/html", res.Header.Get("Content-Type"))
	}
	page := string(res.Body)
	for _, want := range []string{
		`name="pending_id"`,
		`name="login" value="alice"`,
		`name="login" value="bob" autofocus data-selected="true"`,
		`name="cancel"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("picker page missing %s:\n%s", want, page)
		}
	}
	if strings.Contains(page, `name="login" value="alice" autofocus`) {
		t.Errorf("picker preselected alice despite login hint bob")
	}
	if strings.Contains(strings.ToLower(page), "script") {
		t.Errorf("picker page contains script, want no JS")
	}

	callback := env.OAuthSignIn(t, authURL, "bob")
	if callback.Scheme != "http" || callback.Host != "127.0.0.1:1" || callback.Path != "/oauth/callback" {
		t.Fatalf("callback = %s, want registered redirect URI", callback)
	}
	if got := callback.Query().Get("state"); got != state {
		t.Fatalf("callback state = %q, want %q", got, state)
	}
	code := callback.Query().Get("code")
	if code == "" {
		t.Fatal("callback has no code")
	}

	tok, err := cfg.Exchange(context.Background(), code, oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if !strings.HasPrefix(tok.AccessToken, "ghu_") {
		t.Errorf("access token = %q, want ghu_ prefix", tok.AccessToken)
	}
	if tok.TokenType != "bearer" {
		t.Errorf("token_type = %q, want bearer", tok.TokenType)
	}
	if tok.RefreshToken != "" {
		t.Errorf("refresh_token = %q, want none", tok.RefreshToken)
	}
	if scope, ok := tok.Extra("scope").(string); !ok || scope != "" {
		t.Errorf("scope = %#v, want empty string", tok.Extra("scope"))
	}

	ctx := context.Background()
	ghB := env.Client(t, tok.AccessToken)
	meB, _, err := ghB.Users.Get(ctx, "")
	if err != nil {
		t.Fatalf("Users.Get with ghu_ token: %v", err)
	}
	if meB.GetID() != bob.ID || meB.GetLogin() != bob.Login {
		t.Errorf("GET /user = id %d login %q, want id %d login %q", meB.GetID(), meB.GetLogin(), bob.ID, bob.Login)
	}
	userRes := doAPI(t, env, "GET", "/user", tok.AccessToken, nil, nil)
	mustStatus(t, userRes, http.StatusOK)
	validateResponseAgainstSlice(t, "users/get-authenticated", http.StatusOK, userRes.Body)

	// A second user signs in and gets their own identity.
	aliceTokStr := oauthSignInAndToken(t, env, clientID, secret, cb, "alice")
	meA, _, err := env.Client(t, aliceTokStr).Users.Get(ctx, "")
	if err != nil {
		t.Fatalf("Users.Get for alice: %v", err)
	}
	if meA.GetID() != alice.ID || meA.GetLogin() != alice.Login {
		t.Errorf("alice GET /user = id %d login %q, want id %d login %q", meA.GetID(), meA.GetLogin(), alice.ID, alice.Login)
	}
	if meA.GetID() == meB.GetID() {
		t.Errorf("two users got the same id %d", meA.GetID())
	}

	// Form-encoded token response parses and has an explicit empty scope.
	formCode, formVerifier := issueOAuthCode(t, env, clientID, cb, "bob")
	formRes := postTokenForm(t, env, tokenForm(clientID, secret, formCode, cb, formVerifier), nil)
	mustStatus(t, formRes, http.StatusOK)
	if ct := formRes.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		t.Errorf("form token Content-Type = %q", ct)
	}
	vals, err := url.ParseQuery(string(formRes.Body))
	if err != nil {
		t.Fatalf("parse form token response: %v; body=%s", err, formRes.Body)
	}
	if !strings.HasPrefix(vals.Get("access_token"), "ghu_") {
		t.Errorf("form access_token = %q, want ghu_", vals.Get("access_token"))
	}
	if vals.Get("token_type") != "bearer" {
		t.Errorf("form token_type = %q, want bearer", vals.Get("token_type"))
	}
	if scopes, ok := vals["scope"]; !ok || len(scopes) != 1 || scopes[0] != "" {
		t.Errorf("form scope = %#v, want present and empty", vals["scope"])
	}
	if vals.Get("refresh_token") != "" {
		t.Errorf("form refresh_token = %q, want none", vals.Get("refresh_token"))
	}

	// JSON token response parses too.
	jsonCode, jsonVerifier := issueOAuthCode(t, env, clientID, cb, "bob")
	jsonRes := postTokenForm(t, env, tokenForm(clientID, secret, jsonCode, cb, jsonVerifier), map[string]string{
		"Accept": "application/json",
	})
	mustStatus(t, jsonRes, http.StatusOK)
	if ct := jsonRes.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("JSON token Content-Type = %q", ct)
	}
	var jsonVals map[string]any
	decodeJSON(t, jsonRes.Body, &jsonVals)
	if tokStr, _ := jsonVals["access_token"].(string); !strings.HasPrefix(tokStr, "ghu_") {
		t.Errorf("JSON access_token = %#v, want ghu_", jsonVals["access_token"])
	}
	if jsonVals["token_type"] != "bearer" {
		t.Errorf("JSON token_type = %#v, want bearer", jsonVals["token_type"])
	}
	if scope, ok := jsonVals["scope"]; !ok || scope != "" {
		t.Errorf("JSON scope = %#v, want present and empty", jsonVals["scope"])
	}
	if _, ok := jsonVals["refresh_token"]; ok {
		t.Errorf("JSON response has refresh_token")
	}

	// HTTP Basic client authentication on the token endpoint also works.
	basicCode, basicVerifier := issueOAuthCode(t, env, clientID, cb, "alice")
	basicAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+secret))
	basicForm := url.Values{
		"code":          {basicCode},
		"redirect_uri":  {cb},
		"code_verifier": {basicVerifier},
	}
	basicRes := postTokenForm(t, env, basicForm, map[string]string{"Authorization": basicAuth})
	mustStatus(t, basicRes, http.StatusOK)
	basicVals, err := url.ParseQuery(string(basicRes.Body))
	if err != nil {
		t.Fatalf("parse Basic-auth token response: %v; body=%s", err, basicRes.Body)
	}
	if !strings.HasPrefix(basicVals.Get("access_token"), "ghu_") {
		t.Errorf("Basic-auth access_token = %q, want ghu_", basicVals.Get("access_token"))
	}

	// A registered callback with an existing query string keeps it.
	cfgQuery := oauthTestConfig(env, clientID, secret, cbQuery)
	verifierQ := oauth2.GenerateVerifier()
	authURLQ := cfgQuery.AuthCodeURL("state-q", oauth2.S256ChallengeOption(verifierQ))
	callbackQ := env.OAuthSignIn(t, authURLQ, "alice")
	if got := callbackQ.Query().Get("keep"); got != "me" {
		t.Errorf("callback existing query keep = %q, want me", got)
	}
	if got := callbackQ.Query().Get("x"); got != "2" {
		t.Errorf("callback existing query x = %q, want 2", got)
	}
	if got := callbackQ.Query().Get("state"); got != "state-q" {
		t.Errorf("callback query state = %q, want state-q", got)
	}
	codeQ := callbackQ.Query().Get("code")
	if codeQ == "" {
		t.Fatal("callback with query has no code")
	}
	if _, err := cfgQuery.Exchange(context.Background(), codeQ, oauth2.VerifierOption(verifierQ)); err != nil {
		t.Fatalf("Exchange with query callback: %v", err)
	}
}

// ---- S-50-2 ----

func TestS_50_2_OAuthRefusals(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := newTestClock(base)
	env := startEnvAt(t, clock)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	const cb = "http://127.0.0.1:1/oauth/callback"
	clientID, secret := env.EnableOAuth(t, app, []string{cb})
	unconfigured := env.NewApp(t, ghfaketest.DesignPermissions())

	t.Run("authorize refusals", func(t *testing.T) {
		verifier := oauth2.GenerateVerifier()
		challenge := oauth2.S256ChallengeFromVerifier(verifier)
		baseQ := func() url.Values {
			return oauthBaseAuthorizeQuery(clientID, cb, "state-ok", verifier)
		}
		cases := []struct {
			name   string
			mutate func(url.Values)
			want   int
		}{
			{"unknown client_id", func(q url.Values) { q.Set("client_id", "Iv1.unknown") }, http.StatusNotFound},
			{"oauth not configured", func(q url.Values) { q.Set("client_id", unconfigured.ClientID) }, http.StatusNotFound},
			{"redirect missing", func(q url.Values) { q.Del("redirect_uri") }, http.StatusBadRequest},
			{"redirect trailing slash", func(q url.Values) { q.Set("redirect_uri", cb+"/") }, http.StatusBadRequest},
			{"redirect different port", func(q url.Values) { q.Set("redirect_uri", "http://127.0.0.1:2/oauth/callback") }, http.StatusBadRequest},
			{"redirect scheme", func(q url.Values) { q.Set("redirect_uri", "https://127.0.0.1:1/oauth/callback") }, http.StatusBadRequest},
			{"redirect path case", func(q url.Values) { q.Set("redirect_uri", "http://127.0.0.1:1/OAuth/callback") }, http.StatusBadRequest},
			{"redirect extra query", func(q url.Values) { q.Set("redirect_uri", cb+"?extra=1") }, http.StatusBadRequest},
			{"redirect fragment", func(q url.Values) { q.Set("redirect_uri", cb+"#frag") }, http.StatusBadRequest},
			{"state missing", func(q url.Values) { q.Del("state") }, http.StatusBadRequest},
			{"state empty", func(q url.Values) { q.Set("state", "") }, http.StatusBadRequest},
			{"state too long", func(q url.Values) { q.Set("state", strings.Repeat("a", 1025)) }, http.StatusBadRequest},
			{"state control char", func(q url.Values) { q.Set("state", "line\nbreak") }, http.StatusBadRequest},
			{"state DEL", func(q url.Values) { q.Set("state", "abc\x7f") }, http.StatusBadRequest},
			{"challenge missing", func(q url.Values) { q.Del("code_challenge") }, http.StatusBadRequest},
			{"challenge too short", func(q url.Values) { q.Set("code_challenge", challenge[:42]) }, http.StatusBadRequest},
			{"challenge too long", func(q url.Values) { q.Set("code_challenge", challenge+"A") }, http.StatusBadRequest},
			{"challenge bad alphabet", func(q url.Values) { q.Set("code_challenge", "!"+challenge[1:]) }, http.StatusBadRequest},
			{"method plain", func(q url.Values) { q.Set("code_challenge_method", "plain") }, http.StatusBadRequest},
			{"method missing", func(q url.Values) { q.Del("code_challenge_method") }, http.StatusBadRequest},
		}
		before := stateOAuthTokenCount(t, env)
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				q := baseQ()
				tc.mutate(q)
				res := s50HTTPNoRedirect(t, http.MethodGet, manualAuthorizeURL(env, q), nil, nil)
				if res.Status != tc.want {
					t.Fatalf("status = %d, want %d; body=%s", res.Status, tc.want, res.Body)
				}
				if loc := res.Header.Get("Location"); loc != "" {
					t.Fatalf("authorize refusal redirected to %q", loc)
				}
				if !strings.Contains(res.Header.Get("Content-Type"), "text/html") {
					t.Errorf("Content-Type = %q, want text/html error page", res.Header.Get("Content-Type"))
				}
				if strings.Contains(string(res.Body), "code=") {
					t.Errorf("error page leaked a code: %s", res.Body)
				}
			})
		}
		if got := stateOAuthTokenCount(t, env); got != before {
			t.Errorf("token count changed from %d to %d after authorize refusals", before, got)
		}
	})

	t.Run("scope is ignored and never granted", func(t *testing.T) {
		verifier := oauth2.GenerateVerifier()
		q := oauthBaseAuthorizeQuery(clientID, cb, "state-scope", verifier)
		q.Set("scope", "repo")
		callback := env.OAuthSignIn(t, manualAuthorizeURL(env, q), "alice")
		if got := callback.Query().Get("scope"); got != "" {
			t.Errorf("callback has scope = %q", got)
		}
		code := callback.Query().Get("code")
		res := postTokenForm(t, env, tokenForm(clientID, secret, code, cb, verifier), nil)
		mustStatus(t, res, http.StatusOK)
		vals, err := url.ParseQuery(string(res.Body))
		if err != nil {
			t.Fatalf("parse token response: %v", err)
		}
		if scopes, ok := vals["scope"]; !ok || len(scopes) != 1 || scopes[0] != "" {
			t.Errorf("scope = %#v, want present and empty even when scope=repo requested", vals["scope"])
		}
	})

	t.Run("picker refusals and cancel", func(t *testing.T) {
		before := stateOAuthTokenCount(t, env)
		expectPickerBad := func(t *testing.T, res httpResult) {
			t.Helper()
			if res.Status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", res.Status, res.Body)
			}
			if loc := res.Header.Get("Location"); loc != "" {
				t.Fatalf("picker refusal redirected to %q", loc)
			}
			if strings.Contains(string(res.Body), "code=") {
				t.Errorf("picker refusal leaked a code: %s", res.Body)
			}
		}

		t.Run("forged pending id", func(t *testing.T) {
			res := postPicker(t, env, url.Values{"pending_id": {"forged"}, "login": {"alice"}})
			expectPickerBad(t, res)
		})

		t.Run("expired pending id", func(t *testing.T) {
			pending := newPendingID(t, env, clientID, cb, "state-exp")
			clock.Set(base.Add(10*time.Minute + time.Second))
			res := postPicker(t, env, url.Values{"pending_id": {pending}, "login": {"alice"}})
			clock.Set(base)
			expectPickerBad(t, res)
		})

		t.Run("reused pending id", func(t *testing.T) {
			pending := newPendingID(t, env, clientID, cb, "state-reuse")
			first := postPicker(t, env, url.Values{"pending_id": {pending}, "login": {"alice"}})
			if first.Status != http.StatusFound {
				t.Fatalf("first picker POST status = %d, want 302; body=%s", first.Status, first.Body)
			}
			loc, err := url.Parse(first.Header.Get("Location"))
			if err != nil || loc.Query().Get("code") == "" {
				t.Fatalf("first picker POST Location = %q, want code", first.Header.Get("Location"))
			}
			second := postPicker(t, env, url.Values{"pending_id": {pending}, "login": {"alice"}})
			expectPickerBad(t, second)
		})

		t.Run("unknown login", func(t *testing.T) {
			pending := newPendingID(t, env, clientID, cb, "state-unknown")
			res := postPicker(t, env, url.Values{"pending_id": {pending}, "login": {"ghost"}})
			expectPickerBad(t, res)
			// The pending id is consumed even on an unknown login.
			again := postPicker(t, env, url.Values{"pending_id": {pending}, "login": {"alice"}})
			expectPickerBad(t, again)
		})

		t.Run("cancel", func(t *testing.T) {
			pending := newPendingID(t, env, clientID, cb, "state-cancel")
			res := postPicker(t, env, url.Values{"pending_id": {pending}, "cancel": {"1"}})
			if res.Status != http.StatusFound {
				t.Fatalf("cancel status = %d, want 302; body=%s", res.Status, res.Body)
			}
			loc, err := url.Parse(res.Header.Get("Location"))
			if err != nil {
				t.Fatalf("parse cancel Location: %v", err)
			}
			q := loc.Query()
			if q.Get("error") != "access_denied" {
				t.Errorf("cancel error = %q, want access_denied", q.Get("error"))
			}
			if q.Get("error_description") == "" {
				t.Errorf("cancel error_description is empty")
			}
			if q.Get("state") != "state-cancel" {
				t.Errorf("cancel state = %q, want state-cancel", q.Get("state"))
			}
			if q.Get("code") != "" {
				t.Errorf("cancel returned a code: %q", q.Get("code"))
			}
		})
		if got := stateOAuthTokenCount(t, env); got != before {
			t.Errorf("token count changed from %d to %d after picker refusals", before, got)
		}
	})

	t.Run("token refusals", func(t *testing.T) {
		t.Run("wrong verifier", func(t *testing.T) {
			code, _ := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, oauth2.GenerateVerifier(), "bad_verification_code")
		})
		t.Run("missing verifier", func(t *testing.T) {
			code, _ := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, omitVerifier, "bad_verification_code")
		})
		t.Run("other request verifier", func(t *testing.T) {
			code, _ := issueOAuthCode(t, env, clientID, cb, "alice")
			otherCode, otherVerifier := issueOAuthCode(t, env, clientID, cb, "alice")
			_ = otherCode
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, otherVerifier, "bad_verification_code")
		})
		t.Run("code reused after success", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			cfg := oauthTestConfig(env, clientID, secret, cb)
			if _, err := cfg.Exchange(context.Background(), code, oauth2.VerifierOption(verifier)); err != nil {
				t.Fatalf("first Exchange: %v", err)
			}
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, verifier, "bad_verification_code")
		})
		t.Run("code reused after failed attempt", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, oauth2.GenerateVerifier(), "bad_verification_code")
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, verifier, "bad_verification_code")
		})
		t.Run("expired code", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			clock.Set(base.Add(10*time.Minute + time.Second))
			exchangeExpectOAuthError(t, env, clientID, secret, cb, code, verifier, "bad_verification_code")
			clock.Set(base)
		})
		t.Run("code from another App", func(t *testing.T) {
			appB := env.NewApp(t, ghfaketest.DesignPermissions())
			clientIDB, secretB := env.EnableOAuth(t, appB, []string{cb})
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientIDB, secretB, cb, code, verifier, "bad_verification_code")
		})
		t.Run("wrong secret", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, "wrong-secret", cb, code, verifier, "incorrect_client_credentials")
		})
		t.Run("unknown client id", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, "Iv1.unknown", secret, cb, code, verifier, "incorrect_client_credentials")
		})
		t.Run("redirect uri missing", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, secret, "", code, verifier, "redirect_uri_mismatch")
		})
		t.Run("redirect uri different", func(t *testing.T) {
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, secret, cb+"/x", code, verifier, "redirect_uri_mismatch")
		})
		t.Run("GET token endpoint", func(t *testing.T) {
			before := stateOAuthTokenCount(t, env)
			res := s50HTTPNoRedirect(t, http.MethodGet, env.URL+"/login/oauth/access_token", nil, nil)
			if res.Status != http.StatusNotFound {
				t.Fatalf("GET token endpoint status = %d, want 404; body=%s", res.Status, res.Body)
			}
			if strings.Contains(string(res.Body), "ghu_") {
				t.Errorf("GET token endpoint returned a token: %s", res.Body)
			}
			if got := stateOAuthTokenCount(t, env); got != before {
				t.Errorf("token count changed from %d to %d on GET", before, got)
			}
			res = s50HTTPNoRedirect(t, http.MethodPut, env.URL+"/login/oauth/access_token", nil, nil)
			if res.Status != http.StatusNotFound {
				t.Errorf("PUT token endpoint status = %d, want 404", res.Status)
			}
		})
		t.Run("old secret after rotation", func(t *testing.T) {
			oldSecret := secret
			newID, newSecret := env.EnableOAuth(t, app, []string{cb})
			if newID != clientID {
				t.Fatalf("rotation changed client_id to %q", newID)
			}
			if newSecret == oldSecret {
				t.Fatal("rotation returned the same secret")
			}
			code, verifier := issueOAuthCode(t, env, clientID, cb, "alice")
			exchangeExpectOAuthError(t, env, clientID, oldSecret, cb, code, verifier, "incorrect_client_credentials")
			secret = newSecret
		})
	})

	t.Run("ghu token limits and revocation", func(t *testing.T) {
		ghuToken := oauthSignInAndToken(t, env, clientID, secret, cb, "alice")
		ctx := context.Background()

		get := func(t *testing.T, token string) httpResult {
			t.Helper()
			return doAPI(t, env, "GET", "/user", token, nil, nil)
		}
		assertRefusedIntegration := func(t *testing.T, res httpResult) {
			t.Helper()
			if res.Status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body=%s", res.Status, res.Body)
			}
			var body struct {
				Message string `json:"message"`
			}
			decodeJSON(t, res.Body, &body)
			if body.Message != "Resource not accessible by integration" {
				t.Errorf("message = %q, want Resource not accessible by integration", body.Message)
			}
		}

		if res := get(t, ghuToken); res.Status != http.StatusOK {
			t.Fatalf("GET /user with ghu_ token status = %d; body=%s", res.Status, res.Body)
		}
		assertRefusedIntegration(t, doAPI(t, env, "GET", "/repos/acme/r1", ghuToken, nil, nil))
		assertRefusedIntegration(t, doAPI(t, env, "POST", "/orgs/acme/repos", ghuToken, nil, map[string]any{
			"name": "nope", "private": true,
		}))

		// Token expires after 8 hours.
		clock.Set(base.Add(8*time.Hour + time.Second))
		expired := get(t, ghuToken)
		clock.Set(base)
		if expired.Status != http.StatusUnauthorized {
			t.Fatalf("expired ghu_ token status = %d, want 401; body=%s", expired.Status, expired.Body)
		}
		var errBody struct {
			Message string `json:"message"`
		}
		decodeJSON(t, expired.Body, &errBody)
		if errBody.Message != "Bad credentials" {
			t.Errorf("expired token message = %q, want Bad credentials", errBody.Message)
		}

		origin, err := url.Parse(env.URL)
		if err != nil {
			t.Fatal(err)
		}
		revoke := func(id, pass, targetID, token string) (*github.Response, error) {
			httpClient := &http.Client{Transport: &github.BasicAuthTransport{
				Username:       id,
				Password:       pass,
				AllowedOrigins: []*url.URL{origin},
			}}
			gh, err := github.NewClient(
				github.WithHTTPClient(httpClient),
				github.WithEnterpriseURLs(env.APIURL, env.APIURL),
			)
			if err != nil {
				t.Fatalf("github.NewClient for revoke: %v", err)
			}
			return gh.Authorizations.Revoke(ctx, targetID, token)
		}
		expectRevokeRefused := func(t *testing.T, resp *github.Response, err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("Revoke succeeded, want refusal")
			}
			var ghErr *github.ErrorResponse
			if errors.As(err, &ghErr) {
				if ghErr.Response == nil || ghErr.Response.StatusCode != http.StatusNotFound {
					t.Fatalf("Revoke error status = %v, want 404", ghErr.Response)
				}
			} else if resp == nil || resp.StatusCode != http.StatusNotFound {
				t.Fatalf("Revoke error = %v, want 404", err)
			}
		}

		// Bad Basic credentials are refused and leave the token working.
		resp, err := revoke(clientID, "wrong-secret", clientID, ghuToken)
		expectRevokeRefused(t, resp, err)
		if res := get(t, ghuToken); res.Status != http.StatusOK {
			t.Fatalf("token after bad-credential revoke status = %d; body=%s", res.Status, res.Body)
		}

		// Another App's token is refused and still works.
		appB := env.NewApp(t, ghfaketest.DesignPermissions())
		clientIDB, secretB := env.EnableOAuth(t, appB, []string{cb})
		tokenB := oauthSignInAndToken(t, env, clientIDB, secretB, cb, "bob")
		resp, err = revoke(clientID, secret, clientID, tokenB)
		expectRevokeRefused(t, resp, err)
		if res := get(t, tokenB); res.Status != http.StatusOK {
			t.Fatalf("App B token after cross-app revoke status = %d; body=%s", res.Status, res.Body)
		}

		// Valid revoke deletes the token.
		resp, err = revoke(clientID, secret, clientID, ghuToken)
		if err != nil {
			t.Fatalf("Revoke: %v", err)
		}
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("Revoke status = %d, want 204", resp.StatusCode)
		}
		after := get(t, ghuToken)
		if after.Status != http.StatusUnauthorized {
			t.Fatalf("GET /user after revoke status = %d, want 401; body=%s", after.Status, after.Body)
		}
		decodeJSON(t, after.Body, &errBody)
		if errBody.Message != "Bad credentials" {
			t.Errorf("after revoke message = %q, want Bad credentials", errBody.Message)
		}
	})
}

func TestS_50_2_OAuthPersistence(t *testing.T) {
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	cfg := ghfake.Config{StateDir: dir, Now: func() time.Time { return base }}
	env := startEnvConfig(t, cfg)
	env.User(t, "alice")
	env.User(t, "bob")
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	const cb = "http://127.0.0.1:1/oauth/callback"
	clientID, secret := env.EnableOAuth(t, app, []string{cb})

	// A code issued before the restart is never exchanged.
	codeBefore, verifierBefore := issueOAuthCode(t, env, clientID, cb, "alice")
	activeToken := oauthSignInAndToken(t, env, clientID, secret, cb, "alice")
	revokedToken := oauthSignInAndToken(t, env, clientID, secret, cb, "bob")

	origin, _ := url.Parse(env.URL)
	revokeClient, err := github.NewClient(
		github.WithHTTPClient(&http.Client{Transport: &github.BasicAuthTransport{
			Username:       clientID,
			Password:       secret,
			AllowedOrigins: []*url.URL{origin},
		}}),
		github.WithEnterpriseURLs(env.APIURL, env.APIURL),
	)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := revokeClient.Authorizations.Revoke(context.Background(), clientID, revokedToken)
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke before restart: resp=%v err=%v", resp, err)
	}

	stateBytes, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	for name, secretVal := range map[string]string{
		"client secret": secret,
		"issued code":   codeBefore,
		"code verifier": verifierBefore,
		"active token":  activeToken,
		"revoked token": revokedToken,
	} {
		if bytes.Contains(stateBytes, []byte(secretVal)) {
			t.Errorf("state.json contains plaintext %s", name)
		}
	}
	if bytes.Contains(stateBytes, []byte("ghu_")) {
		t.Errorf("state.json contains a ghu_ token")
	}

	if err := env.Fake.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	env2 := startEnvConfig(t, cfg)

	// The client secret still works after reopen.
	newCode, newVerifier := issueOAuthCode(t, env2, clientID, cb, "alice")
	cfg2 := oauthTestConfig(env2, clientID, secret, cb)
	tok, err := cfg2.Exchange(context.Background(), newCode, oauth2.VerifierOption(newVerifier))
	if err != nil {
		t.Fatalf("Exchange after reopen: %v", err)
	}
	if !strings.HasPrefix(tok.AccessToken, "ghu_") {
		t.Errorf("token after reopen = %q, want ghu_", tok.AccessToken)
	}
	// The pre-restart code was lost from memory and is refused.
	_, err = cfg2.Exchange(context.Background(), codeBefore, oauth2.VerifierOption(verifierBefore))
	expectOAuthRetrieveError(t, err, "bad_verification_code")
	// The persisted active token works and the revoked one stays revoked.
	if res := doAPI(t, env2, "GET", "/user", activeToken, nil, nil); res.Status != http.StatusOK {
		t.Errorf("active token after reopen status = %d; body=%s", res.Status, res.Body)
	}
	if res := doAPI(t, env2, "GET", "/user", revokedToken, nil, nil); res.Status != http.StatusUnauthorized {
		t.Errorf("revoked token after reopen status = %d, want 401; body=%s", res.Status, res.Body)
	}
}

// ---- S-50-3 ----

func TestS_50_3_ExistingSurfaceUnchanged(t *testing.T) {
	t.Run("ghp tokens and GET /user", func(t *testing.T) {
		env := startEnv(t)
		env.CreateOrg(t, "acme")
		alice, aliceToken := env.User(t, "alice")
		env.SetOrgRole(t, "alice", "acme", "owner")
		env.CreateRepo(t, "acme", "r1", true)
		if !strings.HasPrefix(aliceToken, "ghp_") {
			t.Fatalf("control token = %q, want ghp_", aliceToken)
		}
		res := doAPI(t, env, "GET", "/user", aliceToken, nil, nil)
		mustStatus(t, res, http.StatusOK)
		var body struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
		}
		decodeJSON(t, res.Body, &body)
		if body.ID != alice.ID || body.Login != alice.Login {
			t.Errorf("GET /user = %+v, want id %d login %q", body, alice.ID, alice.Login)
		}
		repoRes := doAPI(t, env, "GET", "/repos/acme/r1", aliceToken, nil, nil)
		mustStatus(t, repoRes, http.StatusOK)
		me, _, err := env.Client(t, aliceToken).Users.Get(context.Background(), "")
		if err != nil || me.GetID() != alice.ID || me.GetLogin() != alice.Login {
			t.Errorf("go-github Users.Get = %+v err=%v", me, err)
		}
	})

	t.Run("older state.json without new fields loads", func(t *testing.T) {
		base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
		dir := t.TempDir()
		cfg := ghfake.Config{StateDir: dir, Now: func() time.Time { return base }}
		env := startEnvConfig(t, cfg)
		env.User(t, "alice")
		app := env.NewApp(t, ghfaketest.DesignPermissions())
		const cb = "http://127.0.0.1:1/oauth/callback"
		env.EnableOAuth(t, app, []string{cb})
		if err := env.Fake.Close(); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dir, "state.json")
		data, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		apps, _ := doc["apps"].(map[string]any)
		if len(apps) == 0 {
			t.Fatal("state.json has no apps")
		}
		for _, raw := range apps {
			if am, ok := raw.(map[string]any); ok {
				delete(am, "client_secret_hash")
				delete(am, "callback_urls")
			}
		}
		oldData, err := json.MarshalIndent(doc, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, oldData, 0o600); err != nil {
			t.Fatal(err)
		}
		env2 := startEnvConfig(t, cfg)
		// The app has OAuth unconfigured until configured again.
		q := oauthBaseAuthorizeQuery(app.ClientID, cb, "s", oauth2.GenerateVerifier())
		res := s50HTTPNoRedirect(t, http.MethodGet, manualAuthorizeURL(env2, q), nil, nil)
		if res.Status != http.StatusNotFound {
			t.Errorf("authorize on old-state app status = %d, want 404", res.Status)
		}
		if _, _, err := env2.Fake.ConfigureOAuth(app.ID, []string{cb}); err != nil {
			t.Errorf("ConfigureOAuth after loading old state: %v", err)
		}
	})

	t.Run("repo login/oauth over smart HTTP", func(t *testing.T) {
		env := startEnv(t)
		env.CreateOrg(t, "login")
		env.User(t, "alice")
		env.SetOrgRole(t, "alice", "login", "owner")
		env.CreateRepo(t, "login", "oauth", true)
		sha := env.Push(t, "alice", "login", "oauth", "main", map[string]any{
			"README.md": "hello\n",
		}, "initial commit")
		if sha == "" {
			t.Fatal("empty push sha")
		}
		token := env.Token(t, "alice")
		work := t.TempDir()
		home := t.TempDir()
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
		cloneDir := filepath.Join(work, "clone")
		cmd := exec.Command("git", "clone", "-q", env.GitURL+"login/oauth.git", cloneDir)
		cmd.Env = []string{
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"HOME=" + home,
			"GIT_TERMINAL_PROMPT=0",
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: " + auth,
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git clone login/oauth.git: %v\n%s", err, out)
		}
		got, err := os.ReadFile(filepath.Join(cloneDir, "README.md"))
		if err != nil {
			t.Fatalf("read cloned README: %v", err)
		}
		if string(got) != "hello\n" {
			t.Errorf("cloned README = %q, want %q", got, "hello\n")
		}
	})
}
