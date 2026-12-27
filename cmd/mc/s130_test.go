package main

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage/sopsagetest"
)

// cmd/mc CLI tests run under the race detector in CI on main pushes, where
// manifest conversion, key generation, SOPS sealing and keyslot setup take
// much longer than in a normal build. These are generous upper bounds for
// waits that return as soon as the expected output or exit arrives.
const (
	cliTestWaitTimeout     = 120 * time.Second
	cliTestFlowTimeoutSecs = "120"
)

type s130SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *s130SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *s130SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type s130Run struct {
	stdout *s130SyncBuffer
	stderr *s130SyncBuffer
	done   chan struct{}
	code   int
}

func s130StartCLI(args []string) *s130Run {
	r := &s130Run{stdout: &s130SyncBuffer{}, stderr: &s130SyncBuffer{}, done: make(chan struct{})}
	go func() {
		r.code = run(append([]string{"init", "github"}, args...), r.stdout, r.stderr)
		close(r.done)
	}()
	return r
}

func (r *s130Run) waitPattern(t *testing.T, pattern *regexp.Regexp, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if m := pattern.FindStringSubmatch(r.stderr.String()); m != nil {
			return m
		}
		select {
		case <-r.done:
			if m := pattern.FindStringSubmatch(r.stderr.String()); m != nil {
				return m
			}
			t.Fatalf("mc init github exited early (code %d) before pattern %q\nstdout: %s\nstderr: %s", r.code, pattern, r.stdout.String(), r.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for stderr pattern %q\nstdout: %s\nstderr: %s", pattern, r.stdout.String(), r.stderr.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *s130Run) waitDone(t *testing.T, timeout time.Duration) int {
	t.Helper()
	select {
	case <-r.done:
		return r.code
	case <-time.After(timeout):
		t.Fatalf("mc init github did not exit\nstdout: %s\nstderr: %s", r.stdout.String(), r.stderr.String())
		return -1
	}
}

type s130Env struct {
	env            *ghfaketest.Env
	signerID       sopsagetest.Identity
	signerRecovery sopsagetest.Identity
	appID          sopsagetest.Identity
	appRecovery    sopsagetest.Identity
	secretsDir     string
	hintPath       string
	adminTokenPath string
	adminToken     string
	origin         string
	repos          []string
}

func s130NewEnv(t *testing.T, plan string, repoNames []string, withAdminFile bool) *s130Env {
	t.Helper()
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	for _, name := range repoNames {
		env.CreateRepo(t, "acme", name, true)
		env.Push(t, "alice", "acme", name, "main", map[string]any{"README.md": "base\n"}, "base")
	}
	if plan != "" && plan != "team" {
		if err := env.Fake.SetOrgPlan("acme", plan); err != nil {
			t.Fatal(err)
		}
	}
	e := &s130Env{
		env:            env,
		signerID:       sopsagetest.NewIdentity(t),
		signerRecovery: sopsagetest.NewIdentity(t),
		appID:          sopsagetest.NewIdentity(t),
		appRecovery:    sopsagetest.NewIdentity(t),
		secretsDir:     filepath.Join(t.TempDir(), "secrets"),
		hintPath:       filepath.Join(t.TempDir(), "github-app.json"),
		origin:         "http://127.0.0.1:43210",
		repos:          repoNames,
	}
	if withAdminFile {
		token := env.Token(t, "alice")
		e.adminToken = token
		e.adminTokenPath = filepath.Join(t.TempDir(), "admin.token")
		if err := os.WriteFile(e.adminTokenPath, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(e.adminTokenPath, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("MC_GITHUB_API_URL", env.APIURL)
	t.Setenv("MC_GITHUB_WEB_URL", env.URL)
	return e
}

func (e *s130Env) args(extra ...string) []string {
	args := []string{
		"--org", "acme",
		"--origin", e.origin,
		"--secrets-dir", e.secretsDir,
		"--signer-age-identity-file", e.signerID.Path,
		"--signer-keyslot", "age:" + e.signerRecovery.Path,
		"--app-age-identity-file", e.appID.Path,
		"--app-keyslot", "age:" + e.appRecovery.Path,
		"--hint-out", e.hintPath,
		"--manifest-timeout", cliTestFlowTimeoutSecs,
		"--install-timeout", cliTestFlowTimeoutSecs,
	}
	if e.adminTokenPath != "" {
		args = append(args, "--admin-token-file", e.adminTokenPath)
	}
	return append(args, extra...)
}

func s130NoRedirect() *http.Client {
	return &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type s130ManifestFlow struct {
	state        string
	code         string
	redirectURL  string
	manifestJSON string
	manifest     map[string]any
}

func s130StartManifest(t *testing.T, e *s130Env, run *s130Run) s130ManifestFlow {
	t.Helper()
	localLine := run.waitPattern(t, regexp.MustCompile(`(?m)^manifest_url=(.+)$`), cliTestWaitTimeout)
	githubLine := run.waitPattern(t, regexp.MustCompile(`(?m)^github_manifest_url=(.+)$`), cliTestWaitTimeout)
	localURL := strings.TrimSpace(localLine[1])
	githubManifestURL := strings.TrimSpace(githubLine[1])
	if !strings.HasPrefix(localURL, "http://127.0.0.1:") {
		t.Fatalf("local manifest URL = %q", localURL)
	}
	localParsed, err := url.Parse(localURL)
	if err != nil || localParsed.Hostname() != "127.0.0.1" || localParsed.Port() == "" {
		t.Fatalf("local manifest URL = %q", localURL)
	}
	callbackOrigin := localParsed.Scheme + "://" + localParsed.Host
	if !strings.HasPrefix(githubManifestURL, e.env.URL+"/organizations/acme/settings/apps/new?state=") {
		t.Fatalf("github manifest URL = %q", githubManifestURL)
	}
	parsedGitHub, err := url.Parse(githubManifestURL)
	if err != nil {
		t.Fatal(err)
	}
	state := parsedGitHub.Query().Get("state")
	if len(state) < 40 || !regexp.MustCompile(`^[A-Za-z0-9_-]+$`).MatchString(state) {
		t.Fatalf("manifest state = %q", state)
	}
	resp, err := http.Get(localURL)
	if err != nil {
		t.Fatalf("GET local manifest form: %v", err)
	}
	page, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("local manifest form status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("local manifest form Cache-Control = %q, want no-store", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("local manifest form X-Frame-Options = %q, want DENY", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("local manifest form Referrer-Policy = %q, want no-referrer", got)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "script-src 'nonce-"} {
		if !strings.Contains(csp, want) {
			t.Errorf("local manifest form CSP = %q, missing %q", csp, want)
		}
	}
	// Browsers enforce form-action on form-submission redirects, so the form
	// CSP must allow both the GitHub/ghfake manifest origin it posts to and the
	// loopback callback origin ghfake redirects to.
	formAction := ""
	for _, directive := range strings.Split(csp, ";") {
		directive = strings.TrimSpace(directive)
		if strings.HasPrefix(directive, "form-action ") {
			formAction = strings.TrimSpace(strings.TrimPrefix(directive, "form-action "))
		}
	}
	formActionOrigins := strings.Fields(formAction)
	hasOrigin := func(origin string) bool {
		for _, got := range formActionOrigins {
			if got == origin {
				return true
			}
		}
		return false
	}
	for _, want := range []string{e.env.URL, callbackOrigin} {
		if !hasOrigin(want) {
			t.Errorf("local manifest form CSP form-action = %q, missing origin %q", formAction, want)
		}
	}
	if len(formActionOrigins) != 2 {
		t.Errorf("local manifest form CSP form-action = %q, want exactly the manifest and callback origins", formAction)
	}
	nonceMatch := regexp.MustCompile(`<script nonce="([^"]+)">`).FindStringSubmatch(string(page))
	if nonceMatch == nil {
		t.Fatalf("local manifest form missing script nonce:\n%s", page)
	}
	if !strings.Contains(csp, "script-src 'nonce-"+nonceMatch[1]+"'") {
		t.Errorf("local manifest form CSP = %q, nonce does not match page nonce %q", csp, nonceMatch[1])
	}
	actionMatch := regexp.MustCompile(`action="([^"]*)"`).FindStringSubmatch(string(page))
	manifestMatch := regexp.MustCompile(`name="manifest" value="([^"]*)"`).FindStringSubmatch(string(page))
	if actionMatch == nil || manifestMatch == nil {
		t.Fatalf("local manifest form missing action/manifest:\n%s", page)
	}
	action := html.UnescapeString(actionMatch[1])
	if action != githubManifestURL {
		t.Fatalf("form action = %q, want %q", action, githubManifestURL)
	}
	manifestRaw := html.UnescapeString(manifestMatch[1])
	var manifest map[string]any
	if err := json.Unmarshal([]byte(manifestRaw), &manifest); err != nil {
		t.Fatalf("form manifest JSON: %v", err)
	}
	// Exact product manifest shape.
	if manifest["name"] != gh.ManifestName || manifest["url"] != e.origin || manifest["public"] != false || manifest["request_oauth_on_install"] != false {
		t.Fatalf("manifest = %v", manifest)
	}
	hook := manifest["hook_attributes"].(map[string]any)
	if hook["url"] != e.origin+"/webhooks/github" || hook["active"] != true {
		t.Fatalf("manifest hook = %v", hook)
	}
	callbacks := manifest["callback_urls"].([]any)
	if len(callbacks) != 1 || callbacks[0] != e.origin+"/enroll/github/callback" {
		t.Fatalf("manifest callbacks = %v", callbacks)
	}
	redirectRaw, _ := manifest["redirect_url"].(string)
	redirectParsed, err := url.Parse(redirectRaw)
	if err != nil || redirectParsed.Scheme != "http" || redirectParsed.Hostname() != "127.0.0.1" || redirectParsed.Path != "/manifest/callback" || redirectParsed.Port() == "" {
		t.Fatalf("manifest redirect_url = %q", redirectRaw)
	}
	if got := redirectParsed.Scheme + "://" + redirectParsed.Host; got != callbackOrigin {
		t.Fatalf("manifest redirect origin = %q, want callback origin %q", got, callbackOrigin)
	}
	perms := manifest["default_permissions"].(map[string]any)
	wantPerms := map[string]string{
		"checks": "write", "pull_requests": "write", "contents": "read",
		"members": "read", "administration": "read", "organization_administration": "read",
		"organization_rulesets": "read",
	}
	if len(perms) != len(wantPerms) {
		t.Fatalf("manifest permissions = %v", perms)
	}
	for k, want := range wantPerms {
		if perms[k] != want {
			t.Errorf("manifest permission %s = %v, want %s", k, perms[k], want)
		}
	}
	eventsRaw := manifest["default_events"].([]any)
	events := make([]string, len(eventsRaw))
	for i, v := range eventsRaw {
		events[i], _ = v.(string)
	}
	if strings.Join(events, ",") != strings.Join(gh.GateAppEvents(), ",") {
		t.Fatalf("manifest events = %v", events)
	}

	// Browser POSTs the manifest form to the GitHub manifest URL.
	form := url.Values{"manifest": {manifestRaw}}
	postRes, err := s130PostForm(t, action, form)
	if err != nil {
		t.Fatalf("manifest browser POST: %v", err)
	}
	if postRes.StatusCode != http.StatusFound {
		t.Fatalf("manifest browser POST status = %d body=%s", postRes.StatusCode, postRes.Body)
	}
	redirect, err := url.Parse(postRes.Location)
	if err != nil {
		t.Fatal(err)
	}
	if redirect.Scheme+"://"+redirect.Host+redirect.Path != redirectRaw {
		t.Fatalf("browser redirect = %s, want %s", redirect, redirectRaw)
	}
	if redirect.Query().Get("state") != state {
		t.Fatalf("browser redirect state = %q, want %q", redirect.Query().Get("state"), state)
	}
	code := redirect.Query().Get("code")
	if code == "" {
		t.Fatalf("browser redirect missing code: %s", redirect)
	}
	return s130ManifestFlow{
		state: state, code: code, redirectURL: redirect.String(),
		manifestJSON: manifestRaw, manifest: manifest,
	}
}

func (f s130ManifestFlow) sendCallback(t *testing.T) {
	t.Helper()
	resp, err := http.Get(f.redirectURL)
	if err != nil {
		t.Fatalf("GET callback: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status = %d body=%s", resp.StatusCode, body)
	}
	for header, want := range map[string]string{
		"Cache-Control":           "no-store",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("callback %s = %q, want %q", header, got, want)
		}
	}
}

type s130FormResult struct {
	StatusCode int
	Location   string
	Body       string
}

func s130PostForm(t *testing.T, rawURL string, form url.Values) (s130FormResult, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, rawURL, strings.NewReader(form.Encode()))
	if err != nil {
		return s130FormResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := s130NoRedirect().Do(req)
	if err != nil {
		return s130FormResult{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return s130FormResult{StatusCode: resp.StatusCode, Location: resp.Header.Get("Location"), Body: string(body)}, nil
}

func s130InstallFromPage(t *testing.T, e *s130Env, run *s130Run, reposField string) (string, string) {
	t.Helper()
	line := run.waitPattern(t, regexp.MustCompile(`(?m)^install_url=(.+)$`), cliTestWaitTimeout)
	installURL := strings.TrimSpace(line[1])
	parsed, err := url.Parse(installURL)
	if err != nil || !strings.HasPrefix(installURL, e.env.URL+"/apps/") || !strings.HasSuffix(parsed.Path, "/installations/new") {
		t.Fatalf("install_url = %q", installURL)
	}
	slug := strings.TrimSuffix(strings.TrimPrefix(parsed.Path, "/apps/"), "/installations/new")
	form := url.Values{"account": {"acme"}}
	if reposField != "" {
		form.Set("repos", reposField)
	}
	res, err := s130PostForm(t, installURL, form)
	if err != nil {
		t.Fatalf("install browser POST: %v", err)
	}
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Location, "/settings/installations/") {
		t.Fatalf("install browser POST = %d location=%q body=%s", res.StatusCode, res.Location, res.Body)
	}
	return slug, installURL
}

func s130ScanForSecrets(t *testing.T, label string, dirs []string, texts []string, secretValues []string) {
	t.Helper()
	check := func(where string, data []byte) {
		for _, secret := range secretValues {
			if secret != "" && bytes.Contains(data, []byte(secret)) {
				t.Errorf("%s leaked secret material at %s", label, where)
			}
		}
	}
	for _, dir := range dirs {
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			check(path, data)
			return nil
		})
	}
	for i, text := range texts {
		check(fmt.Sprintf("output[%d]", i), []byte(text))
	}
}

func s130CommonSecrets(e *s130Env, signer, app *secrets.Bundle) (keys []string, webhook, oauthID, oauthSecret string) {
	keyBytes, err := signer.Bytes(secrets.AppPrivateKey)
	if err == nil {
		keys = append(keys, string(keyBytes))
		keys = append(keys, "BEGIN RSA PRIVATE KEY")
	}
	wh, _ := app.Bytes(secrets.GitHubWebhookSecret)
	id, _ := app.Bytes(secrets.GitHubOAuthClientID)
	sec, _ := app.Bytes(secrets.GitHubOAuthClientSecret)
	webhook, oauthID, oauthSecret = string(wh), string(id), string(sec)
	keys = append(keys, webhook, oauthSecret)
	if e.adminToken != "" {
		keys = append(keys, e.adminToken)
	}
	return keys, webhook, oauthID, oauthSecret
}

func TestS_127_5_InitGithubManifestSealInstallHintAndAdvisory(t *testing.T) {
	e := s130NewEnv(t, "team", []string{"app", "docs"}, true)
	token := e.env.Token(t, "alice")

	// Seed an existing release ruleset and branch protection so the advisory
	// report discovers the release branch and sees main protection.
	seedBody := `{"name":"keep-me","target":"branch","enforcement":"active","bypass_actors":[],"conditions":{"ref_name":{"include":["refs/heads/release"],"exclude":[]}},"rules":[{"type":"deletion"}]}`
	status, _ := s129HTTP(t, e.env, "POST", "/repos/acme/app/rulesets", token, []byte(seedBody))
	if status != http.StatusCreated {
		t.Fatalf("seed release ruleset status = %d", status)
	}
	trueVal := true
	if err := e.env.Fake.SetBranchProtection("acme", "app", "main", ghfake.BranchProtection{
		RequiredStatusChecks: []ghfake.RequiredStatusCheck{{Context: "merge-checkers/main"}},
		EnforceAdmins:        &trueVal,
		AllowForcePushes:     false,
		AllowDeletions:       false,
	}); err != nil {
		t.Fatal(err)
	}
	_, beforeRulesets := s129HTTP(t, e.env, "GET", "/repos/acme/app/rulesets", token, nil)
	_, beforeProtection := s129HTTP(t, e.env, "GET", "/repos/acme/app/branches/main/protection", token, nil)

	args := e.args()
	run := s130StartCLI(args)
	flow := s130StartManifest(t, e, run)
	// Bad state is rejected without consuming the callback; then the good callback completes.
	badURL := strings.Replace(flow.redirectURL, "state="+url.QueryEscape(flow.state), "state=wrong", 1)
	resp, err := http.Get(badURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("callback wrong state status = %d, want 400", resp.StatusCode)
	}
	flow.sendCallback(t)
	slug, installURL := s130InstallFromPage(t, e, run, "")
	code := run.waitDone(t, cliTestWaitTimeout)
	if code != 0 {
		t.Fatalf("mc init github exit = %d\nstdout: %s\nstderr: %s", code, run.stdout.String(), run.stderr.String())
	}
	stdout := run.stdout.String()
	stderr := run.stderr.String()

	// One-time manifest code: a second conversion of the captured code fails.
	convStatus, _ := s129HTTP(t, e.env, "POST", "/app-manifests/"+url.PathEscape(flow.code)+"/conversions", "", nil)
	if convStatus != http.StatusNotFound {
		t.Errorf("reused manifest code conversion status = %d, want 404", convStatus)
	}

	// Hint is printed on stdout and written mode 0600 with the expected non-secret fields.
	var hint initGithubHint
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &hint); err != nil {
		t.Fatalf("stdout hint JSON: %v; stdout=%q", err, stdout)
	}
	hintBytes, err := os.ReadFile(e.hintPath)
	if err != nil {
		t.Fatalf("read hint: %v", err)
	}
	if string(hintBytes) != stdout {
		t.Errorf("hint file differs from stdout hint\nfile: %q\nstdout: %q", hintBytes, stdout)
	}
	if info, err := os.Lstat(e.hintPath); err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
		t.Errorf("hint file mode = %v err=%v, want regular 0600", info, err)
	}
	app, err := e.env.Fake.AppBySlug(slug)
	if err != nil {
		t.Fatal(err)
	}
	if hint.AppID != app.ID || hint.Slug != slug {
		t.Errorf("hint app id/slug = %d/%q, want %d/%q", hint.AppID, hint.Slug, app.ID, slug)
	}
	if hint.Plan != "team" || hint.RulesetScope != "org" {
		t.Errorf("hint plan/scope = %q/%q", hint.Plan, hint.RulesetScope)
	}
	if strings.Join(hint.Repos, ",") != "acme/app,acme/docs" {
		t.Errorf("hint repos = %v", hint.Repos)
	}
	if !strings.Contains(stderr, "github_manifest_url="+e.env.URL+"/organizations/acme/settings/apps/new?state=") {
		t.Errorf("stderr missing github manifest URL: %s", stderr)
	}
	if !strings.Contains(stderr, "install_url="+installURL) {
		t.Errorf("stderr missing install URL")
	}

	// Both SOPS files exist mode 0600 and decrypt with their own identity.
	signerPath := filepath.Join(e.secretsDir, secrets.Signer.FileName())
	appPath := filepath.Join(e.secretsDir, secrets.App.FileName())
	for _, path := range []string{signerPath, appPath} {
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != 0o600 || !info.Mode().IsRegular() {
			t.Errorf("%s mode/type = %v err=%v, want regular 0600", path, info, err)
		}
	}
	signerBundle, err := sopsage.Load(e.secretsDir, secrets.Signer, e.signerID.Identities)
	if err != nil {
		t.Fatalf("load signer bundle: %v", err)
	}
	defer signerBundle.Destroy()
	keyBytes, err := signerBundle.Bytes(secrets.AppPrivateKey)
	if err != nil {
		t.Fatalf("signer key missing: %v", err)
	}
	if _, err := appkey.FromPEM(keyBytes); err != nil {
		t.Errorf("sealed signer key is not a valid App key: %v", err)
	}
	clear(keyBytes)
	appBundle, err := sopsage.Load(e.secretsDir, secrets.App, e.appID.Identities)
	if err != nil {
		t.Fatalf("load app bundle: %v", err)
	}
	defer appBundle.Destroy()
	secretValues, webhook, oauthID, oauthSecret := s130CommonSecrets(e, signerBundle, appBundle)
	if webhook == "" || oauthID == "" || oauthSecret == "" {
		t.Fatalf("app secrets missing: webhook=%d oauth_id=%d oauth_secret=%d", len(webhook), len(oauthID), len(oauthSecret))
	}
	if oauthID != app.ClientID {
		t.Errorf("sealed OAuth client id = %q, want %q", oauthID, app.ClientID)
	}
	// Signer bundle must not contain the app secrets and vice versa.
	signerOnly, _ := signerBundle.Bytes(secrets.GitHubWebhookSecret)
	if len(signerOnly) != 0 {
		t.Error("signer bundle unexpectedly has the webhook secret")
	}
	// Cross-identity decryption must fail between the two SOPS bundles.
	if bundle, err := sopsage.Load(e.secretsDir, secrets.App, e.signerID.Identities); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
		t.Errorf("signer identity decrypted app.sops.yaml: bundle=%v err=%v", bundle, err)
	}
	if bundle, err := sopsage.Load(e.secretsDir, secrets.Signer, e.appID.Identities); !errors.Is(err, secrets.ErrDecrypt) || bundle != nil {
		t.Errorf("app identity decrypted signer.sops.yaml: bundle=%v err=%v", bundle, err)
	}

	// Advisory report is read-only, includes discovered release branch and main protection.
	if !strings.Contains(stderr, "advisory_review: read-only protection review") {
		t.Errorf("stderr missing advisory header")
	}
	for _, want := range []string{"### advisory acme/app", "### advisory acme/docs", "acme/app@main", "acme/app@release", "MC-D-001", "MC-D-002"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("advisory output missing %q", want)
		}
	}
	_, afterRulesets := s129HTTP(t, e.env, "GET", "/repos/acme/app/rulesets", token, nil)
	_, afterProtection := s129HTTP(t, e.env, "GET", "/repos/acme/app/branches/main/protection", token, nil)
	if string(beforeRulesets) != string(afterRulesets) {
		t.Errorf("advisory changed rulesets:\nbefore: %s\nafter: %s", beforeRulesets, afterRulesets)
	}
	if string(beforeProtection) != string(afterProtection) {
		t.Errorf("advisory changed branch protection")
	}

	// No plaintext key/secrets/admin token in files, ghfake state or output;
	// admin token is not retained anywhere, and argv/env do not carry secrets.
	s130ScanForSecrets(t, "S-127-5", []string{e.secretsDir, filepath.Dir(e.hintPath), e.env.Dir},
		[]string{stdout, stderr, strings.Join(args, "\n")}, secretValues)
	if strings.Contains(strings.Join(os.Environ(), "\n"), e.adminToken) {
		t.Error("admin token leaked into the environment")
	}
	if strings.Contains(strings.Join(args, "\n"), e.adminToken) {
		t.Error("admin token leaked into argv")
	}
}

func TestS_127_6_NoAdminFlowAndInstallVerifyRefusals(t *testing.T) {
	t.Run("no-admin-token flow lists repos and plan via temporary installation tokens", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		run := s130StartCLI(e.args())
		flow := s130StartManifest(t, e, run)
		flow.sendCallback(t)
		slug, _ := s130InstallFromPage(t, e, run, "")
		code := run.waitDone(t, cliTestWaitTimeout)
		if code != 0 {
			t.Fatalf("exit = %d\nstdout: %s\nstderr: %s", code, run.stdout.String(), run.stderr.String())
		}
		var hint initGithubHint
		if err := json.Unmarshal([]byte(strings.TrimSpace(run.stdout.String())), &hint); err != nil {
			t.Fatalf("hint JSON: %v", err)
		}
		if hint.Slug != slug || hint.Plan != "team" || hint.RulesetScope != "org" || strings.Join(hint.Repos, ",") != "acme/app" {
			t.Errorf("hint = %+v", hint)
		}
		if !strings.Contains(run.stderr.String(), "### advisory acme/app") {
			t.Errorf("missing advisory for acme/app")
		}
	})

	t.Run("origin validation fails closed before any flow", func(t *testing.T) {
		e := s130NewEnv(t, "team", nil, false)
		t.Setenv("MC_GITHUB_API_URL", "https://api.github.com")
		t.Setenv("MC_GITHUB_WEB_URL", "https://github.com")
		for _, origin := range []string{"http://gate.example.com", "https://localhost", "https://127.0.0.1:8443"} {
			var out, errOut bytes.Buffer
			code := run([]string{"init", "github", "--org", "acme", "--origin", origin,
				"--secrets-dir", e.secretsDir, "--signer-age-identity-file", e.signerID.Path,
				"--app-age-identity-file", e.appID.Path, "--hint-out", e.hintPath}, &out, &errOut)
			if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "--origin") {
				t.Errorf("origin %q: code=%d stdout=%q stderr=%q", origin, code, out.String(), errOut.String())
			}
			if _, err := os.Lstat(filepath.Join(e.secretsDir, secrets.Signer.FileName())); !os.IsNotExist(err) {
				t.Errorf("origin %q still wrote secrets", origin)
			}
		}
	})

	t.Run("installation permission, event, suspension and coverage refusals", func(t *testing.T) {
		env := ghfaketest.Start(t)
		env.CreateOrg(t, "acme")
		env.User(t, "alice")
		env.SetOrgRole(t, "alice", "acme", "owner")
		env.CreateRepo(t, "acme", "app", true)
		env.CreateRepo(t, "acme", "other", true)
		ctx := context.Background()
		api, err := gh.New(env.APIURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		makeApp := func(perms map[string]string) *ghfaketest.App {
			a := env.NewApp(t, perms)
			appClient, err := api.NewAppClient(s127AppSigner(t, a), fmt.Sprintf("%d", a.ID))
			if err != nil {
				t.Fatal(err)
			}
			inst := env.InstallApp(t, a, "acme", nil, nil)
			ginst, err := appClient.GetInstallation(ctx, inst.ID)
			if err != nil {
				t.Fatal(err)
			}
			conv := gh.ManifestConversion{ID: a.ID, Slug: a.Slug}
			if err := verifyInitInstallation(ctx, appClient, &conv, ginst, nil, nil, false, "acme"); err != nil {
				t.Fatalf("valid installation refused: %v", err)
			}
			for _, accountType := range []string{"", "User"} {
				badAccount := *ginst.Account
				typ := accountType
				badAccount.Type = &typ
				badInstall := *ginst
				badInstall.Account = &badAccount
				if err := verifyInitInstallation(ctx, appClient, &conv, &badInstall, nil, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "not on an organization") {
					t.Errorf("account type %q: err=%v, want organization refusal", accountType, err)
				}
			}
			return a
		}
		good := makeApp(gh.GateAppPermissions())

		// Reduced installation permissions are refused.
		instReduced, err := env.Fake.Install(good.ID, "acme", nil, map[string]string{
			"checks": "write", "pull_requests": "write", "contents": "read",
			"members": "read", "administration": "read",
		})
		if err != nil {
			t.Fatal(err)
		}
		appClient, _ := api.NewAppClient(s127AppSigner(t, good), fmt.Sprintf("%d", good.ID))
		ginstReduced, err := appClient.GetInstallation(ctx, instReduced.ID)
		if err != nil {
			t.Fatal(err)
		}
		convGood := gh.ManifestConversion{ID: good.ID, Slug: good.Slug}
		if err := verifyInitInstallation(ctx, appClient, &convGood, ginstReduced, nil, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "missing required permission") {
			t.Errorf("reduced installation permissions err = %v", err)
		}
		// Suspended installation is refused.
		instSuspended := env.InstallApp(t, good, "acme", nil, nil)
		if err := env.Fake.SuspendInstallation(instSuspended.ID); err != nil {
			t.Fatal(err)
		}
		ginstSuspended, err := appClient.GetInstallation(ctx, instSuspended.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyInitInstallation(ctx, appClient, &convGood, ginstSuspended, nil, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "suspended") {
			t.Errorf("suspended installation err = %v", err)
		}
		// Selected repository coverage: missing target refused, covered target passes.
		selApp := env.NewApp(t, gh.GateAppPermissions())
		selClient, _ := api.NewAppClient(s127AppSigner(t, selApp), fmt.Sprintf("%d", selApp.ID))
		instSelected, err := env.Fake.Install(selApp.ID, "acme", []string{"acme/other"}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ginstSelected, err := selClient.GetInstallation(ctx, instSelected.ID)
		if err != nil {
			t.Fatal(err)
		}
		convSelected := gh.ManifestConversion{ID: selApp.ID, Slug: selApp.Slug}
		if err := verifyInitInstallation(ctx, selClient, &convSelected, ginstSelected, []string{"acme/app"}, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "does not cover repository acme/app") {
			t.Errorf("uncovered selected repo err = %v", err)
		}
		if err := verifyInitInstallation(ctx, selClient, &convSelected, ginstSelected, nil, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "pass --repo or --admin-token-file") {
			t.Errorf("selected repo without hints err = %v", err)
		}
		if err := verifyInitInstallation(ctx, selClient, &convSelected, ginstSelected, []string{"acme/other"}, nil, false, "acme"); err != nil {
			t.Errorf("covered selected repo refused: %v", err)
		}

		// Extra App permission is refused.
		extraPerms := gh.GateAppPermissions()
		extraPerms["merge_queues"] = "read"
		extra := env.NewApp(t, extraPerms)
		extraClient, _ := api.NewAppClient(s127AppSigner(t, extra), fmt.Sprintf("%d", extra.ID))
		extraInst := env.InstallApp(t, extra, "acme", nil, nil)
		gextraInst, err := extraClient.GetInstallation(ctx, extraInst.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyInitInstallation(ctx, extraClient, &gh.ManifestConversion{ID: extra.ID, Slug: extra.Slug}, gextraInst, nil, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "outside the product permission set") {
			t.Errorf("extra permission err = %v", err)
		}
		// Wrong event selection is refused (app registered with missing event and product perms).
		keyPEM := s130AppPublicPEM(t, extra.PrivateKey)
		badEvents, err := env.Fake.RegisterAppWithEvents(keyPEM, gh.GateAppPermissions(), []string{"push", "pull_request", "pull_request_review", "check_run"})
		if err != nil {
			t.Fatal(err)
		}
		badEvApp := &ghfaketest.App{App: badEvents, PrivateKey: extra.PrivateKey, Perms: gh.GateAppPermissions()}
		badEvClient, _ := api.NewAppClient(s127AppSigner(t, badEvApp), fmt.Sprintf("%d", badEvents.ID))
		badEvInst := env.InstallApp(t, badEvApp, "acme", nil, nil)
		gbadEvInst, err := badEvClient.GetInstallation(ctx, badEvInst.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyInitInstallation(ctx, badEvClient, &gh.ManifestConversion{ID: badEvents.ID, Slug: badEvents.Slug}, gbadEvInst, nil, nil, false, "acme"); err == nil || !strings.Contains(err.Error(), "event subscriptions") {
			t.Errorf("bad events err = %v", err)
		}
	})
}

func TestS_127_7_BadCallbackAndTimeoutConversionFailureAndPartialSeal(t *testing.T) {
	t.Run("bad callback state and bad code do not complete the flow", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		run := s130StartCLI(append(e.args("--manifest-timeout", "1"), "--install-timeout", "1"))
		flow := s130StartManifest(t, e, run)
		parsed, err := url.Parse(flow.redirectURL)
		if err != nil {
			t.Fatal(err)
		}
		badState := *parsed
		q := badState.Query()
		q.Set("state", "wrong-state-value")
		badState.RawQuery = q.Encode()
		resp, err := http.Get(badState.String())
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("bad state callback = %d, want 400", resp.StatusCode)
		}
		badCode := *parsed
		q = badCode.Query()
		q.Set("code", "not a valid code")
		badCode.RawQuery = q.Encode()
		resp, err = http.Get(badCode.String())
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("bad code callback = %d, want 400", resp.StatusCode)
		}
		code := run.waitDone(t, cliTestWaitTimeout)
		if code != 1 || !strings.Contains(run.stderr.String(), "timed out waiting for the manifest callback") {
			t.Errorf("exit=%d stderr=%s", code, run.stderr.String())
		}
		for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
			if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
				t.Errorf("secrets file %s written after bad callback", name)
			}
		}
	})

	t.Run("conversion failure writes no secrets and stays sanitized", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		var gotPath string
		failAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = io.WriteString(w, `{"message":"super-secret-sentinel-value"}`)
		}))
		defer failAPI.Close()
		t.Setenv("MC_GITHUB_API_URL", failAPI.URL+"/api/v3/")
		run := s130StartCLI(e.args())
		flow := s130StartManifest(t, e, run)
		flow.sendCallback(t)
		code := run.waitDone(t, cliTestWaitTimeout)
		stderr := run.stderr.String()
		if code != 1 || !strings.Contains(stderr, "app manifest conversion failed") || !strings.Contains(stderr, "422") {
			t.Errorf("exit=%d stderr=%s", code, stderr)
		}
		if !strings.Contains(gotPath, "/api/v3/app-manifests/") || !strings.HasSuffix(gotPath, "/conversions") {
			t.Errorf("conversion path = %q", gotPath)
		}
		for _, secret := range []string{"super-secret-sentinel-value", flow.code} {
			if secret != "" && strings.Contains(stderr, secret) {
				t.Errorf("conversion failure leaked %q: %s", secret, stderr)
			}
		}
		for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
			if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
				t.Errorf("secrets file %s written after conversion failure", name)
			}
		}
		if _, err := os.Lstat(e.hintPath); !os.IsNotExist(err) {
			t.Error("hint written after conversion failure")
		}
	})

	t.Run("partial seal failure rolls back the signer file", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, false)
		oldSeal := initGithubSealOne
		t.Cleanup(func() { initGithubSealOne = oldSeal })
		initGithubSealOne = func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) (bool, error) {
			if svc == secrets.App {
				return false, errors.New("injected app seal failure")
			}
			return oldSeal(sealer, svc, values)
		}
		run := s130StartCLI(e.args())
		flow := s130StartManifest(t, e, run)
		flow.sendCallback(t)
		code := run.waitDone(t, cliTestWaitTimeout)
		if code != 1 || !strings.Contains(run.stderr.String(), "seal app secrets") {
			t.Errorf("exit=%d stderr=%s", code, run.stderr.String())
		}
		for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
			if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
				t.Errorf("partial seal left %s behind", name)
			}
		}
		if _, err := os.Lstat(e.hintPath); !os.IsNotExist(err) {
			t.Error("hint written after partial seal failure")
		}
	})

	t.Run("late seal failures after target creation roll back every created file", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fail secrets.Service
			want string
		}{
			{"late signer write failure", secrets.Signer, "seal signer secrets"},
			{"late app write failure", secrets.App, "seal app secrets"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := s130NewEnv(t, "team", []string{"app"}, false)
				oldSeal := initGithubSealOne
				t.Cleanup(func() { initGithubSealOne = oldSeal })
				initGithubSealOne = func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) (bool, error) {
					created, err := oldSeal(sealer, svc, values)
					if err != nil {
						return created, err
					}
					if svc == tc.fail {
						return created, errors.New("injected late seal failure after write")
					}
					return created, nil
				}
				run := s130StartCLI(e.args())
				flow := s130StartManifest(t, e, run)
				flow.sendCallback(t)
				code := run.waitDone(t, cliTestWaitTimeout)
				if code != 1 || !strings.Contains(run.stderr.String(), tc.want) {
					t.Errorf("exit=%d stderr=%s", code, run.stderr.String())
				}
				for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
					if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
						t.Errorf("late seal failure left %s behind", name)
					}
				}
				if _, err := os.Lstat(e.hintPath); !os.IsNotExist(err) {
					t.Error("hint written after late seal failure")
				}
			})
		}
	})

	t.Run("rollback never removes files this run did not create", func(t *testing.T) {
		t.Run("pre-write seal failure keeps a concurrent signer file", func(t *testing.T) {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			oldSeal := initGithubSealOne
			t.Cleanup(func() { initGithubSealOne = oldSeal })
			concurrentPath := filepath.Join(e.secretsDir, secrets.Signer.FileName())
			initGithubSealOne = func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) (bool, error) {
				if svc == secrets.Signer {
					if err := os.MkdirAll(e.secretsDir, 0o700); err != nil {
						return false, err
					}
					if err := os.WriteFile(concurrentPath, []byte("concurrent-operator-file"), 0o600); err != nil {
						return false, err
					}
				}
				return false, errors.New("injected pre-write seal failure")
			}
			run := s130StartCLI(e.args())
			flow := s130StartManifest(t, e, run)
			flow.sendCallback(t)
			code := run.waitDone(t, cliTestWaitTimeout)
			if code != 1 || !strings.Contains(run.stderr.String(), "seal signer secrets") {
				t.Errorf("exit=%d stderr=%s", code, run.stderr.String())
			}
			got, err := os.ReadFile(concurrentPath)
			if err != nil || string(got) != "concurrent-operator-file" {
				t.Errorf("rollback removed or changed the concurrent signer file: got=%q err=%v", got, err)
			}
			if _, err := os.Lstat(filepath.Join(e.secretsDir, secrets.App.FileName())); !os.IsNotExist(err) {
				t.Error("app secret written after signer seal failure")
			}
		})

		t.Run("app seal failure keeps a concurrent app file and removes only this run's signer file", func(t *testing.T) {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			oldSeal := initGithubSealOne
			t.Cleanup(func() { initGithubSealOne = oldSeal })
			concurrentApp := filepath.Join(e.secretsDir, secrets.App.FileName())
			initGithubSealOne = func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) (bool, error) {
				if svc == secrets.App {
					if err := os.WriteFile(concurrentApp, []byte("concurrent-app-file"), 0o600); err != nil {
						return false, err
					}
					return false, errors.New("injected app seal failure")
				}
				return oldSeal(sealer, svc, values)
			}
			run := s130StartCLI(e.args())
			flow := s130StartManifest(t, e, run)
			flow.sendCallback(t)
			code := run.waitDone(t, cliTestWaitTimeout)
			if code != 1 || !strings.Contains(run.stderr.String(), "seal app secrets") {
				t.Errorf("exit=%d stderr=%s", code, run.stderr.String())
			}
			got, err := os.ReadFile(concurrentApp)
			if err != nil || string(got) != "concurrent-app-file" {
				t.Errorf("rollback removed or changed the concurrent app file: got=%q err=%v", got, err)
			}
			if _, err := os.Lstat(filepath.Join(e.secretsDir, secrets.Signer.FileName())); !os.IsNotExist(err) {
				t.Error("rollback left the signer file created by this run behind")
			}
		})

		t.Run("app seal failure keeps a concurrently replaced signer file", func(t *testing.T) {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			oldSeal := initGithubSealOne
			t.Cleanup(func() { initGithubSealOne = oldSeal })
			signerPath := filepath.Join(e.secretsDir, secrets.Signer.FileName())
			initGithubSealOne = func(sealer sopsage.Sealer, svc secrets.Service, values map[string][]byte) (bool, error) {
				if svc == secrets.App {
					tmp := filepath.Join(e.secretsDir, ".concurrent.tmp")
					if err := os.WriteFile(tmp, []byte("concurrent-replacement"), 0o600); err != nil {
						return false, err
					}
					if err := os.Rename(tmp, signerPath); err != nil {
						return false, err
					}
					return false, errors.New("injected app seal failure")
				}
				return oldSeal(sealer, svc, values)
			}
			run := s130StartCLI(e.args())
			flow := s130StartManifest(t, e, run)
			flow.sendCallback(t)
			code := run.waitDone(t, cliTestWaitTimeout)
			if code != 1 || !strings.Contains(run.stderr.String(), "seal app secrets") {
				t.Errorf("exit=%d stderr=%s", code, run.stderr.String())
			}
			got, err := os.ReadFile(signerPath)
			if err != nil || string(got) != "concurrent-replacement" {
				t.Errorf("rollback removed or changed the concurrently replaced signer file: got=%q err=%v", got, err)
			}
		})
	})

	t.Run("existing secrets directory must be private and owned by the user", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o755, 0o770} {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			if err := os.MkdirAll(e.secretsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(e.secretsDir, mode); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			code := run(append([]string{"init", "github"}, e.args("--manifest-timeout", "1")...), &out, &errOut)
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "mode 0700") {
				t.Errorf("secrets dir mode %o: code=%d out=%q err=%q", mode, code, out.String(), errOut.String())
			}
			if strings.Contains(errOut.String(), "manifest_url=") {
				t.Errorf("secrets dir mode %o: flow started despite refusal", mode)
			}
			for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
				if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
					t.Errorf("secrets dir mode %o: wrote %s", mode, name)
				}
			}
		}
		// Unprivileged tests cannot chown to a different uid, so inject a
		// mismatched effective uid to cover the owner refusal.
		t.Run("owner mismatch is refused", func(t *testing.T) {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			if err := os.MkdirAll(e.secretsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			oldEuid := secretsDirEuid
			t.Cleanup(func() { secretsDirEuid = oldEuid })
			secretsDirEuid = func() int { return os.Geteuid() + 1 }
			var out, errOut bytes.Buffer
			code := run(append([]string{"init", "github"}, e.args("--manifest-timeout", "1")...), &out, &errOut)
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "owned by the current user") {
				t.Errorf("secrets dir owner mismatch: code=%d out=%q err=%q", code, out.String(), errOut.String())
			}
			if strings.Contains(errOut.String(), "manifest_url=") {
				t.Error("secrets dir owner mismatch: flow started despite refusal")
			}
			for _, name := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
				if _, err := os.Lstat(filepath.Join(e.secretsDir, name)); !os.IsNotExist(err) {
					t.Errorf("secrets dir owner mismatch: wrote %s", name)
				}
			}
		})
	})

	t.Run("existing or partial secrets files are refused before the flow", func(t *testing.T) {
		for _, existing := range []string{secrets.Signer.FileName(), secrets.App.FileName()} {
			e := s130NewEnv(t, "team", []string{"app"}, false)
			if err := os.MkdirAll(e.secretsDir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(e.secretsDir, existing)
			original := []byte("existing-operator-file")
			if err := os.WriteFile(path, original, 0o600); err != nil {
				t.Fatal(err)
			}
			run := s130StartCLI(e.args("--manifest-timeout", "1"))
			code := run.waitDone(t, cliTestWaitTimeout)
			if code != 1 || !strings.Contains(run.stderr.String(), "refusing to overwrite existing secrets file") {
				t.Errorf("existing %s: exit=%d stderr=%s", existing, code, run.stderr.String())
			}
			if strings.Contains(run.stderr.String(), "manifest_url=") {
				t.Errorf("existing %s: flow started despite refusal", existing)
			}
			got, _ := os.ReadFile(path)
			if string(got) != string(original) {
				t.Errorf("existing %s was modified", existing)
			}
			other := secrets.App.FileName()
			if existing == secrets.App.FileName() {
				other = secrets.Signer.FileName()
			}
			if _, err := os.Lstat(filepath.Join(e.secretsDir, other)); !os.IsNotExist(err) {
				t.Errorf("existing %s: wrote %s", existing, other)
			}
		}
	})

	t.Run("admin token file mode and content are enforced", func(t *testing.T) {
		e := s130NewEnv(t, "team", []string{"app"}, true)
		if err := os.Chmod(e.adminTokenPath, 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		code := run(append([]string{"init", "github"}, e.args("--manifest-timeout", "1")...), &out, &errOut)
		if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "mode 0600") {
			t.Errorf("open token mode: code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
		if strings.Contains(errOut.String(), e.adminToken) {
			t.Error("admin token value leaked in refusal message")
		}
		if err := os.Chmod(e.adminTokenPath, 0o600); err != nil {
			t.Fatal(err)
		}
		symlink := filepath.Join(t.TempDir(), "admin.link")
		if err := os.Symlink(e.adminTokenPath, symlink); err != nil {
			t.Fatal(err)
		}
		args := e.args("--manifest-timeout", "1")
		for i := range args {
			if args[i] == e.adminTokenPath {
				args[i] = symlink
			}
		}
		out.Reset()
		errOut.Reset()
		code = run(append([]string{"init", "github"}, args...), &out, &errOut)
		if code != 1 || !strings.Contains(errOut.String(), "not a symlink") {
			t.Errorf("symlink token: code=%d stderr=%q", code, errOut.String())
		}
	})
}

func s130AppPublicPEM(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}
