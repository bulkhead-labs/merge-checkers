// Package ghfaketest holds test helpers for running ghfake in-process with
// go-github and the real git CLI.
package ghfaketest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/google/go-github/v93/github"
	"golang.org/x/oauth2"
)

// Env is one in-process ghfake server.
type Env struct {
	Fake   *ghfake.Fake
	Server *httptest.Server
	URL    string
	APIURL string
	GitURL string
	Dir    string

	mu     sync.Mutex
	tokens map[string]string
}

// Start starts a ghfake with a fresh task directory for the test.
func Start(t *testing.T) *Env {
	t.Helper()
	return StartWithConfig(t, ghfake.Config{})
}

// StartWithConfig starts a ghfake with the given config; StateDir defaults to
// t.TempDir().
func StartWithConfig(t *testing.T, cfg ghfake.Config) *Env {
	t.Helper()
	return StartWithHandler(t, cfg, nil)
}

// StartWithHandler is StartWithConfig with an optional wrapper around the fake
// HTTP handler.
func StartWithHandler(t *testing.T, cfg ghfake.Config, wrap func(http.Handler) http.Handler) *Env {
	t.Helper()
	if cfg.StateDir == "" {
		cfg.StateDir = t.TempDir()
	}
	fake, err := ghfake.Open(cfg)
	if err != nil {
		t.Fatalf("ghfake.Open: %v", err)
	}
	t.Cleanup(func() { _ = fake.Close() })
	handler := fake.Handler()
	if wrap != nil {
		handler = wrap(handler)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	e := &Env{
		Fake:   fake,
		Server: server,
		URL:    server.URL,
		APIURL: server.URL + "/api/v3/",
		GitURL: server.URL + "/",
		Dir:    cfg.StateDir,
		tokens: map[string]string{},
	}
	return e
}

// App is an App with its in-memory private key.
type App struct {
	*ghfake.App
	PrivateKey *rsa.PrivateKey
	Perms      map[string]string
}

// DesignPermissions are the App permissions from docs/product.md.
func DesignPermissions() map[string]string {
	return map[string]string{
		"checks":                      "write",
		"pull_requests":               "write",
		"contents":                    "read",
		"members":                     "read",
		"administration":              "read",
		"organization_administration": "read",
		"organization_rulesets":       "read",
		"merge_queues":                "read",
	}
}

// NewApp generates an RSA key in memory, registers the App's public key and
// returns the App. Use InstallApp to install it on an account.
func (e *Env) NewApp(t *testing.T, perms map[string]string) *App {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	app, err := e.Fake.RegisterApp(pemBytes, perms)
	if err != nil {
		t.Fatalf("RegisterApp: %v", err)
	}
	return &App{App: app, PrivateKey: key, Perms: copyMap(perms)}
}

// InstallApp installs an App on an account. repos nil means all repositories.
func (e *Env) InstallApp(t *testing.T, app *App, account string, repos []string, perms map[string]string) *ghfake.Installation {
	t.Helper()
	inst, err := e.Fake.Install(app.ID, account, repos, perms)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	return inst
}

func copyMap(in map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}

// SignJWT builds an RS256 JWT with arbitrary header/claims for tests.
func SignJWT(app *App, header map[string]any, claims map[string]any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	h := base64.RawURLEncoding.EncodeToString(hb)
	c := base64.RawURLEncoding.EncodeToString(cb)
	signing := h + "." + c
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, app.PrivateKey, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// AppJWT signs a valid App JWT at time now.
func AppJWT(app *App, now time.Time) string {
	return SignJWT(app, map[string]any{"alg": "RS256", "typ": "JWT"}, map[string]any{
		"iss": strconv.FormatInt(app.ID, 10),
		"iat": now.Add(-30 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(),
	})
}

// CreateOrg creates an org in the fake.
func (e *Env) CreateOrg(t *testing.T, login string) *ghfake.Org {
	t.Helper()
	org, err := e.Fake.CreateOrg(login)
	if err != nil {
		t.Fatalf("CreateOrg: %v", err)
	}
	return org
}

// User creates a persona user and a user token, storing the token in Env.
func (e *Env) User(t *testing.T, login string) (*ghfake.User, string) {
	t.Helper()
	u, err := e.Fake.CreateUser(login)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	token, err := e.Fake.IssueUserToken(login)
	if err != nil {
		t.Fatalf("IssueUserToken: %v", err)
	}
	e.mu.Lock()
	e.tokens[strings.ToLower(login)] = token
	e.mu.Unlock()
	return u, token
}

// UseToken records an existing token for a persona user, e.g. after reopening
// a state directory in a new Env.
func (e *Env) UseToken(login, token string) {
	e.mu.Lock()
	e.tokens[strings.ToLower(login)] = token
	e.mu.Unlock()
}

// Token returns the stored token for a persona user.
func (e *Env) Token(t *testing.T, login string) string {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	tok, ok := e.tokens[strings.ToLower(login)]
	if !ok {
		t.Fatalf("no token for user %s", login)
	}
	return tok
}

// SetOrgRole sets a user's org role.
func (e *Env) SetOrgRole(t *testing.T, login, org, role string) {
	t.Helper()
	if err := e.Fake.SetRole(login, org, "", role); err != nil {
		t.Fatalf("SetRole org: %v", err)
	}
}

// SetRepoRole sets a user's repo role.
func (e *Env) SetRepoRole(t *testing.T, login, org, repo, role string) {
	t.Helper()
	if err := e.Fake.SetRole(login, org, repo, role); err != nil {
		t.Fatalf("SetRole repo: %v", err)
	}
}

// CreateRepo creates a repo in the fake.
func (e *Env) CreateRepo(t *testing.T, owner, name string, private bool) *ghfake.Repo {
	t.Helper()
	repo, err := e.Fake.CreateRepo(owner, name, private)
	if err != nil {
		t.Fatalf("CreateRepo: %v", err)
	}
	return repo
}

// Client returns a go-github client pointed at this fake with the token.
func (e *Env) Client(t *testing.T, token string) *github.Client {
	t.Helper()
	client, err := github.NewClient(
		github.WithAuthToken(token),
		github.WithEnterpriseURLs(e.APIURL, e.APIURL),
	)
	if err != nil {
		t.Fatalf("github.NewClient: %v", err)
	}
	return client
}

// EnableOAuth configures an App's OAuth callback URLs and returns its client
// ID and a fresh client secret. Each call rotates the secret; the previous one
// stops working.
func (e *Env) EnableOAuth(t *testing.T, app *App, callbackURLs []string) (clientID, clientSecret string) {
	t.Helper()
	clientID, clientSecret, err := e.Fake.ConfigureOAuth(app.ID, callbackURLs)
	if err != nil {
		t.Fatalf("ConfigureOAuth: %v", err)
	}
	return clientID, clientSecret
}

// OAuthEndpoint returns the ghfake OAuth endpoints at the web root with
// client credentials sent in the token request form body.
func (e *Env) OAuthEndpoint() oauth2.Endpoint {
	return oauth2.Endpoint{
		AuthURL:   e.URL + "/login/oauth/authorize",
		TokenURL:  e.URL + "/login/oauth/access_token",
		AuthStyle: oauth2.AuthStyleInParams,
	}
}

var oauthPendingIDPattern = regexp.MustCompile(`name="pending_id" value="([^"]+)"`)

// OAuthSignIn drives ghfake's no-JS persona picker over plain HTTP without
// following redirects and returns the callback URL. An empty login submits
// Cancel.
func (e *Env) OAuthSignIn(t *testing.T, authURL, login string) *url.URL {
	t.Helper()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(authURL)
	if err != nil {
		t.Fatalf("GET authorize: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET authorize status = %d; body=%s", resp.StatusCode, body)
	}
	m := oauthPendingIDPattern.FindSubmatch(body)
	if m == nil {
		t.Fatalf("authorize page has no pending_id: %s", body)
	}
	form := url.Values{"pending_id": {string(m[1])}}
	if login == "" {
		form.Set("cancel", "1")
	} else {
		form.Set("login", login)
	}
	req, err := http.NewRequest(http.MethodPost, e.URL+"/login/oauth/authorize", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("new POST authorize: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST authorize: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("POST authorize status = %d; body=%s", resp2.StatusCode, body2)
	}
	loc := resp2.Header.Get("Location")
	if loc == "" {
		t.Fatalf("POST authorize returned no Location")
	}
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("parse callback URL: %v", err)
	}
	return u
}

// InstallationToken mints an installation token through the App JWT flow.
func (e *Env) InstallationToken(t *testing.T, app *App, installationID int64, opts *github.InstallationTokenOptions) *github.InstallationToken {
	t.Helper()
	gh := e.Client(t, AppJWT(app, time.Now()))
	tok, _, err := gh.Apps.CreateInstallationToken(t.Context(), installationID, opts)
	if err != nil {
		t.Fatalf("CreateInstallationToken: %v", err)
	}
	return tok
}

func gitClientEnv(home, token string) []string {
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
	return []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=" + home,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: " + auth,
	}
}

func runGit(t *testing.T, dir string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// PushOutcome is the result of a git push attempt against ghfake.
type PushOutcome struct {
	SHA      string
	Output   string
	Err      error
	Reason   string
	Rejected bool
}

func parsePushRejection(output string) (string, bool) {
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, "[remote rejected]") || strings.Contains(line, "[remote failure]") {
			if idx := strings.LastIndex(line, " ("); idx >= 0 && strings.HasSuffix(strings.TrimSpace(line), ")") {
				line = strings.TrimRight(line, "\r\n")
				return line[idx+2 : len(line)-1], true
			}
			return strings.TrimSpace(line), true
		}
	}
	return "", false
}

func (e *Env) prepareWorkTree(t *testing.T, login, owner, name, branch string, mutate func(dir string), commit bool, message string, fetchExisting bool) (work, home string, env []string, remote, sha string) {
	t.Helper()
	work = filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(filepath.Dir(work), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	token := e.Token(t, login)
	env = gitClientEnv(home, token)
	remote = e.GitURL + owner + "/" + name + ".git"
	runGit(t, work, env, "init", "-q", "-b", branch)
	runGit(t, work, env, "config", "user.name", login)
	runGit(t, work, env, "config", "user.email", login+"@ghfake.local")
	runGit(t, work, env, "remote", "add", "origin", remote)
	if fetchExisting {
		cmd := exec.Command("git", "ls-remote", "--heads", "origin")
		cmd.Dir = work
		cmd.Env = env
		lsOut, err := cmd.Output()
		if err != nil {
			t.Fatalf("git ls-remote: %v", err)
		}
		hasBranch, hasAny := false, len(bytes.TrimSpace(lsOut)) > 0
		for _, line := range strings.Split(string(lsOut), "\n") {
			if strings.HasSuffix(line, "\trefs/heads/"+branch) {
				hasBranch = true
			}
		}
		if hasBranch {
			runGit(t, work, env, "fetch", "-q", "origin", branch)
			runGit(t, work, env, "reset", "--hard", "-q", "FETCH_HEAD")
		} else if hasAny {
			base := "main"
			if !strings.Contains(string(lsOut), "\trefs/heads/main") {
				for _, line := range strings.Split(strings.TrimSpace(string(lsOut)), "\n") {
					if idx := strings.Index(line, "refs/heads/"); idx >= 0 {
						base = strings.TrimPrefix(line[idx:], "refs/heads/")
						break
					}
				}
			}
			runGit(t, work, env, "fetch", "-q", "origin", base)
			runGit(t, work, env, "reset", "--hard", "-q", "FETCH_HEAD")
		}
	}
	if mutate != nil {
		mutate(work)
	}
	if commit {
		runGit(t, work, env, "add", "-A")
		runGit(t, work, env, "commit", "-q", "-m", message)
		sha = strings.TrimSpace(runGit(t, work, env, "rev-parse", "HEAD"))
	}
	return work, home, env, remote, sha
}

func runGitAttempt(dir string, env []string, args ...string) PushOutcome {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	res := PushOutcome{Output: string(out), Err: err}
	if err != nil {
		res.Reason, res.Rejected = parsePushRejection(string(out))
	}
	return res
}

// Push pushes files as a new commit to branch in owner/name using the real git
// client against the smart HTTP endpoint. File values may be string, []byte or
// nil (delete). It returns the new commit SHA.
func (e *Env) Push(t *testing.T, login, owner, name, branch string, files map[string]any, message string) string {
	t.Helper()
	return e.PushWith(t, login, owner, name, branch, message, func(dir string) {
		for p, v := range files {
			full := filepath.Join(dir, filepath.FromSlash(p))
			switch val := v.(type) {
			case nil:
				if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
					t.Fatalf("remove %s: %v", p, err)
				}
			case string:
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", p, err)
				}
				if err := os.WriteFile(full, []byte(val), 0o644); err != nil {
					t.Fatalf("write %s: %v", p, err)
				}
			case []byte:
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", p, err)
				}
				if err := os.WriteFile(full, val, 0o644); err != nil {
					t.Fatalf("write %s: %v", p, err)
				}
			default:
				t.Fatalf("unsupported file value %T for %s", v, p)
			}
		}
	})
}

// PushAsAuthor pushes as login but commits with authorName/authorEmail as
// both author and committer, simulating a forged commit identity.
func (e *Env) PushAsAuthor(t *testing.T, login, authorName, authorEmail, owner, name, branch string, files map[string]any, message string) string {
	t.Helper()
	work, _, env, _, _ := e.prepareWorkTree(t, login, owner, name, branch, mutateFiles(t, files), false, "", true)
	runGit(t, work, env, "config", "user.name", authorName)
	runGit(t, work, env, "config", "user.email", authorEmail)
	runGit(t, work, env, "add", "-A")
	runGit(t, work, env, "commit", "-q", "-m", message)
	sha := strings.TrimSpace(runGit(t, work, env, "rev-parse", "HEAD"))
	runGit(t, work, env, "push", "-q", "origin", "HEAD:refs/heads/"+branch)
	return sha
}

// PushWith is Push with a callback to perform arbitrary file operations.
func (e *Env) PushWith(t *testing.T, login, owner, name, branch, message string, mutate func(dir string)) string {
	t.Helper()
	work := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(filepath.Dir(work), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	token := e.Token(t, login)
	env := gitClientEnv(home, token)
	remote := e.GitURL + owner + "/" + name + ".git"
	runGit(t, work, env, "init", "-q", "-b", branch)
	runGit(t, work, env, "config", "user.name", login)
	runGit(t, work, env, "config", "user.email", login+"@ghfake.local")
	runGit(t, work, env, "remote", "add", "origin", remote)
	// Fetch existing branch or the remote's default head if this is a new branch.
	cmd := exec.Command("git", "ls-remote", "--heads", "origin")
	cmd.Dir = work
	cmd.Env = env
	lsOut, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-remote: %v", err)
	}
	hasBranch, hasAny := false, len(bytes.TrimSpace(lsOut)) > 0
	for _, line := range strings.Split(string(lsOut), "\n") {
		if strings.HasSuffix(line, "\trefs/heads/"+branch) {
			hasBranch = true
		}
	}
	if hasBranch {
		runGit(t, work, env, "fetch", "-q", "origin", branch)
		runGit(t, work, env, "reset", "--hard", "-q", "FETCH_HEAD")
	} else if hasAny {
		// Branch from main (or the first remote branch) when creating a new branch.
		base := "main"
		if !strings.Contains(string(lsOut), "\trefs/heads/main") {
			for _, line := range strings.Split(strings.TrimSpace(string(lsOut)), "\n") {
				if idx := strings.Index(line, "refs/heads/"); idx >= 0 {
					base = strings.TrimPrefix(line[idx:], "refs/heads/")
					break
				}
			}
		}
		runGit(t, work, env, "fetch", "-q", "origin", base)
		runGit(t, work, env, "reset", "--hard", "-q", "FETCH_HEAD")
	}
	mutate(work)
	runGit(t, work, env, "add", "-A")
	runGit(t, work, env, "commit", "-q", "-m", message)
	sha := strings.TrimSpace(runGit(t, work, env, "rev-parse", "HEAD"))
	runGit(t, work, env, "push", "-q", "origin", "HEAD:refs/heads/"+branch)
	return sha
}

func mutateFiles(t *testing.T, files map[string]any) func(dir string) {
	return func(dir string) {
		for p, v := range files {
			full := filepath.Join(dir, filepath.FromSlash(p))
			switch val := v.(type) {
			case nil:
				if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
					t.Fatalf("remove %s: %v", p, err)
				}
			case string:
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", p, err)
				}
				if err := os.WriteFile(full, []byte(val), 0o644); err != nil {
					t.Fatalf("write %s: %v", p, err)
				}
			case []byte:
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", p, err)
				}
				if err := os.WriteFile(full, val, 0o644); err != nil {
					t.Fatalf("write %s: %v", p, err)
				}
			default:
				t.Fatalf("unsupported file value %T for %s", v, p)
			}
		}
	}
}

// PushResult is Push but returns the remote's rejection reason instead of
// failing the test when the fake refuses the push.
func (e *Env) PushResult(t *testing.T, login, owner, name, branch string, files map[string]any, message string) PushOutcome {
	t.Helper()
	work, _, env, _, sha := e.prepareWorkTree(t, login, owner, name, branch, mutateFiles(t, files), true, message, true)
	res := runGitAttempt(work, env, "push", "origin", "HEAD:refs/heads/"+branch)
	res.SHA = sha
	return res
}

// PushForce creates a rewritten commit and force-pushes it to branch.
func (e *Env) PushForce(t *testing.T, login, owner, name, branch string, files map[string]any, message string) PushOutcome {
	t.Helper()
	work, _, env, _, _ := e.prepareWorkTree(t, login, owner, name, branch, mutateFiles(t, files), true, message, true)
	runGit(t, work, env, "commit", "-q", "--amend", "--no-edit")
	sha := strings.TrimSpace(runGit(t, work, env, "rev-parse", "HEAD"))
	res := runGitAttempt(work, env, "push", "--force", "origin", "HEAD:refs/heads/"+branch)
	res.SHA = sha
	return res
}

// DeleteBranch attempts to delete branch with git push --delete.
func (e *Env) DeleteBranch(t *testing.T, login, owner, name, branch string) PushOutcome {
	t.Helper()
	work, _, env, _, _ := e.prepareWorkTree(t, login, owner, name, branch, nil, false, "", false)
	return runGitAttempt(work, env, "push", "origin", "--delete", "refs/heads/"+branch)
}

// PushExisting pushes an existing remote ref (srcRef) to dstRef without
// creating new commits, preserving the commit SHA.
func (e *Env) PushExisting(t *testing.T, login, owner, name, srcRef, dstRef string, force bool) PushOutcome {
	t.Helper()
	work, _, env, remote, _ := e.prepareWorkTree(t, login, owner, name, srcRef, nil, false, "", false)
	runGit(t, work, env, "remote", "set-url", "origin", remote)
	runGit(t, work, env, "fetch", "-q", "origin", srcRef)
	args := []string{"push"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, "origin", "FETCH_HEAD:refs/heads/"+dstRef)
	return runGitAttempt(work, env, args...)
}

// CreateRuleset creates a ruleset through go-github's Repositories.CreateRuleset.
func (e *Env) CreateRuleset(t *testing.T, login, owner, repo string, body github.RepositoryRuleset) *github.RepositoryRuleset {
	t.Helper()
	ctx := t.Context()
	rs, _, err := e.Client(t, e.Token(t, login)).Repositories.CreateRuleset(ctx, owner, repo, body)
	if err != nil {
		t.Fatalf("CreateRuleset: %v", err)
	}
	return rs
}

// ReceivedDelivery is one webhook request captured by Receiver.
type ReceivedDelivery struct {
	Event                      string
	DeliveryID                 string
	HookID                     string
	HookInstallationTargetType string
	HookInstallationTargetID   string
	Signature                  string
	UserAgent                  string
	Header                     http.Header
	Body                       []byte
}

// Receiver is a loopback webhook receiver for tests.
type Receiver struct {
	Server *httptest.Server
	URL    string

	mu         sync.Mutex
	deliveries []ReceivedDelivery
	status     int
}

func NewReceiver(t *testing.T) *Receiver {
	t.Helper()
	r := &Receiver{status: http.StatusOK}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		h := req.Header.Clone()
		r.mu.Lock()
		r.deliveries = append(r.deliveries, ReceivedDelivery{
			Event:                      h.Get("X-GitHub-Event"),
			DeliveryID:                 h.Get("X-GitHub-Delivery"),
			HookID:                     h.Get("X-GitHub-Hook-ID"),
			HookInstallationTargetType: h.Get("X-GitHub-Hook-Installation-Target-Type"),
			HookInstallationTargetID:   h.Get("X-GitHub-Hook-Installation-Target-ID"),
			Signature:                  h.Get("X-Hub-Signature-256"),
			UserAgent:                  h.Get("User-Agent"),
			Header:                     h,
			Body:                       body,
		})
		status := r.status
		r.mu.Unlock()
		w.WriteHeader(status)
		_, _ = w.Write([]byte("ok"))
	}))
	r.URL = r.Server.URL
	t.Cleanup(r.Server.Close)
	return r
}

func (r *Receiver) SetStatus(code int) {
	r.mu.Lock()
	r.status = code
	r.mu.Unlock()
}

func (r *Receiver) Deliveries() []ReceivedDelivery {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ReceivedDelivery, len(r.deliveries))
	copy(out, r.deliveries)
	return out
}

func (r *Receiver) Reset() {
	r.mu.Lock()
	r.deliveries = nil
	r.mu.Unlock()
}

// Verify checks a delivery's X-Hub-Signature-256 HMAC with hmac.Equal.
func (r *Receiver) Verify(secret string, d ReceivedDelivery) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(d.Body)
	want := "sha256=" + fmt.Sprintf("%x", mac.Sum(nil))
	return hmac.Equal([]byte(d.Signature), []byte(want))
}

// PushNewRoot creates an orphan commit (no parent) and pushes it to branch.
func (e *Env) PushNewRoot(t *testing.T, login, owner, name, branch string, files map[string]any, message string) PushOutcome {
	t.Helper()
	work, _, env, _, sha := e.prepareWorkTree(t, login, owner, name, branch, mutateFiles(t, files), true, message, false)
	res := runGitAttempt(work, env, "push", "origin", "HEAD:refs/heads/"+branch)
	res.SHA = sha
	return res
}

// PushMany pushes refspecs from a local repo whose checkout is baseBranch.
func (e *Env) PushMany(t *testing.T, login, owner, name, baseBranch string, force bool, refspecs ...string) PushOutcome {
	t.Helper()
	work, _, env, _, _ := e.prepareWorkTree(t, login, owner, name, baseBranch, nil, false, "", true)
	args := []string{"push"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, "origin")
	args = append(args, refspecs...)
	return runGitAttempt(work, env, args...)
}

// Merge calls go-github's PullRequests.Merge as login. Optional trailing
// arguments may include a commit message string and/or PullRequestOptions.
func (e *Env) Merge(t *testing.T, login, owner, repo string, number int, args ...any) (*github.PullRequestMergeResult, *github.Response, error) {
	t.Helper()
	var msg string
	var opts *github.PullRequestOptions
	for _, a := range args {
		switch v := a.(type) {
		case string:
			msg = v
		case *github.PullRequestOptions:
			opts = v
		case github.PullRequestOptions:
			cp := v
			opts = &cp
		}
	}
	return e.Client(t, e.Token(t, login)).PullRequests.Merge(context.Background(), owner, repo, number, msg, opts)
}

// CreateReview creates and submits a PR review as login.
func (e *Env) CreateReview(t *testing.T, login, owner, repo string, number int, event, body string) *github.PullRequestReview {
	t.Helper()
	ctx := context.Background()
	review, _, err := e.Client(t, e.Token(t, login)).PullRequests.CreateReview(ctx, owner, repo, number, &github.PullRequestReviewRequest{
		Event: github.String(event),
		Body:  github.String(body),
	})
	if err != nil {
		t.Fatalf("CreateReview: %v", err)
	}
	return review
}

// DismissReview marks a submitted APPROVED or CHANGES_REQUESTED review as
// DISMISSED, as GitHub does when a review is dismissed.
func (e *Env) DismissReview(t *testing.T, owner, repo string, number int, reviewID int64) {
	t.Helper()
	if err := e.Fake.DismissReview(owner, repo, number, reviewID); err != nil {
		t.Fatalf("DismissReview: %v", err)
	}
}

// PushManyFiles pushes n tiny files named <prefix><i>.txt on branch.
func (e *Env) PushManyFiles(t *testing.T, login, owner, name, branch, prefix string, n int, message string) string {
	t.Helper()
	files := make(map[string]any, n)
	for i := 0; i < n; i++ {
		files[prefix+strconv.Itoa(i)+".txt"] = "x\n"
	}
	return e.Push(t, login, owner, name, branch, files, message)
}

// PushSymlinks pushes a commit creating symlinks (link path -> target) on
// branch, creating parent directories as needed.
func (e *Env) PushSymlinks(t *testing.T, login, owner, name, branch, message string, links map[string]string) string {
	t.Helper()
	return e.PushWith(t, login, owner, name, branch, message, func(dir string) {
		for link, target := range links {
			full := filepath.Join(dir, filepath.FromSlash(link))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir for symlink %s: %v", link, err)
			}
			_ = os.Remove(full)
			if err := os.Symlink(target, full); err != nil {
				t.Fatalf("symlink %s -> %s: %v", link, target, err)
			}
		}
	})
}

// MustWriteFile writes a file under dir, creating parent directories.
func MustWriteFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

// MustSymlink creates a symlink under dir, creating parent directories.
func MustSymlink(t *testing.T, dir, rel, target string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	_ = os.Remove(full)
	if err := os.Symlink(target, full); err != nil {
		t.Fatalf("symlink %s -> %s: %v", rel, target, err)
	}
}

// CreatePR creates a PR and returns its number.
func (e *Env) CreatePR(t *testing.T, login, owner, name, title, body, head, base string) int {
	t.Helper()
	ctx := context.Background()
	in := github.CreatePullRequest{
		Title: github.String(title),
		Head:  head,
		Base:  base,
	}
	if body != "" {
		in.Body = github.String(body)
	}
	pr, _, err := e.Client(t, e.Token(t, login)).PullRequests.Create(ctx, owner, name, in)
	if err != nil {
		t.Fatalf("CreatePR: %v", err)
	}
	return pr.GetNumber()
}

// CreateRepoHook creates an active repository webhook.
func (e *Env) CreateRepoHook(t *testing.T, login, owner, name string, events []string, url, secret string) {
	t.Helper()
	active := true
	cfg := &github.HookConfig{URL: github.String(url), ContentType: github.String("json")}
	if secret != "" {
		cfg.Secret = github.String(secret)
	}
	if _, _, err := e.Client(t, e.Token(t, login)).Repositories.CreateHook(context.Background(), owner, name, &github.Hook{
		Active: &active,
		Events: events,
		Config: cfg,
	}); err != nil {
		t.Fatalf("CreateHook: %v", err)
	}
}

// SetNextRefActor stages the actor identity for the next successful ref change
// (see ghfake.Fake.SetNextRefActor). An empty login means an unknown actor.
func (e *Env) SetNextRefActor(t *testing.T, login, typ string) {
	t.Helper()
	if err := e.Fake.SetNextRefActor(login, typ); err != nil {
		t.Fatalf("SetNextRefActor: %v", err)
	}
}

// SetActivityLag hides the newest n activity entries from the activity API
// until cleared with 0.
func (e *Env) SetActivityLag(t *testing.T, owner, name string, n int) {
	t.Helper()
	if err := e.Fake.SetActivityLag(owner, name, n); err != nil {
		t.Fatalf("SetActivityLag: %v", err)
	}
}

// DeleteActivity removes one recorded activity entry, creating a history gap.
func (e *Env) DeleteActivity(t *testing.T, owner, name string, id int64) {
	t.Helper()
	if err := e.Fake.DeleteActivity(owner, name, id); err != nil {
		t.Fatalf("DeleteActivity: %v", err)
	}
}

// SetPullHeadRepo marks a PR's head as coming from another (fork) repo.
func (e *Env) SetPullHeadRepo(t *testing.T, owner, name string, number int, headOwner, headName string) {
	t.Helper()
	if err := e.Fake.SetPullHeadRepo(owner, name, number, headOwner, headName); err != nil {
		t.Fatalf("SetPullHeadRepo: %v", err)
	}
}

// UpdateAppHookConfig points the App's webhook at url with secret.
func (e *Env) UpdateAppHookConfig(t *testing.T, app *App, url, secret string) {
	t.Helper()
	cfg := github.HookConfig{URL: github.String(url), ContentType: github.String("json")}
	if secret != "" {
		cfg.Secret = github.String(secret)
	}
	client := e.Client(t, AppJWT(app, time.Now()))
	if _, _, err := client.Apps.UpdateHookConfig(context.Background(), cfg); err != nil {
		t.Fatalf("UpdateHookConfig: %v", err)
	}
}

// RenameRepo renames a repository while keeping its numeric ID.
func (e *Env) RenameRepo(t *testing.T, owner, name, newName string) *ghfake.Repo {
	t.Helper()
	repo, err := e.Fake.RenameRepo(owner, name, newName)
	if err != nil {
		t.Fatalf("RenameRepo: %v", err)
	}
	return repo
}
