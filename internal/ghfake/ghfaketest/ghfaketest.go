// Package ghfaketest holds test helpers for running ghfake in-process with
// go-github and the real git CLI.
package ghfaketest

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/google/go-github/v93/github"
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
