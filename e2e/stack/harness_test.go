//go:build e2e

package stack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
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

	"github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

const (
	testOrg  = "acme"
	testRepo = "app"
)

// ---- HTTP trace with Authorization removed and tokens redacted ----

var traceTokenPatterns = []*regexp.Regexp{
	regexp.MustCompile(`mct_[A-Za-z0-9_-]{20,}`),
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`ghs_[A-Za-z0-9_]{20,}`),
}

func scrubTrace(s string) string {
	for _, re := range traceTokenPatterns {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	return s
}

type httpTracer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (tr *httpTracer) client() *http.Client {
	return &http.Client{Transport: &traceTransport{base: http.DefaultTransport, tr: tr}}
}

func (tr *httpTracer) record(method, path string, status int, body, errText string) {
	if len(body) > 1024 {
		body = body[:1024]
	}
	entry := map[string]any{
		"method": method,
		"path":   path,
		"status": status,
		"body":   scrubTrace(body),
	}
	if errText != "" {
		entry["error"] = scrubTrace(errText)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	tr.mu.Lock()
	tr.buf.Write(line)
	tr.buf.WriteByte('\n')
	tr.mu.Unlock()
}

func (tr *httpTracer) Bytes() []byte {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return append([]byte(nil), tr.buf.Bytes()...)
}

type traceTransport struct {
	base http.RoundTripper
	tr   *httpTracer
}

func (t *traceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	path := req.URL.Path
	if req.URL.RawQuery != "" {
		path += "?" + req.URL.RawQuery
	}
	if err != nil {
		t.tr.record(req.Method, path, 0, "", err.Error())
		return nil, err
	}
	resp.Body = &traceBody{
		rc:     resp.Body,
		tr:     t.tr,
		method: req.Method,
		path:   path,
		status: resp.StatusCode,
	}
	return resp, nil
}

type traceBody struct {
	rc     io.ReadCloser
	tr     *httpTracer
	method string
	path   string
	status int
	buf    []byte
	once   sync.Once
}

func (b *traceBody) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 && len(b.buf) < 1024 {
		take := n
		if len(b.buf)+take > 1024 {
			take = 1024 - len(b.buf)
		}
		b.buf = append(b.buf, p[:take]...)
	}
	return n, err
}

func (b *traceBody) Close() error {
	err := b.rc.Close()
	b.once.Do(func() {
		b.tr.record(b.method, b.path, b.status, string(b.buf), "")
	})
	return err
}

// ---- fixture ----

type fixture struct {
	t     *testing.T
	sf    *devstack.StackFile
	stack *devstacktest.Stack

	tracer     *httpTracer
	httpClient *http.Client
	controlTok string
	controlURL string
	userToken  string
	readToken  string
	checkToken string

	aliceClient *github.Client
	checkClient *github.Client
	git         *gitFixture
	baseSHA     string

	appID int64
}

func startM1Stack(t *testing.T) *devstacktest.Stack {
	t.Helper()
	return devstacktest.StartStack(t, devstacktest.Options{
		Bin:      mcBin,
		Root:     repoRootDir,
		AuditOrg: testOrg,
	})
}

func newFixture(t *testing.T, st *devstacktest.Stack) *fixture {
	t.Helper()
	fx := &fixture{t: t, stack: st, tracer: &httpTracer{}}
	fx.httpClient = fx.tracer.client()
	st.RegisterArtifact("http-trace.jsonl", fx.tracer.Bytes)
	fx.sf = st.File()
	fx.controlURL = strings.TrimSuffix(fx.sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	fx.readControlToken(t)
	appID, err := strconv.ParseInt(fx.sf.AppID, 10, 64)
	if err != nil {
		t.Fatalf("app_id %q: %v", fx.sf.AppID, err)
	}
	fx.appID = appID

	fx.control(http.MethodPost, "/orgs", map[string]string{"login": testOrg}, http.StatusCreated)
	fx.control(http.MethodPost, "/users", map[string]string{"login": "alice"}, http.StatusCreated)
	fx.control(http.MethodPut, "/roles", map[string]string{"user": "alice", "org": testOrg, "role": "owner"}, http.StatusOK)
	tokData := fx.control(http.MethodPost, "/users/alice/token", nil, http.StatusCreated)
	var tokResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokData, &tokResp); err != nil || tokResp.Token == "" {
		t.Fatalf("user token response: %v %s", err, tokData)
	}
	fx.userToken = tokResp.Token
	st.AddRedactSecret(fx.userToken)
	fx.control(http.MethodPost, "/repos", map[string]any{"owner": testOrg, "name": testRepo, "private": true}, http.StatusCreated)
	fx.control(http.MethodPost, "/installations", map[string]any{
		"app_id": fx.appID, "account": testOrg, "repos": []string{testOrg + "/" + testRepo},
	}, http.StatusCreated)

	fx.aliceClient = newGHClient(t, fx.sf.Ghfake.APIURL, fx.userToken, fx.httpClient)
	fx.createObserverClient(t)
	fx.seedPolicyAndToken(t)
	fx.registerWebhookSecret(t)

	fx.git = &gitFixture{t: t, gitURL: fx.sf.Ghfake.GitURL, token: fx.userToken}
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	fx.baseSHA = fx.git.push("main", map[string]string{"README.md": "base " + hex.EncodeToString(nonce) + "\n"}, "base")
	fx.createRuleset(t)
	return fx
}

func newGHClient(t *testing.T, apiURL, token string, hc *http.Client) *github.Client {
	t.Helper()
	client, err := github.NewClient(
		github.WithHTTPClient(hc),
		github.WithEnterpriseURLs(apiURL, apiURL),
		github.WithAuthToken(token),
	)
	if err != nil {
		t.Fatalf("github.NewClient: %v", err)
	}
	return client
}

func (fx *fixture) readControlToken(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fx.sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read control token: %v", err)
	}
	fx.controlTok = strings.TrimSpace(string(data))
	fx.stack.AddRedactSecret(fx.controlTok)
}

func (fx *fixture) control(method, path string, body any, want int) []byte {
	fx.t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			fx.t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, fx.controlURL+path, reader)
	if err != nil {
		fx.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+fx.controlTok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := fx.httpClient.Do(req)
	if err != nil {
		fx.t.Fatalf("control %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		fx.t.Fatalf("read control %s %s: %v", method, path, err)
	}
	if resp.StatusCode != want {
		fx.t.Fatalf("control %s %s status %d body %s, want %d", method, path, resp.StatusCode, data, want)
	}
	return data
}

func (fx *fixture) createRuleset(t *testing.T) {
	t.Helper()
	target := github.RulesetTargetBranch
	rule := github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks: []*github.RuleStatusCheck{
				{Context: checkname.ContextFor("main"), IntegrationID: github.Int64(fx.appID)},
			},
			StrictRequiredStatusChecksPolicy: false,
		},
	}
	body := github.RepositoryRuleset{
		Name:        checkname.ContextFor("main"),
		Target:      &target,
		Enforcement: github.RulesetEnforcementActive,
		Conditions: &github.RepositoryRulesetConditions{
			RefName: &github.RepositoryRulesetRefConditionParameters{
				Include: []string{"refs/heads/main"},
				Exclude: []string{},
			},
		},
		BypassActors: []*github.BypassActor{},
		Rules:        &rule,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, _, err := fx.aliceClient.Repositories.CreateRuleset(ctx, testOrg, testRepo, body); err != nil {
		t.Fatalf("create required-check ruleset: %v", err)
	}
}

// createObserverClient registers a read-only observer App through ghfake's
// control API and mints a checks:read installation token through the real App
// JWT flow. ghfake refuses user tokens on checks endpoints, so the test reads
// check runs as an installed App with only checks:read.
func (fx *fixture) createObserverClient(t *testing.T) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	appData := fx.control(http.MethodPost, "/apps", map[string]any{
		"public_key":  string(pubPEM),
		"permissions": map[string]string{"checks": "read"},
	}, http.StatusCreated)
	var appResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(appData, &appResp); err != nil || appResp.ID == 0 {
		t.Fatalf("observer app response: %v %s", err, appData)
	}
	instData := fx.control(http.MethodPost, "/installations", map[string]any{
		"app_id":  appResp.ID,
		"account": testOrg,
		"repos":   []string{testOrg + "/" + testRepo},
	}, http.StatusCreated)
	var instResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(instData, &instResp); err != nil || instResp.ID == 0 {
		t.Fatalf("observer installation response: %v %s", err, instData)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	defer clear(privPEM)
	signer, err := appkey.FromPEM(privPEM)
	if err != nil {
		t.Fatalf("observer appkey: %v", err)
	}
	ghClient, err := gh.New(fx.sf.Ghfake.APIURL, fx.httpClient)
	if err != nil {
		t.Fatalf("github.New: %v", err)
	}
	appClient, err := ghClient.NewAppClient(signer, strconv.FormatInt(appResp.ID, 10))
	if err != nil {
		t.Fatalf("NewAppClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tok, err := appClient.CreateInstallationToken(ctx, instResp.ID, map[string]string{"checks": "read"}, []string{testOrg + "/" + testRepo})
	if err != nil {
		t.Fatalf("observer installation token: %v", err)
	}
	fx.checkToken = tok.GetToken()
	fx.stack.AddRedactSecret(fx.checkToken)
	fx.checkClient = newGHClient(t, fx.sf.Ghfake.APIURL, fx.checkToken, fx.httpClient)
}

func (fx *fixture) seedPolicyAndToken(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	appDSN, err := store.DSNAs(fx.sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, appDSN)
	if err != nil {
		t.Fatalf("open mc_app pool: %v", err)
	}
	defer pool.Close()
	if _, err := policystore.SeedFirst(ctx, pool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org:    testOrg,
		Actor:  "init",
		Policy: checks.M1Policy([]string{"alice"}, []string{testOrg + "/" + testRepo}),
	}); err != nil {
		t.Fatalf("SeedFirst: %v", err)
	}
	token, err := apitest.IssueToken(ctx, pool, testOrg, api.ScopeRead, "e2e", time.Hour)
	if err != nil {
		t.Fatalf("IssueToken: %v", err)
	}
	fx.readToken = token
	fx.stack.AddRedactSecret(token)
}

func (fx *fixture) registerWebhookSecret(t *testing.T) {
	t.Helper()
	ids, err := secrets.LoadIdentityFile(filepath.Join(fx.sf.StackDir, "keys", "app.agekey"))
	if err != nil {
		t.Fatalf("load app age identity: %v", err)
	}
	bundle, err := sopsage.Load(filepath.Join(fx.sf.StackDir, "secrets"), secrets.App, ids)
	if err != nil {
		t.Fatalf("load app secrets: %v", err)
	}
	defer bundle.Destroy()
	raw, err := bundle.Bytes(secrets.GitHubWebhookSecret)
	if err != nil {
		t.Fatalf("read app webhook secret: %v", err)
	}
	secret := string(raw)
	clear(raw)
	if secret == "" {
		t.Fatal("webhook secret is empty")
	}
	fx.stack.AddRedactSecret(secret)
}

// refresh re-reads stack.json with the same tokens after a restart. Ports and
// the ghfake control token can change; the DB token and ghfake state persist.
func (fx *fixture) refresh(t *testing.T) {
	t.Helper()
	fx.sf = fx.stack.File()
	fx.controlURL = strings.TrimSuffix(fx.sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	fx.readControlToken(t)
	fx.aliceClient = newGHClient(t, fx.sf.Ghfake.APIURL, fx.userToken, fx.httpClient)
	fx.checkClient = newGHClient(t, fx.sf.Ghfake.APIURL, fx.checkToken, fx.httpClient)
	fx.registerWebhookSecret(t)
}

func (fx *fixture) openPR(t *testing.T, branch, title string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pr, _, err := fx.aliceClient.PullRequests.Create(ctx, testOrg, testRepo, github.CreatePullRequest{
		Title: github.String(title),
		Head:  branch,
		Base:  "main",
	})
	if err != nil {
		t.Fatalf("create PR %s: %v", branch, err)
	}
	return pr.GetNumber()
}

func (fx *fixture) mergePR(pr int) (*github.PullRequestMergeResult, *github.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return fx.aliceClient.PullRequests.Merge(ctx, testOrg, testRepo, pr, "", &github.PullRequestOptions{
		MergeMethod: "merge",
	})
}

func (fx *fixture) mainSHA(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	branch, _, err := fx.aliceClient.Repositories.GetBranch(ctx, testOrg, testRepo, "main", 0)
	if err != nil {
		t.Fatalf("get main branch: %v", err)
	}
	sha := branch.GetCommit().GetSHA()
	if sha == "" {
		t.Fatalf("main branch has no commit sha: %+v", branch)
	}
	return sha
}

func (fx *fixture) checkRuns(t *testing.T, head string) []*github.CheckRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, _, err := fx.checkClient.Checks.ListCheckRunsForRef(ctx, testOrg, testRepo, head, &github.ListCheckRunsOptions{
		Filter: github.String("all"),
	})
	if err != nil {
		t.Fatalf("list check runs for %s: %v", head, err)
	}
	return res.CheckRuns
}

func mergeCheckersRuns(runs []*github.CheckRun) []*github.CheckRun {
	var out []*github.CheckRun
	for _, run := range runs {
		if run.GetName() == checkname.ContextFor("main") {
			out = append(out, run)
		}
	}
	return out
}

func (fx *fixture) waitCheckRun(t *testing.T, head string, pred func([]*github.CheckRun) bool, timeout time.Duration) []*github.CheckRun {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last []*github.CheckRun
	for {
		last = mergeCheckersRuns(fx.checkRuns(t, head))
		if pred(last) {
			return last
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for check run on %s; runs=%d", head, len(last))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ---- git fixture ----

type gitFixture struct {
	t      *testing.T
	gitURL string
	token  string
}

func (g *gitFixture) git(dir string, env []string, args ...string) string {
	g.t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		g.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// push creates or updates branch with files and returns the pushed commit SHA.
func (g *gitFixture) push(branch string, files map[string]string, message string) string {
	g.t.Helper()
	work := filepath.Join(g.t.TempDir(), "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		g.t.Fatal(err)
	}
	home := filepath.Join(g.t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		g.t.Fatal(err)
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+g.token))
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"HOME=" + home,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: " + auth,
		"PATH=" + os.Getenv("PATH"),
	}
	g.git(work, env, "init", "-q", "-b", "main")
	g.git(work, env, "config", "user.name", "alice")
	g.git(work, env, "config", "user.email", "alice@ghfake.local")
	remote := strings.TrimRight(g.gitURL, "/") + "/" + testOrg + "/" + testRepo + ".git"
	g.git(work, env, "remote", "add", "origin", remote)
	lsOut := g.git(work, env, "ls-remote", "--heads", "origin")
	hasBranch, hasMain, hasAny := false, false, false
	for _, line := range strings.Split(strings.TrimSpace(lsOut), "\n") {
		if line == "" {
			continue
		}
		hasAny = true
		if strings.HasSuffix(line, "\trefs/heads/"+branch) {
			hasBranch = true
		}
		if strings.HasSuffix(line, "\trefs/heads/main") {
			hasMain = true
		}
	}
	switch {
	case hasBranch:
		g.git(work, env, "fetch", "-q", "origin", branch)
		g.git(work, env, "reset", "--hard", "-q", "FETCH_HEAD")
	case hasAny:
		base := "main"
		if !hasMain {
			for _, line := range strings.Split(strings.TrimSpace(lsOut), "\n") {
				if idx := strings.Index(line, "\trefs/heads/"); idx >= 0 {
					base = strings.TrimPrefix(line[idx:], "\trefs/heads/")
					break
				}
			}
		}
		g.git(work, env, "fetch", "-q", "origin", base)
		g.git(work, env, "reset", "--hard", "-q", "FETCH_HEAD")
	}
	for rel, content := range files {
		full := filepath.Join(work, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			g.t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			g.t.Fatal(err)
		}
	}
	g.git(work, env, "add", "-A")
	g.git(work, env, "commit", "-q", "-m", message)
	sha := strings.TrimSpace(g.git(work, env, "rev-parse", "HEAD"))
	g.git(work, env, "push", "-q", "origin", "HEAD:refs/heads/"+branch)
	return sha
}

// ---- SSE client ----

type eventStream struct {
	t          *testing.T
	appURL     string
	token      string
	client     *http.Client
	mu         sync.Mutex
	events     []apigen.EventRecord
	cursor     int64
	transcript bytes.Buffer
	err        error
	cancel     context.CancelFunc
	done       chan struct{}
	resumed    bool
}

func newEventStream(t *testing.T, appURL, token string, client *http.Client) *eventStream {
	t.Helper()
	s := &eventStream{t: t, appURL: appURL, token: token, client: client}
	if err := s.start(0, false); err != nil {
		t.Fatalf("open event stream: %v", err)
	}
	return s
}

func (s *eventStream) start(after int64, lastEventID bool) error {
	s.mu.Lock()
	appURL, token, client := s.appURL, s.token, s.client
	s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	reqURL := strings.TrimRight(appURL, "/") + "/v1/events"
	if !lastEventID {
		reqURL += "?after=" + strconv.FormatInt(after, 10)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		cancel()
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	if lastEventID {
		req.Header.Set("Last-Event-ID", strconv.FormatInt(after, 10))
		s.mu.Lock()
		s.resumed = true
		s.mu.Unlock()
	}
	resp, err := client.Do(req)
	if err != nil {
		cancel()
		return err
	}
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel()
		return fmt.Errorf("GET /v1/events status %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	done := make(chan struct{})
	s.mu.Lock()
	s.cancel = cancel
	s.done = done
	s.mu.Unlock()
	go s.read(ctx, resp.Body, done)
	return nil
}

func (s *eventStream) read(ctx context.Context, body io.ReadCloser, done chan struct{}) {
	defer close(done)
	defer body.Close()
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var eventName, idStr string
	var dataLines []string
	dispatch := func() bool {
		if len(dataLines) == 0 && eventName == "" {
			return true
		}
		if eventName == "error" {
			s.setErr(fmt.Errorf("event: error %s", strings.Join(dataLines, " ")))
			return false
		}
		data := strings.Join(dataLines, "\n")
		if data == "" {
			return true
		}
		var ev apigen.EventRecord
		if err := json.Unmarshal([]byte(data), &ev); err != nil {
			s.setErr(fmt.Errorf("decode event record: %v", err))
			return false
		}
		if idStr != "" && idStr != strconv.FormatInt(ev.Seq, 10) {
			s.setErr(fmt.Errorf("SSE id %q does not match record seq %d", idStr, ev.Seq))
			return false
		}
		s.add(ev)
		return true
	}
	for sc.Scan() {
		line := sc.Text()
		s.mu.Lock()
		s.transcript.WriteString(line)
		s.transcript.WriteByte('\n')
		s.mu.Unlock()
		if line == "" {
			if !dispatch() {
				return
			}
			eventName, idStr, dataLines = "", "", nil
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimPrefix(val, " ")
		switch field {
		case "event":
			eventName = val
		case "data":
			dataLines = append(dataLines, val)
		case "id":
			idStr = val
		}
	}
	if ctx.Err() != nil {
		return
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.setErr(fmt.Errorf("scan SSE: %w", err))
		return
	}
	// A clean EOF before the test canceled means the server closed the stream.
	dispatch()
	if !s.hasErr() {
		s.setErr(errors.New("event stream closed by server"))
	}
}

func (s *eventStream) setErr(err error) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
}

func (s *eventStream) hasErr() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err != nil
}

func (s *eventStream) add(ev apigen.EventRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return
	}
	if ev.Seq != s.cursor+1 {
		if ev.Seq <= s.cursor {
			s.err = fmt.Errorf("duplicate or out-of-order event seq %d after cursor %d", ev.Seq, s.cursor)
		} else {
			s.err = fmt.Errorf("gap in event stream: got seq %d after cursor %d", ev.Seq, s.cursor)
		}
		return
	}
	s.cursor = ev.Seq
	s.events = append(s.events, ev)
}

func (s *eventStream) Cursor() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursor
}

func (s *eventStream) Snapshot() []apigen.EventRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]apigen.EventRecord(nil), s.events...)
}

func (s *eventStream) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *eventStream) Transcript() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.transcript.Bytes()...)
}

func (s *eventStream) ResumedWithLastEventID() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resumed
}

// Detach closes the current connection cleanly and fails on any stream error
// observed so far. It does not discard collected events or transcript.
func (s *eventStream) Detach(t *testing.T) {
	t.Helper()
	s.mu.Lock()
	cancel, done, err := s.cancel, s.done, s.err
	s.cancel, s.done = nil, nil
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out closing event stream")
		}
	}
	if err != nil {
		t.Fatalf("event stream error: %v", err)
	}
}

// Resume reconnects with Last-Event-ID equal to the last seen seq (possibly to
// a restarted stack's new URL). Any gap or duplicate is recorded as an error.
func (s *eventStream) Resume(t *testing.T, appURL string, client *http.Client) {
	t.Helper()
	if err := s.ResumeErr(appURL, client); err != nil {
		t.Fatalf("resume event stream: %v", err)
	}
}

func (s *eventStream) ResumeErr(appURL string, client *http.Client) error {
	s.mu.Lock()
	cursor := s.cursor
	s.appURL = appURL
	if client != nil {
		s.client = client
	}
	s.mu.Unlock()
	return s.start(cursor, true)
}

func (s *eventStream) Wait(t *testing.T, desc string, timeout time.Duration, pred func([]apigen.EventRecord) bool) []apigen.EventRecord {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		evs := append([]apigen.EventRecord(nil), s.events...)
		err := s.err
		s.mu.Unlock()
		if err != nil {
			t.Fatalf("event stream error waiting for %s: %v", desc, err)
		}
		if pred(evs) {
			return evs
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; events=%v", desc, eventTypes(evs))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// WaitQuiet waits until no new events arrive for quiet, up to max.
func (s *eventStream) WaitQuiet(t *testing.T, quiet, max time.Duration) {
	t.Helper()
	start := time.Now()
	last := s.Cursor()
	quietSince := time.Now()
	for {
		time.Sleep(100 * time.Millisecond)
		if err := s.Err(); err != nil {
			t.Fatalf("event stream error while waiting for quiet: %v", err)
		}
		cur := s.Cursor()
		if cur != last {
			last = cur
			quietSince = time.Now()
		}
		if time.Since(quietSince) >= quiet {
			return
		}
		if time.Since(start) > max {
			t.Fatalf("events did not go quiet within %s; cursor=%d", max, cur)
		}
	}
}

// ---- event helpers ----

func eventTypes(evs []apigen.EventRecord) []string {
	out := make([]string, len(evs))
	for i, ev := range evs {
		out[i] = fmt.Sprintf("%d:%s", ev.Seq, ev.Type)
	}
	return out
}

func eventsOfType(evs []apigen.EventRecord, typ string) []apigen.EventRecord {
	var out []apigen.EventRecord
	for _, ev := range evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func payloadString(ev apigen.EventRecord, key string) string {
	v, _ := ev.Payload[key].(string)
	return v
}

func openedHead(ev apigen.EventRecord) string {
	key, _ := ev.Payload["key"].(map[string]any)
	h, _ := key["head"].(string)
	return h
}

func openedKey(ev apigen.EventRecord) (repo, head, base, policyHash string) {
	key, _ := ev.Payload["key"].(map[string]any)
	repo, _ = key["repo"].(string)
	head, _ = key["head"].(string)
	base, _ = key["base"].(string)
	policyHash, _ = key["policy_hash"].(string)
	return
}

func settledHead(ev apigen.EventRecord) string {
	key, _ := ev.Payload["key"].(map[string]any)
	h, _ := key["head"].(string)
	return h
}

func decisionOpenedForHead(evs []apigen.EventRecord, head string) *apigen.EventRecord {
	for i := range evs {
		if evs[i].Type == "decision.opened" && openedHead(evs[i]) == head {
			ev := evs[i]
			return &ev
		}
	}
	return nil
}

func decisionsRecordedForID(evs []apigen.EventRecord, id string) []apigen.EventRecord {
	var out []apigen.EventRecord
	for _, ev := range evs {
		if ev.Type == "decision.recorded" && (ev.Subject == id || payloadString(ev, "decision_id") == id) {
			out = append(out, ev)
		}
	}
	return out
}

func signerSettledForID(evs []apigen.EventRecord, id string) []apigen.EventRecord {
	var out []apigen.EventRecord
	for _, ev := range evs {
		if ev.Type == "signer.settled" && (ev.Subject == id || payloadString(ev, "decision_id") == id) {
			out = append(out, ev)
		}
	}
	return out
}

func waitHeldSettled(evs []apigen.EventRecord, head string) bool {
	open := decisionOpenedForHead(evs, head)
	if open == nil {
		return false
	}
	id := open.Subject
	rec := decisionsRecordedForID(evs, id)
	set := signerSettledForID(evs, id)
	return len(rec) > 0 && len(set) > 0
}

func expectedConclusion(outcome string) string {
	switch outcome {
	case "approved":
		return "success"
	case "held":
		return "failure"
	default:
		return "unknown"
	}
}

// ---- two-PR M1 scenario ----

type m1Scenario struct {
	fx       *fixture
	sse      *eventStream
	ciPR     int
	docsPR   int
	ciHead   string
	docsHead string
	ciDec    string
	docsDec  string
	events   []apigen.EventRecord
}

func (fx *fixture) startSSE() *eventStream {
	fx.t.Helper()
	sse := newEventStream(fx.t, fx.sf.App.URL, fx.readToken, fx.httpClient)
	fx.stack.RegisterArtifact("sse-transcript.txt", sse.Transcript)
	return sse
}

// runM1Scenario opens the workflow and README PRs and waits for both to settle
// (held and approved), returning the scenario with the SSE transcript.
func (fx *fixture) runM1Scenario() *m1Scenario {
	fx.t.Helper()
	sc := &m1Scenario{fx: fx}
	sc.sse = fx.startSSE()
	// Open both PRs after the stream is connected.
	ciHead := fx.git.push("ci-edit", map[string]string{
		".github/workflows/ci.yml": "name: ci\non: [push]\njobs: {}\n",
	}, "edit workflow")
	docsHead := fx.git.push("docs-edit", map[string]string{
		"README.md": "docs edit\n",
	}, "edit docs")
	sc.ciHead, sc.docsHead = ciHead, docsHead
	sc.ciPR = fx.openPR(fx.t, "ci-edit", "workflow change")
	sc.docsPR = fx.openPR(fx.t, "docs-edit", "docs change")
	sc.events = sc.sse.Wait(fx.t, "two M1 decisions settled", 90*time.Second, func(evs []apigen.EventRecord) bool {
		return waitHeldSettled(evs, ciHead) &&
			decisionOpenedForHead(evs, docsHead) != nil &&
			waitHeldSettled(evs, docsHead)
	})
	sc.ciDec = decisionOpenedForHead(sc.events, ciHead).Subject
	sc.docsDec = decisionOpenedForHead(sc.events, docsHead).Subject
	return sc
}

// ---- process and path helpers ----

func pidFromPidfile(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read pidfile %s: %v", path, err)
	}
	var rec struct {
		PID int `json:"pid"`
	}
	if err := json.Unmarshal(data, &rec); err != nil || rec.PID <= 0 {
		t.Fatalf("parse pidfile %s: %v", path, err)
	}
	return rec.PID
}

func stackPIDs(t *testing.T, stackDir string) map[string]int {
	t.Helper()
	out := map[string]int{}
	if pid := pidFromPidfile(t, filepath.Join(stackDir, "supervisor.pid")); pid > 0 {
		out["supervisor"] = pid
	}
	if entries, err := os.ReadDir(filepath.Join(stackDir, "run")); err == nil {
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".pid") {
				continue
			}
			out[strings.TrimSuffix(entry.Name(), ".pid")] = pidFromPidfile(t, filepath.Join(stackDir, "run", entry.Name()))
		}
	}
	if data, err := os.ReadFile(filepath.Join(stackDir, "pg", "data", "postmaster.pid")); err == nil {
		line := strings.TrimSpace(strings.SplitN(string(data), "\n", 2)[0])
		if pid, err := strconv.Atoi(line); err == nil {
			out["postgres"] = pid
		}
	}
	return out
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	text := string(data)
	idx := strings.LastIndexByte(text, ')')
	if idx < 0 || idx+1 >= len(text) {
		return false
	}
	fields := strings.Fields(text[idx+1:])
	if len(fields) == 0 {
		return false
	}
	return fields[0] != "Z" && fields[0] != "X"
}

func waitPIDGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if !processAlive(pid) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid %d survived", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func assertNoPIDsSurvive(t *testing.T, pids map[string]int) {
	t.Helper()
	for name, pid := range pids {
		waitPIDGone(t, pid, 15*time.Second)
		_ = name
	}
}

func dsnHost(t *testing.T, dsn string) string {
	t.Helper()
	for _, field := range strings.Fields(dsn) {
		if strings.HasPrefix(field, "host=") {
			return strings.TrimPrefix(field, "host=")
		}
	}
	t.Fatalf("DSN %q has no host=", dsn)
	return ""
}

func urlPort(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url %q: %v", raw, err)
	}
	return u.Port()
}

func runAuditVerifyInTest(t *testing.T, sf *devstack.StackFile) (int, string) {
	t.Helper()
	ownerDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mcBin, "audit", "verify", "--org", testOrg, "--dsn", ownerDSN)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"),
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("mc audit verify: %v\n%s", err, out)
		}
	}
	return code, string(out)
}
