//go:build e2e

package stack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/sopsage"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

const (
	m2Org                = "local"
	m2Repo               = "app"
	m2Playwright         = 180 * time.Second
	m2PolicyWaitTimeout  = 15 * time.Second
	m2PolicyPollInterval = 50 * time.Millisecond
	m2FakeAAGUID         = "01020304050607080102030405060708"
	m2WrongAAGUID        = "ffffffffffffffffffffffffffffffff"
	m2BranchPrefix       = "s60-"
)

// m2Fixture is one real M2 stack (serve, worker, signer, Postgres, ghfake)
// plus the loopback controller the browser specs call between UI steps. All
// product and ghfake secrets stay in Go memory: API tokens, invite URLs,
// webhook secrets and the ghfake control token never enter env, argv, files
// or logs. The per-run controller bearer token reaches Playwright only through
// the allowlisted MC_E2E_CONTROL_TOKEN child variable, is registered for
// redaction, and never appears in argv, stack files, logs or artifacts.
type m2Fixture struct {
	t     *testing.T
	stack *devstacktest.Stack
	sf    *devstack.StackFile

	tracer           *httpTracer
	httpClient       *http.Client
	controlURL       string
	ghfakeControlTok string
	m2ControlToken   string
	appID            int64
	baseSHA          string

	appDSN  string
	appPool *pgxpool.Pool

	userTokens  map[string]string
	clients     map[string]*github.Client
	checkToken  string
	checkClient *github.Client

	readToken    string
	proposeToken string
	sse          *eventStream
	enrollSvc    *enroll.Service

	secretsLock sync.Mutex
	secrets     []string

	bootstrapInviteURL string

	lastPRPolicyHash string
	policyLock       sync.Mutex

	ctrl *m2Controller
}

func startM2Stack(t *testing.T) *devstacktest.Stack {
	t.Helper()
	return devstacktest.StartStack(t, devstacktest.Options{
		Bin:      mcBin,
		Root:     repoRootDir,
		AuditOrg: m2Org,
	})
}

func newM2Fixture(t *testing.T, st *devstacktest.Stack) *m2Fixture {
	t.Helper()
	sf := st.File()
	fx := &m2Fixture{
		t:          t,
		stack:      st,
		sf:         sf,
		tracer:     &httpTracer{},
		userTokens: map[string]string{},
		clients:    map[string]*github.Client{},
	}
	fx.httpClient = fx.tracer.client()
	st.RegisterArtifact("http-trace.jsonl", fx.tracer.Bytes)

	preflightM2UI(t, sf.App.URL)

	inviteURL := st.InviteURL()
	if inviteURL == "" {
		t.Fatal("M2 dev stack did not print a one-time invite URL")
	}
	parsed, err := url.Parse(inviteURL)
	if err != nil || parsed.Hostname() != "localhost" || parsed.Path != "/enroll" {
		t.Fatalf("bootstrap invite URL is malformed: %v", err)
	}
	bootstrapToken := strings.TrimPrefix(parsed.Fragment, "token=")
	if len(bootstrapToken) != 43 {
		t.Fatalf("bootstrap invite token length = %d, want 43", len(bootstrapToken))
	}
	fx.bootstrapInviteURL = inviteURL
	fx.addSecret(bootstrapToken)
	fx.addSecret(inviteURL)

	fx.controlURL = strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	tokBytes, err := os.ReadFile(filepath.Join(sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read ghfake control token: %v", err)
	}
	fx.ghfakeControlTok = strings.TrimSpace(string(tokBytes))
	if fx.ghfakeControlTok == "" {
		t.Fatal("ghfake control token is empty")
	}
	fx.addSecret(fx.ghfakeControlTok)

	m2TokenRaw := make([]byte, 32)
	if _, err := rand.Read(m2TokenRaw); err != nil {
		t.Fatalf("generate M2 controller token: %v", err)
	}
	fx.m2ControlToken = base64.RawURLEncoding.EncodeToString(m2TokenRaw)
	if len(fx.m2ControlToken) != 43 {
		t.Fatalf("M2 controller token length = %d, want 43", len(fx.m2ControlToken))
	}
	fx.addSecret(fx.m2ControlToken)
	appID, err := strconv.ParseInt(sf.AppID, 10, 64)
	if err != nil || appID <= 0 {
		t.Fatalf("app_id %q: %v", sf.AppID, err)
	}
	fx.appID = appID

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	fx.appDSN, err = store.DSNAs(sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("derive mc_app DSN: %v", err)
	}
	fx.appPool, err = pgxpool.New(ctx, fx.appDSN)
	if err != nil {
		t.Fatalf("open mc_app pool: %v", err)
	}
	if err := fx.appPool.Ping(ctx); err != nil {
		t.Fatalf("connect mc_app pool: %v", err)
	}
	t.Cleanup(fx.appPool.Close)

	fx.seedGhfakeWorld()

	fx.enrollSvc = enroll.NewService(fx.appPool, enroll.Options{})

	fx.readToken, err = apitest.IssueToken(ctx, fx.appPool, m2Org, api.ScopeRead, "e2e-m2", time.Hour)
	if err != nil {
		t.Fatalf("issue read token: %v", err)
	}
	fx.addSecret(fx.readToken)
	fx.proposeToken, err = apitest.IssueToken(ctx, fx.appPool, m2Org, api.ScopePropose, "e2e-m2", time.Hour)
	if err != nil {
		t.Fatalf("issue propose token: %v", err)
	}
	fx.addSecret(fx.proposeToken)

	fx.sse = newEventStream(t, sf.App.URL, fx.readToken, fx.httpClient)
	st.RegisterArtifact("sse-transcript.txt", fx.sse.Transcript)

	fx.ctrl = newM2Controller(fx)
	ctrlServer := httptest.NewServer(fx.ctrl.handler())
	t.Cleanup(ctrlServer.Close)
	fx.ctrl.serverURL = ctrlServer.URL
	return fx
}

// preflightM2UI fails fast with an actionable message when the real Vite UI
// was not built into internal/webui/assets. The Playwright specs run the same
// check.
func preflightM2UI(t *testing.T, appURL string) {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(strings.TrimRight(appURL, "/") + "/sign-in")
	if err != nil {
		t.Fatalf("M2 UI preflight GET /sign-in: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusServiceUnavailable {
		var problem struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(data, &problem) == nil && problem.Code == "ui_not_built" {
			t.Fatal("M2 UI preflight got 503 ui_not_built; run make web")
		}
		t.Fatalf("M2 UI preflight got 503; run make web")
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("M2 UI preflight GET /sign-in status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("M2 UI preflight content-type = %q, want HTML", ct)
	}
}

func (fx *m2Fixture) addSecret(s string) {
	if s == "" {
		return
	}
	fx.secretsLock.Lock()
	fx.secrets = append(fx.secrets, s)
	fx.secretsLock.Unlock()
	fx.stack.AddRedactSecret(s)
}

func (fx *m2Fixture) scrub(s string) string {
	s = scrubTrace(s)
	fx.secretsLock.Lock()
	secrets := append([]string(nil), fx.secrets...)
	fx.secretsLock.Unlock()
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	return s
}

func (fx *m2Fixture) seedGhfakeWorld() {
	t := fx.t
	t.Helper()
	fx.control(http.MethodPost, "/orgs", map[string]string{"login": m2Org}, http.StatusCreated)
	for _, login := range []string{"alice", "bob", "carol"} {
		fx.control(http.MethodPost, "/users", map[string]string{"login": login}, http.StatusCreated)
	}
	fx.control(http.MethodPut, "/roles", map[string]string{"user": "alice", "org": m2Org, "role": "owner"}, http.StatusOK)
	fx.control(http.MethodPut, "/roles", map[string]string{"user": "bob", "org": m2Org, "role": "write"}, http.StatusOK)
	fx.control(http.MethodPut, "/roles", map[string]string{"user": "carol", "org": m2Org, "role": "write"}, http.StatusOK)
	for _, login := range []string{"alice", "bob", "carol"} {
		data := fx.control(http.MethodPost, "/users/"+login+"/token", nil, http.StatusCreated)
		var tokResp struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(data, &tokResp); err != nil || tokResp.Token == "" {
			t.Fatalf("user token %s: %v", login, err)
		}
		fx.addSecret(tokResp.Token)
		fx.userTokens[login] = tokResp.Token
		fx.clients[login] = newGHClient(t, fx.sf.Ghfake.APIURL, tokResp.Token, fx.httpClient)
	}
	fx.control(http.MethodPost, "/repos", map[string]any{"owner": m2Org, "name": m2Repo, "private": true}, http.StatusCreated)
	fx.control(http.MethodPost, "/installations", map[string]any{
		"app_id": fx.appID, "account": m2Org, "repos": []string{m2Org + "/" + m2Repo},
	}, http.StatusCreated)
	fx.createObserverClient()
	fx.registerWebhookSecret()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	base, err := fx.gitPushCtx(ctx, "main", map[string]string{
		"README.md": "M2 e2e base\n",
	}, "initial commit", "alice")
	if err != nil {
		t.Fatalf("push base commit: %v", err)
	}
	fx.baseSHA = base
	fx.createRuleset()
}

func (fx *m2Fixture) control(method, path string, body any, want int) []byte {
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
	req.Header.Set("Authorization", "Bearer "+fx.ghfakeControlTok)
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
		fx.t.Fatalf("control %s %s status %d, want %d", method, path, resp.StatusCode, want)
	}
	return data
}

func (fx *m2Fixture) registerWebhookSecret() {
	fx.t.Helper()
	ids, err := secrets.LoadIdentityFile(filepath.Join(fx.sf.StackDir, "keys", "app.agekey"))
	if err != nil {
		fx.t.Fatalf("load app age identity: %v", err)
	}
	bundle, err := sopsage.Load(filepath.Join(fx.sf.StackDir, "secrets"), secrets.App, ids)
	if err != nil {
		fx.t.Fatalf("load app secrets: %v", err)
	}
	defer bundle.Destroy()
	raw, err := bundle.Bytes(secrets.GitHubWebhookSecret)
	if err != nil {
		fx.t.Fatalf("read webhook secret: %v", err)
	}
	secret := string(raw)
	clear(raw)
	if secret == "" {
		fx.t.Fatal("webhook secret is empty")
	}
	fx.addSecret(secret)
}

func (fx *m2Fixture) createObserverClient() {
	t := fx.t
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
		t.Fatalf("observer app response: %v", err)
	}
	instData := fx.control(http.MethodPost, "/installations", map[string]any{
		"app_id":  appResp.ID,
		"account": m2Org,
		"repos":   []string{m2Org + "/" + m2Repo},
	}, http.StatusCreated)
	var instResp struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(instData, &instResp); err != nil || instResp.ID == 0 {
		t.Fatalf("observer installation response: %v", err)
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
	tok, err := appClient.CreateInstallationToken(ctx, instResp.ID, map[string]string{"checks": "read"}, []string{m2Org + "/" + m2Repo})
	if err != nil {
		t.Fatalf("observer installation token: %v", err)
	}
	fx.checkToken = tok.GetToken()
	fx.addSecret(fx.checkToken)
	fx.checkClient = newGHClient(t, fx.sf.Ghfake.APIURL, fx.checkToken, fx.httpClient)
}

func (fx *m2Fixture) createRuleset() {
	t := fx.t
	t.Helper()
	target := github.RulesetTargetBranch
	rule := github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks: []*github.RuleStatusCheck{
				{Context: "merge-checkers", IntegrationID: github.Int64(fx.appID)},
			},
			StrictRequiredStatusChecksPolicy: false,
		},
	}
	body := github.RepositoryRuleset{
		Name:        "gate",
		Target:      &target,
		Enforcement: github.RulesetEnforcementActive,
		Conditions: &github.RepositoryRulesetConditions{
			RefName: &github.RepositoryRulesetRefConditionParameters{
				Include: []string{"~DEFAULT_BRANCH"},
				Exclude: []string{},
			},
		},
		BypassActors: []*github.BypassActor{},
		Rules:        &rule,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, _, err := fx.clients["alice"].Repositories.CreateRuleset(ctx, m2Org, m2Repo, body); err != nil {
		t.Fatalf("create required-check ruleset: %v", err)
	}
}

func (fx *m2Fixture) latestPolicy(ctx context.Context) (engine.Policy, string, error) {
	tx, err := fx.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return engine.Policy{}, "", err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return facts.LatestPolicy(ctx, tx, m2Org)
}

func (fx *m2Fixture) latestRP(ctx context.Context) (facts.GateRPConfigured, error) {
	tx, err := fx.appPool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts.GateRPConfigured{}, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return facts.LatestRP(ctx, tx, m2Org)
}

func (fx *m2Fixture) mainSHACtx(ctx context.Context) (string, error) {
	branch, _, err := fx.clients["alice"].Repositories.GetBranch(ctx, m2Org, m2Repo, "main", 0)
	if err != nil {
		return "", fmt.Errorf("get main branch: %w", err)
	}
	sha := branch.GetCommit().GetSHA()
	if sha == "" {
		return "", fmt.Errorf("main branch has no commit sha")
	}
	return sha, nil
}

func (fx *m2Fixture) gitPushCtx(ctx context.Context, branch string, files map[string]string, message, login string) (string, error) {
	token := fx.userTokens[login]
	if token == "" {
		return "", fmt.Errorf("unknown ghfake user %q", login)
	}
	work, err := os.MkdirTemp("", "mc-m2-git-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	home := filepath.Join(work, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	repo := filepath.Join(work, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		return "", err
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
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
	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = repo
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("git %s: %v: %s", args[0], err, fx.scrub(tailString(string(out), 512)))
		}
		return string(out), nil
	}
	if _, err := run("init", "-q", "-b", "main"); err != nil {
		return "", err
	}
	if _, err := run("config", "user.name", login); err != nil {
		return "", err
	}
	if _, err := run("config", "user.email", login+"@ghfake.local"); err != nil {
		return "", err
	}
	remote := strings.TrimRight(fx.sf.Ghfake.GitURL, "/") + "/" + m2Org + "/" + m2Repo + ".git"
	if _, err := run("remote", "add", "origin", remote); err != nil {
		return "", err
	}
	lsOut, err := run("ls-remote", "--heads", "origin")
	if err != nil {
		return "", err
	}
	hasBranch, hasMain, hasAny := false, false, false
	base := "main"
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
		if _, err := run("fetch", "-q", "origin", branch); err != nil {
			return "", err
		}
		if _, err := run("reset", "--hard", "-q", "FETCH_HEAD"); err != nil {
			return "", err
		}
	case hasAny:
		if !hasMain {
			for _, line := range strings.Split(strings.TrimSpace(lsOut), "\n") {
				if idx := strings.Index(line, "\trefs/heads/"); idx >= 0 {
					base = strings.TrimPrefix(line[idx:], "\trefs/heads/")
					break
				}
			}
		}
		if _, err := run("fetch", "-q", "origin", base); err != nil {
			return "", err
		}
		if _, err := run("reset", "--hard", "-q", "FETCH_HEAD"); err != nil {
			return "", err
		}
	}
	for rel, content := range files {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return "", err
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			return "", err
		}
	}
	if _, err := run("add", "-A"); err != nil {
		return "", err
	}
	if _, err := run("commit", "-q", "-m", message); err != nil {
		return "", err
	}
	shaOut, err := run("rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	if _, err := run("push", "-q", "origin", "HEAD:refs/heads/"+branch); err != nil {
		return "", err
	}
	return strings.TrimSpace(shaOut), nil
}

func (fx *m2Fixture) openPRCtx(ctx context.Context, login, branch, title string) (int, error) {
	client := fx.clients[login]
	if client == nil {
		return 0, fmt.Errorf("unknown ghfake user %q", login)
	}
	pr, _, err := client.PullRequests.Create(ctx, m2Org, m2Repo, github.CreatePullRequest{
		Title: github.String(title),
		Head:  branch,
		Base:  "main",
	})
	if err != nil {
		return 0, fmt.Errorf("create PR %s: %w", branch, err)
	}
	return pr.GetNumber(), nil
}

func (fx *m2Fixture) waitDecisionCtx(ctx context.Context, head string, timeout time.Duration) (decisionID, policyHash, base string, err error) {
	evs, err := fx.sse.waitCtx(ctx, timeout, func(evs []apigen.EventRecord) bool {
		open := decisionOpenedForHead(evs, head)
		if open == nil {
			return false
		}
		id := open.Subject
		if id == "" {
			id = payloadString(*open, "decision_id")
		}
		if id == "" {
			return false
		}
		return len(decisionsRecordedForID(evs, id)) > 0 && len(signerSettledForID(evs, id)) > 0
	})
	if err != nil {
		return "", "", "", fmt.Errorf("wait settled decision for head %s: %w; events=%v", head, err, eventTypes(evs))
	}
	open := decisionOpenedForHead(evs, head)
	if open == nil {
		return "", "", "", fmt.Errorf("no decision.opened for head %s", head)
	}
	decisionID = open.Subject
	if decisionID == "" {
		decisionID = payloadString(*open, "decision_id")
	}
	_, _, base, policyHash = openedKey(*open)
	return decisionID, policyHash, base, nil
}

func (fx *m2Fixture) waitCheckRunCtx(ctx context.Context, head, decisionID, wantConclusion string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last []string
	for {
		runs, _, err := fx.checkClient.Checks.ListCheckRunsForRef(ctx, m2Org, m2Repo, head, &github.ListCheckRunsOptions{
			Filter: github.String("all"),
		})
		if err == nil {
			last = last[:0]
			for _, run := range runs.CheckRuns {
				if run.GetName() != "merge-checkers" {
					continue
				}
				last = append(last, fmt.Sprintf("%s:%s:%s", run.GetExternalID(), run.GetStatus(), run.GetConclusion()))
				if run.GetConclusion() == "neutral" {
					return fmt.Errorf("merge-checkers check run on %s posted neutral", head)
				}
				if run.GetExternalID() == decisionID && run.GetStatus() == "completed" &&
					run.GetConclusion() == wantConclusion && run.GetHeadSHA() == head {
					return nil
				}
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for %s check run on head %s decision %s; runs=%v", wantConclusion, head, decisionID, last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// waitReleasedCtx waits for the signer to settle decisionID with conclusion
// and for the matching ghfake check run.
func (fx *m2Fixture) waitReleasedCtx(ctx context.Context, head, decisionID, conclusion string, timeout time.Duration) error {
	_, err := fx.sse.waitCtx(ctx, timeout, func(evs []apigen.EventRecord) bool {
		settled := signerSettledForID(evs, decisionID)
		if len(settled) == 0 {
			return false
		}
		return payloadString(settled[len(settled)-1], "conclusion") == conclusion
	})
	if err != nil {
		return fmt.Errorf("wait signer.settled %s for decision %s: %w", conclusion, decisionID, err)
	}
	return fx.waitCheckRunCtx(ctx, head, decisionID, conclusion, timeout)
}

// ---- loopback controller ----

type pendingEnroll struct {
	personID      string
	approvedLogin string
	nonce         string
	expires       int64
	action        enroll.EnrollAction
}

type m2MergeAttempt struct {
	PR         int    `json:"pr"`
	Author     string `json:"author"`
	Status     int    `json:"status"`
	Merged     bool   `json:"merged"`
	SHA        string `json:"sha"`
	MainBefore string `json:"main_before"`
	MainAfter  string `json:"main_after"`
}

type m2Controller struct {
	fx        *m2Fixture
	serverURL string

	mu               sync.Mutex
	pendingEnroll    map[string]*pendingEnroll
	personAddByLogin map[string]string
	resolvedLogins   map[string]string
	attempts         []m2MergeAttempt
}

func newM2Controller(fx *m2Fixture) *m2Controller {
	return &m2Controller{
		fx:               fx,
		pendingEnroll:    map[string]*pendingEnroll{},
		personAddByLogin: map[string]string{},
		resolvedLogins:   map[string]string{},
	}
}

func (c *m2Controller) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/bootstrap-invite", c.handleBootstrapInvite)
	mux.HandleFunc("/invite/prepare", c.handleInvitePrepare)
	mux.HandleFunc("/invite/finish", c.handleInviteFinish)
	mux.HandleFunc("/proposals", c.handleProposals)
	mux.HandleFunc("/prs", c.handlePRs)
	mux.HandleFunc("/merge", c.handleMerge)
	mux.HandleFunc("/wait-check", c.handleWaitCheck)
	mux.HandleFunc("/state", c.handleState)
	return c.requireBearerAuth(mux)
}

// requireBearerAuth protects every controller route with the per-run token
// before method, content-type or body handling. Unauthorized responses are a
// fixed JSON error (never echoing headers or the token) with no CORS headers.
func (c *m2Controller) requireBearerAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		got := ""
		if strings.HasPrefix(header, prefix) {
			got = header[len(prefix):]
		}
		want := c.fx.m2ControlToken
		if want == "" || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			c.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (c *m2Controller) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (c *m2Controller) writeErr(w http.ResponseWriter, status int, err error) {
	c.writeJSON(w, status, map[string]string{"error": c.fx.scrub(err.Error())})
}

func decodeControlJSON(w http.ResponseWriter, r *http.Request, v any) error {
	if r.Method != http.MethodPost {
		return fmt.Errorf("method not allowed")
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("content type must be application/json")
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (c *m2Controller) resolvePersonForLogin(ctx context.Context, login string) (string, error) {
	lowerLogin := strings.ToLower(strings.TrimSpace(login))
	if lowerLogin == "" {
		return "", fmt.Errorf("login is required")
	}
	c.mu.Lock()
	cached := c.resolvedLogins[lowerLogin]
	proposalID := c.personAddByLogin[lowerLogin]
	c.mu.Unlock()
	if cached != "" {
		return cached, nil
	}
	var personID string
	err := c.fx.appPool.QueryRow(ctx,
		`SELECT person_id FROM public.persons WHERE org_id=$1 AND lower(github_login)=lower($2)`,
		m2Org, lowerLogin,
	).Scan(&personID)
	if err == nil && personID != "" {
		c.mu.Lock()
		c.resolvedLogins[lowerLogin] = personID
		c.mu.Unlock()
		return personID, nil
	}
	if err != nil && err != pgx.ErrNoRows {
		return "", fmt.Errorf("resolve person by login: %w", err)
	}
	if proposalID == "" {
		return "", fmt.Errorf("no person or applied person.add proposal for login %q", login)
	}
	var body []byte
	err = c.fx.appPool.QueryRow(ctx,
		`SELECT body FROM public.events WHERE org_id=$1 AND type=$2 AND subject=$3 ORDER BY seq DESC LIMIT 1`,
		m2Org, facts.TypeProposalApplied, proposalID,
	).Scan(&body)
	if err != nil {
		if err == pgx.ErrNoRows {
			return "", fmt.Errorf("person.add proposal for login %q is not applied yet", login)
		}
		return "", fmt.Errorf("load proposal.applied: %w", err)
	}
	var env struct {
		Payload facts.ProposalApplied `json:"payload"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.Payload.PersonID == "" {
		return "", fmt.Errorf("proposal.applied has no person id")
	}
	c.mu.Lock()
	c.resolvedLogins[lowerLogin] = env.Payload.PersonID
	c.mu.Unlock()
	return env.Payload.PersonID, nil
}

func (c *m2Controller) handleBootstrapInvite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		c.writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	if c.fx.bootstrapInviteURL == "" {
		c.writeErr(w, http.StatusNotFound, fmt.Errorf("no bootstrap invite on this stack"))
		return
	}
	c.writeJSON(w, http.StatusOK, map[string]any{"invite_url": c.fx.bootstrapInviteURL})
}

func (c *m2Controller) handleInvitePrepare(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetLogin   string `json:"target_login"`
		TargetPerson  string `json:"target_person_id"`
		ApprovedLogin string `json:"approved_login"`
	}
	if err := decodeControlJSON(w, r, &req); err != nil {
		c.writeErr(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	personID := req.TargetPerson
	if personID == "" {
		if req.TargetLogin == "" {
			c.writeErr(w, http.StatusBadRequest, fmt.Errorf("target_login or target_person_id is required"))
			return
		}
		var err error
		personID, err = c.resolvePersonForLogin(ctx, req.TargetLogin)
		if err != nil {
			c.writeErr(w, http.StatusConflict, err)
			return
		}
	}
	approved := req.ApprovedLogin
	if approved == "" && req.TargetLogin != "" {
		approved = req.TargetLogin
	}
	rp, err := c.fx.latestRP(ctx)
	if err != nil {
		c.writeErr(w, http.StatusInternalServerError, fmt.Errorf("load gate RP: %w", err))
		return
	}
	nonceRaw := make([]byte, 32)
	if _, err := rand.Read(nonceRaw); err != nil {
		c.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	expires := time.Now().Add(10 * time.Minute).Unix()
	action := enroll.EnrollAction{
		Action:   "key.enroll",
		Org:      m2Org,
		PersonID: personID,
		Nonce:    nonce,
		Expires:  expires,
	}
	digest, err := action.Digest()
	if err != nil {
		c.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	idRaw := make([]byte, 16)
	if _, err := rand.Read(idRaw); err != nil {
		c.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	challengeID := "drv_" + hex.EncodeToString(idRaw)
	c.mu.Lock()
	c.pendingEnroll[challengeID] = &pendingEnroll{
		personID:      personID,
		approvedLogin: approved,
		nonce:         nonce,
		expires:       expires,
		action:        action,
	}
	c.mu.Unlock()
	c.writeJSON(w, http.StatusOK, map[string]any{
		"challenge_id": challengeID,
		"challenge":    base64.RawURLEncoding.EncodeToString(digest[:]),
		"rp_id":        rp.RPID,
	})
}

func (c *m2Controller) handleInviteFinish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeID string `json:"challenge_id"`
		Assertion   struct {
			CredentialID      string `json:"credential_id"`
			AuthenticatorData string `json:"authenticator_data"`
			ClientDataJSON    string `json:"client_data_json"`
			Signature         string `json:"signature"`
			UserHandle        string `json:"user_handle"`
		} `json:"assertion"`
	}
	if err := decodeControlJSON(w, r, &req); err != nil {
		c.writeErr(w, http.StatusBadRequest, err)
		return
	}
	c.mu.Lock()
	pending := c.pendingEnroll[req.ChallengeID]
	delete(c.pendingEnroll, req.ChallengeID)
	c.mu.Unlock()
	if pending == nil {
		c.writeErr(w, http.StatusConflict, fmt.Errorf("unknown or used enrollment challenge"))
		return
	}
	credID, err := facts.DecodeCanonicalBase64URL(req.Assertion.CredentialID, 1, 1023)
	if err != nil {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid credential_id"))
		return
	}
	authData, err := facts.DecodeCanonicalBase64URL(req.Assertion.AuthenticatorData, 37, 1024)
	if err != nil {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid authenticator_data"))
		return
	}
	clientData, err := facts.DecodeCanonicalBase64URL(req.Assertion.ClientDataJSON, 1, 8192)
	if err != nil {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid client_data_json"))
		return
	}
	sig, err := facts.DecodeCanonicalBase64URL(req.Assertion.Signature, 1, 1024)
	if err != nil {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid signature"))
		return
	}
	var userHandle []byte
	if req.Assertion.UserHandle != "" {
		userHandle, err = facts.DecodeCanonicalBase64URL(req.Assertion.UserHandle, 1, 1024)
		if err != nil {
			c.writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid user_handle"))
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	issued, err := c.fx.enrollSvc.IssueEnrollInvite(ctx, enroll.IssueInviteRequest{
		Org:                 m2Org,
		Actor:               "e2e-controller",
		PersonID:            pending.personID,
		ApprovedGitHubLogin: pending.approvedLogin,
		Nonce:               pending.nonce,
		Expires:             pending.expires,
		Assertions: []enroll.AssertionInput{{
			CredentialID:      credID,
			AuthenticatorData: authData,
			ClientDataJSON:    clientData,
			Signature:         sig,
			UserHandle:        userHandle,
		}},
	})
	if err != nil {
		status := http.StatusForbidden
		if strings.Contains(err.Error(), "invalid parameter") {
			status = http.StatusBadRequest
		}
		c.writeErr(w, status, err)
		return
	}
	parsed, perr := url.Parse(issued.URL)
	if perr != nil {
		c.writeErr(w, http.StatusInternalServerError, fmt.Errorf("issued invite URL is malformed"))
		return
	}
	token := strings.TrimPrefix(parsed.Fragment, "token=")
	c.fx.addSecret(issued.URL)
	c.fx.addSecret(token)
	c.writeJSON(w, http.StatusOK, map[string]any{
		"invite_url": issued.URL,
		"invite_id":  issued.InviteID,
		"expires_at": issued.ExpiresAt,
	})
}

type m2PolicyProposalRequest struct {
	Type                   string    `json:"type"`
	Repos                  *[]string `json:"repos"`
	ApproversLogins        *[]string `json:"approvers_logins"`
	ApproversPersonIDs     *[]string `json:"approvers_person_ids"`
	Required               *int      `json:"required"`
	AllowSyncedPasskeys    *bool     `json:"allow_synced_passkeys"`
	AllowInitiators        *bool     `json:"allow_initiators"`
	AAGUIDs                *[]string `json:"aaguids"`
	EnrollmentDelaySeconds *int      `json:"enrollment_delay_seconds"`
	ChangeDelaySeconds     *int      `json:"change_delay_seconds"`
	GovernanceAdmins       *[]string `json:"governance_admins"`
	GovernanceAdminQuorum  *int      `json:"governance_admin_quorum"`
	PadAdvisoryChecks      int       `json:"pad_advisory_checks"`
	GitHubLogin            string    `json:"github_login"`
	Roles                  []string  `json:"roles"`
}

func clonePolicy(p engine.Policy) (engine.Policy, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return engine.Policy{}, err
	}
	var out engine.Policy
	if err := json.Unmarshal(raw, &out); err != nil {
		return engine.Policy{}, err
	}
	return out, nil
}

func (c *m2Controller) handleProposals(w http.ResponseWriter, r *http.Request) {
	var req m2PolicyProposalRequest
	if err := decodeControlJSON(w, r, &req); err != nil {
		c.writeErr(w, http.StatusBadRequest, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var action map[string]any
	switch req.Type {
	case "policy.change":
		base, _, err := c.fx.latestPolicy(ctx)
		if err != nil {
			c.writeErr(w, http.StatusInternalServerError, fmt.Errorf("load latest policy: %w", err))
			return
		}
		policy, err := clonePolicy(base)
		if err != nil {
			c.writeErr(w, http.StatusInternalServerError, fmt.Errorf("clone policy: %w", err))
			return
		}
		if policy.Release.Approvers == nil {
			policy.Release.Approvers = []string{}
		}
		if policy.Release.AAGUIDs == nil {
			policy.Release.AAGUIDs = []string{}
		}
		if req.Repos != nil {
			policy.Repos = append([]string(nil), (*req.Repos)...)
		}
		if req.ApproversLogins != nil {
			ids := make([]string, 0, len(*req.ApproversLogins))
			for _, login := range *req.ApproversLogins {
				id, err := c.resolvePersonForLogin(ctx, login)
				if err != nil {
					c.writeErr(w, http.StatusConflict, err)
					return
				}
				ids = append(ids, id)
			}
			policy.Release.Approvers = ids
		}
		if req.ApproversPersonIDs != nil {
			policy.Release.Approvers = append([]string(nil), (*req.ApproversPersonIDs)...)
		}
		if req.Required != nil {
			policy.Release.Required = *req.Required
		}
		if req.AllowSyncedPasskeys != nil {
			policy.Release.AllowSyncedPasskeys = *req.AllowSyncedPasskeys
		}
		if req.AllowInitiators != nil {
			policy.Release.AllowInitiators = *req.AllowInitiators
		}
		if req.AAGUIDs != nil {
			policy.Release.AAGUIDs = append([]string(nil), (*req.AAGUIDs)...)
		}
		if policy.Governance == nil {
			policy.Governance = &engine.Governance{}
		}
		if req.EnrollmentDelaySeconds != nil {
			v := *req.EnrollmentDelaySeconds
			policy.Governance.EnrollmentDelaySeconds = &v
		}
		if req.ChangeDelaySeconds != nil {
			v := *req.ChangeDelaySeconds
			policy.Governance.ChangeDelaySeconds = &v
		}
		if req.GovernanceAdmins != nil {
			admins := append([]string(nil), (*req.GovernanceAdmins)...)
			// Governance admins must be sorted and unique.
			for i := 1; i < len(admins); i++ {
				for j := i; j > 0 && admins[j] < admins[j-1]; j-- {
					admins[j], admins[j-1] = admins[j-1], admins[j]
				}
			}
			dedup := admins[:0]
			for _, id := range admins {
				if len(dedup) == 0 || dedup[len(dedup)-1] != id {
					dedup = append(dedup, id)
				}
			}
			policy.Governance.Admins = dedup
		}
		if req.GovernanceAdminQuorum != nil {
			v := *req.GovernanceAdminQuorum
			policy.Governance.AdminQuorum = &v
		}
		if req.PadAdvisoryChecks > 0 {
			if req.PadAdvisoryChecks > 100 {
				c.writeErr(w, http.StatusBadRequest, fmt.Errorf("pad_advisory_checks out of range"))
				return
			}
			for i := 0; i < req.PadAdvisoryChecks; i++ {
				policy.Checks = append(policy.Checks, engine.Check{
					ID:           fmt.Sprintf("pad-%03d", i),
					Mode:         engine.ModeAdvisory,
					Weight:       1,
					ClassWeights: map[engine.ChangeClass]int{engine.ClassPrivileged: 977},
					Kind:         engine.CheckKindRule,
					Rule: &engine.RuleCheck{
						Type:    engine.RuleTypeProtectedPaths,
						Classes: []engine.ChangeClass{engine.ClassPrivileged},
					},
				})
			}
		}
		if err := engine.ValidatePolicy(policy); err != nil {
			c.writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid policy: %w", err))
			return
		}
		action = map[string]any{"type": "policy.change", "policy": policy}
	case "person.add":
		action = map[string]any{"type": "person.add", "github_login": req.GitHubLogin, "roles": req.Roles}
	default:
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("unsupported proposal type"))
		return
	}
	resp, err := c.fx.postProposal(ctx, action)
	if err != nil {
		c.writeErr(w, http.StatusBadGateway, err)
		return
	}
	if req.Type == "person.add" {
		if id, _ := resp["proposal_id"].(string); id != "" {
			c.mu.Lock()
			c.personAddByLogin[strings.ToLower(req.GitHubLogin)] = id
			c.mu.Unlock()
		}
	}
	c.writeJSON(w, http.StatusOK, resp)
}

func (fx *m2Fixture) postProposal(ctx context.Context, action map[string]any) (map[string]any, error) {
	body, err := json.Marshal(map[string]any{"action": action})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(fx.sf.App.URL, "/")+"/v1/proposals", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+fx.proposeToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := fx.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST /v1/proposals: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read /v1/proposals response: %w", err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("POST /v1/proposals status %d: %s", resp.StatusCode, fx.scrub(tailString(string(data), 512)))
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode proposal response: %w", err)
	}
	return out, nil
}

// policyAppliedObservation is one poll of verified applied-policy state.
type policyAppliedObservation struct {
	LatestPolicyHash string
	SSEPolicyHash    string
	EventTypes       []string
	Applied          bool
}

type policyAppliedProbe func(ctx context.Context, wantHash string) (policyAppliedObservation, error)

// probePolicyApplied polls verified facts.LatestPolicy and the verified
// /v1/events SSE snapshot. A policy is applied only when the latest verified
// policy hash is wantHash and the snapshot has a policy.version event with
// Subject == wantHash whose decoded payload policy hashes to wantHash.
func (fx *m2Fixture) probePolicyApplied(ctx context.Context, wantHash string) (policyAppliedObservation, error) {
	_, latestHash, err := fx.latestPolicy(ctx)
	if err != nil {
		return policyAppliedObservation{}, fmt.Errorf("load latest verified policy: %w", err)
	}
	evs := fx.sse.Snapshot()
	obs := policyAppliedObservation{
		LatestPolicyHash: latestHash,
		EventTypes:       eventTypes(evs),
	}
	sseMatches := false
	for _, ev := range evs {
		if ev.Type != facts.TypePolicyVersion {
			continue
		}
		obs.SSEPolicyHash = ev.Subject
		if ev.Subject != wantHash || sseMatches {
			continue
		}
		raw, err := json.Marshal(ev.Payload)
		if err != nil {
			continue
		}
		var pv facts.PolicyVersion
		if err := json.Unmarshal(raw, &pv); err != nil {
			continue
		}
		if engine.HashPolicy(pv.Policy) == wantHash {
			sseMatches = true
		}
	}
	obs.Applied = latestHash == wantHash && sseMatches
	return obs, nil
}

func waitPolicyApplied(ctx context.Context, wantHash string, timeout, interval time.Duration, probe policyAppliedProbe) error {
	if wantHash == "" {
		return fmt.Errorf("wait for applied policy: empty policy hash")
	}
	if probe == nil {
		return fmt.Errorf("wait for applied policy %s: missing probe", wantHash)
	}
	if interval <= 0 {
		interval = m2PolicyPollInterval
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var last policyAppliedObservation
	var lastErr error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		obs, err := probe(waitCtx, wantHash)
		if err == nil {
			last = obs
			lastErr = nil
			if obs.Applied {
				return nil
			}
		} else {
			lastErr = err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if waitCtx.Err() != nil {
			return appliedPolicyTimeoutError(wantHash, last, lastErr)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-waitCtx.Done():
			timer.Stop()
			return appliedPolicyTimeoutError(wantHash, last, lastErr)
		case <-timer.C:
		}
	}
}

func appliedPolicyTimeoutError(wantHash string, last policyAppliedObservation, probeErr error) error {
	err := fmt.Errorf("timed out waiting for applied policy %s: latest verified policy hash %q, sse policy.version hash %q, observed event types %v",
		wantHash, last.LatestPolicyHash, last.SSEPolicyHash, last.EventTypes)
	if probeErr != nil {
		return fmt.Errorf("%w (last probe error: %v)", err, probeErr)
	}
	return err
}

func (fx *m2Fixture) waitPolicyAppliedCtx(ctx context.Context, wantHash string, timeout time.Duration) error {
	return waitPolicyApplied(ctx, wantHash, timeout, m2PolicyPollInterval, fx.probePolicyApplied)
}

func (c *m2Controller) handlePRs(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Branch     string            `json:"branch"`
		Files      map[string]string `json:"files"`
		Title      string            `json:"title"`
		Author     string            `json:"author"`
		ExistingPR int               `json:"existing_pr"`
	}
	if err := decodeControlJSON(w, r, &req); err != nil {
		c.writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Branch == "" || req.Title == "" || len(req.Files) == 0 {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("branch, title and files are required"))
		return
	}
	if req.Author == "" {
		req.Author = "carol"
	}
	if _, ok := c.fx.userTokens[req.Author]; !ok {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("unknown author %q", req.Author))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	policy, policyHash, err := c.fx.latestPolicy(ctx)
	if err != nil {
		c.writeErr(w, http.StatusInternalServerError, fmt.Errorf("load policy: %w", err))
		return
	}
	gated := false
	for _, repo := range policy.Repos {
		if strings.EqualFold(repo, m2Org+"/"+m2Repo) {
			gated = true
			break
		}
	}
	if !gated {
		c.writeErr(w, http.StatusConflict, fmt.Errorf("repo %s/%s is not in the current policy repos", m2Org, m2Repo))
		return
	}
	// cmd/mc's ingestManager.ServeHTTP calls ensure synchronously on every
	// incoming webhook request (as well as on its 1s tick), loading the latest
	// policy from the DB and rebuilding/swapping the receiver when the gated
	// repo list changes. Once policy.version is committed and visible in
	// verified facts and the /v1/events snapshot, the next push's webhook is
	// handled with the new policy; poll verified applied policy state instead
	// of sleeping so a slower rebuild never races the push.
	c.fx.policyLock.Lock()
	changed := c.fx.lastPRPolicyHash != policyHash
	c.fx.policyLock.Unlock()
	if changed {
		if err := c.fx.waitPolicyAppliedCtx(ctx, policyHash, m2PolicyWaitTimeout); err != nil {
			c.writeErr(w, http.StatusGatewayTimeout, err)
			return
		}
		c.fx.policyLock.Lock()
		c.fx.lastPRPolicyHash = policyHash
		c.fx.policyLock.Unlock()
	}

	head, err := c.fx.gitPushCtx(ctx, req.Branch, req.Files, req.Title, req.Author)
	if err != nil {
		c.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	pr := req.ExistingPR
	if pr == 0 {
		pr, err = c.fx.openPRCtx(ctx, req.Author, req.Branch, req.Title)
		if err != nil {
			c.writeErr(w, http.StatusInternalServerError, err)
			return
		}
	}
	decisionID, decisionPolicyHash, base, err := c.fx.waitDecisionCtx(ctx, head, 90*time.Second)
	if err != nil {
		c.writeErr(w, http.StatusGatewayTimeout, err)
		return
	}
	if err := c.fx.waitCheckRunCtx(ctx, head, decisionID, "failure", 30*time.Second); err != nil {
		c.writeErr(w, http.StatusGatewayTimeout, err)
		return
	}
	c.writeJSON(w, http.StatusOK, map[string]any{
		"pr":          pr,
		"head":        head,
		"base":        base,
		"decision_id": decisionID,
		"policy_hash": decisionPolicyHash,
	})
}

func (c *m2Controller) handleMerge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PR     int    `json:"pr"`
		Author string `json:"author"`
	}
	if err := decodeControlJSON(w, r, &req); err != nil {
		c.writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.PR <= 0 {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("pr is required"))
		return
	}
	if req.Author == "" {
		req.Author = "alice"
	}
	client := c.fx.clients[req.Author]
	if client == nil {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("unknown author %q", req.Author))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	before, err := c.fx.mainSHACtx(ctx)
	if err != nil {
		c.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	attempt := m2MergeAttempt{PR: req.PR, Author: req.Author, MainBefore: before}
	res, resp, err := client.PullRequests.Merge(ctx, m2Org, m2Repo, req.PR, "", &github.PullRequestOptions{
		MergeMethod: "merge",
	})
	if err != nil {
		if resp == nil {
			c.writeErr(w, http.StatusBadGateway, fmt.Errorf("merge PR: %w", err))
			return
		}
		attempt.Status = resp.StatusCode
	} else {
		attempt.Status = resp.StatusCode
		attempt.Merged = res.GetMerged()
		attempt.SHA = res.GetSHA()
	}
	after, err := c.fx.mainSHACtx(ctx)
	if err != nil {
		c.writeErr(w, http.StatusInternalServerError, err)
		return
	}
	attempt.MainAfter = after
	c.mu.Lock()
	c.attempts = append(c.attempts, attempt)
	c.mu.Unlock()
	c.writeJSON(w, http.StatusOK, attempt)
}

func (c *m2Controller) handleWaitCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Head       string `json:"head"`
		DecisionID string `json:"decision_id"`
		Conclusion string `json:"conclusion"`
		TimeoutMS  int    `json:"timeout_ms"`
	}
	if err := decodeControlJSON(w, r, &req); err != nil {
		c.writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Head == "" || req.DecisionID == "" || (req.Conclusion != "success" && req.Conclusion != "failure") {
		c.writeErr(w, http.StatusBadRequest, fmt.Errorf("head, decision_id and conclusion success|failure are required"))
		return
	}
	timeout := 60 * time.Second
	if req.TimeoutMS > 0 && req.TimeoutMS <= 120000 {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout+5*time.Second)
	defer cancel()
	if err := c.fx.waitReleasedCtx(ctx, req.Head, req.DecisionID, req.Conclusion, timeout); err != nil {
		c.writeErr(w, http.StatusGatewayTimeout, err)
		return
	}
	c.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "conclusion": req.Conclusion})
}

func (c *m2Controller) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		c.writeErr(w, http.StatusMethodNotAllowed, fmt.Errorf("method not allowed"))
		return
	}
	c.writeJSON(w, http.StatusOK, map[string]any{
		"org":      m2Org,
		"repo":     m2Repo,
		"base_sha": c.fx.baseSHA,
	})
}

func (fx *m2Fixture) getReleaseRequestStatus(id string) (string, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(fx.sf.App.URL, "/")+"/v1/release-requests/"+id, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+fx.readToken)
	resp, err := fx.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET release request %s status %d: %s", id, resp.StatusCode, fx.scrub(tailString(string(data), 256)))
	}
	var view struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(data, &view); err != nil {
		return "", err
	}
	return view.Status, nil
}

func (c *m2Controller) mergeAttempts() []m2MergeAttempt {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]m2MergeAttempt(nil), c.attempts...)
}

// waitCtx is a non-fatal event stream wait for the controller goroutine.
func (s *eventStream) waitCtx(ctx context.Context, timeout time.Duration, pred func([]apigen.EventRecord) bool) ([]apigen.EventRecord, error) {
	deadline := time.Now().Add(timeout)
	for {
		s.mu.Lock()
		evs := append([]apigen.EventRecord(nil), s.events...)
		err := s.err
		s.mu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("event stream error: %w", err)
		}
		if pred(evs) {
			return evs, nil
		}
		if time.Now().After(deadline) {
			return evs, fmt.Errorf("timed out waiting for events; seen=%v", eventTypes(evs))
		}
		select {
		case <-ctx.Done():
			return evs, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// ---- shared M2 browser run and assertions ----

// m2PlaywrightEnv builds the allowlisted child env for an M2 Playwright run:
// the shared non-secret environment and MC_APP_URL, the loopback controller
// URL and the per-run controller bearer token. API tokens, invite URLs and
// other secrets never enter this env.
func m2PlaywrightEnv(fx *m2Fixture) []string {
	return append(playwrightSubprocessEnv(fx.sf.App.URL),
		"MC_E2E_CONTROL_URL="+fx.ctrl.serverURL,
		"MC_E2E_CONTROL_TOKEN="+fx.m2ControlToken,
	)
}

func newM2PlaywrightCmd(ctx context.Context, fx *m2Fixture, specFile string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "npx", "--no-install", "playwright", "test",
		"tests/"+specFile, "--reporter=json")
	cmd.Dir = filepath.Join(repoRootDir, "e2e", "web")
	cmd.Env = m2PlaywrightEnv(fx)
	return cmd
}

func validateM2PlaywrightCmd(fx *m2Fixture, cmd *exec.Cmd) error {
	token := fx.m2ControlToken
	if token == "" {
		return fmt.Errorf("M2 controller token is empty")
	}
	for _, arg := range cmd.Args {
		if strings.Contains(arg, token) {
			return fmt.Errorf("M2 Playwright argv contains the M2 controller token")
		}
	}
	wantEnv := "MC_E2E_CONTROL_TOKEN=" + token
	seen := 0
	for _, entry := range cmd.Env {
		if entry == wantEnv {
			seen++
			continue
		}
		if strings.Contains(entry, token) {
			return fmt.Errorf("M2 Playwright env contains the M2 controller token outside MC_E2E_CONTROL_TOKEN")
		}
	}
	if seen != 1 {
		return fmt.Errorf("M2 Playwright env has %d MC_E2E_CONTROL_TOKEN entries, want 1", seen)
	}
	return nil
}

// runM2Playwright runs one M2 browser spec against the fixture's real stack.
// The per-run controller token reaches the Playwright process only through the
// allowlisted MC_E2E_CONTROL_TOKEN env var, never argv, and is checked absent
// from the report and stderr after the run.
func runM2Playwright(t *testing.T, fx *m2Fixture, specFile, specID string) {
	t.Helper()
	webDir := filepath.Join(repoRootDir, "e2e", "web")
	if _, err := os.Stat(filepath.Join(webDir, "node_modules", "playwright")); err != nil {
		t.Fatalf("e2e/web dependencies missing (run make web-e2e-deps): %v", err)
	}
	stdout := newBoundedBuffer(playwrightStdoutLimit)
	stderr := newBoundedBuffer(playwrightStderrLimit)
	fx.stack.RegisterArtifact("playwright-report.json", stdout.Bytes)
	fx.stack.RegisterArtifact("playwright-stderr.txt", stderr.Bytes)
	ctx, cancel := context.WithTimeout(context.Background(), m2Playwright)
	defer cancel()
	cmd := newM2PlaywrightCmd(ctx, fx, specFile)
	if err := validateM2PlaywrightCmd(fx, cmd); err != nil {
		t.Fatalf("M2 Playwright command: %v", err)
	}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if bytes.Contains(stdout.Bytes(), []byte(fx.m2ControlToken)) {
		t.Fatal("M2 Playwright JSON report contains the M2 controller token")
	}
	if bytes.Contains(stderr.Bytes(), []byte(fx.m2ControlToken)) {
		t.Fatal("M2 Playwright stderr contains the M2 controller token")
	}
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("M2 Playwright %s timed out after %s\nstderr:\n%s",
			specFile, m2Playwright, fx.scrub(tailString(stderr.String(), playwrightFailureBytes)))
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run M2 Playwright %s: %v\nstderr:\n%s",
				specFile, err, fx.scrub(tailString(stderr.String(), playwrightFailureBytes)))
		}
		exitCode = exitErr.ExitCode()
	}
	if exitCode != 0 {
		t.Fatalf("M2 Playwright %s exit = %d\nstdout:\n%s\nstderr:\n%s", specFile, exitCode,
			fx.scrub(tailString(stdout.String(), playwrightFailureBytes)),
			fx.scrub(tailString(stderr.String(), playwrightFailureBytes)))
	}
	if stdout.Truncated() {
		t.Fatalf("M2 Playwright JSON report exceeded %d bytes", playwrightStdoutLimit)
	}
	var report playwrightReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("parse M2 Playwright report: %v\nstdout:\n%s", err,
			fx.scrub(tailString(stdout.String(), playwrightFailureBytes)))
	}
	if len(report.Errors) != 0 || report.Stats.Skipped != 0 || report.Stats.Unexpected != 0 || report.Stats.Flaky != 0 || report.Stats.Expected != 1 {
		t.Fatalf("M2 Playwright stats = %+v errors=%d, want expected=1 skipped=0 unexpected=0 flaky=0",
			report.Stats, len(report.Errors))
	}
	var specs []playwrightSpec
	collectPlaywrightSpecs(report.Suites, &specs)
	if len(specs) != 1 || !strings.Contains(specs[0].Title, specID) {
		t.Fatalf("M2 Playwright specs = %v, want exactly one carrying %s", specTitles(specs), specID)
	}
	spec := specs[0]
	if !spec.Ok {
		t.Fatalf("M2 Playwright %s test is not ok", specID)
	}
	if len(spec.Tests) == 0 {
		t.Fatalf("M2 Playwright %s has no tests", specID)
	}
	for _, test := range spec.Tests {
		if test.Status != "expected" || test.ExpectedStatus != "passed" {
			t.Fatalf("M2 Playwright %s test status=%q expectedStatus=%q", specID, test.Status, test.ExpectedStatus)
		}
		if len(test.Results) == 0 {
			t.Fatalf("M2 Playwright %s has no results", specID)
		}
		for _, result := range test.Results {
			if result.Status != "passed" {
				t.Fatalf("M2 Playwright %s result status=%q, want passed", specID, result.Status)
			}
		}
	}
}

func specTitles(specs []playwrightSpec) []string {
	out := make([]string, 0, len(specs))
	for _, spec := range specs {
		out = append(out, spec.Title)
	}
	return out
}

// runAuditVerifyOrgInTest runs the real mc audit verify binary for org.
func runAuditVerifyOrgInTest(t *testing.T, sf *devstack.StackFile, org string) (int, string) {
	t.Helper()
	ownerDSN, err := store.DSNAs(sf.DatabaseURL, store.RoleOwner)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, mcBin, "audit", "verify", "--org", org, "--dsn", ownerDSN)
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

func (fx *m2Fixture) requireAuditOK() {
	fx.t.Helper()
	code, out := runAuditVerifyOrgInTest(fx.t, fx.sf, m2Org)
	if code != 0 {
		fx.t.Fatalf("mc audit verify exit = %d, want 0; output=%s", code, fx.scrub(out))
	}
	if !strings.Contains(out, `ok org="`+m2Org+`"`) {
		fx.t.Fatalf("mc audit verify output = %q, want ok org=%s", fx.scrub(strings.TrimSpace(out)), m2Org)
	}
}

func (fx *m2Fixture) requireNoControlTokenLeaks() {
	t := fx.t
	t.Helper()
	if fx.m2ControlToken == "" {
		t.Fatal("M2 controller token is empty")
	}
	needle := []byte(fx.m2ControlToken)
	rawStack, err := os.ReadFile(filepath.Join(fx.sf.StackDir, "stack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawStack, needle) {
		t.Errorf("stack.json contains the M2 controller token")
	}
	for _, pattern := range []string{
		filepath.Join(fx.sf.StackDir, "logs", "*.log"),
		filepath.Join(fx.sf.StackDir, "pg", "*.log"),
	} {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		if len(paths) == 0 {
			t.Errorf("no files match %s", pattern)
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			if bytes.Contains(data, needle) {
				rel, _ := filepath.Rel(fx.sf.StackDir, path)
				t.Errorf("%s contains the M2 controller token", filepath.ToSlash(rel))
			}
		}
	}
	statePath := filepath.Join(fx.sf.StackDir, "ghfake", "state.json")
	state, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(state, needle) {
		t.Errorf("ghfake/state.json contains the M2 controller token")
	}
}

func (fx *m2Fixture) requireNoInviteMaterialInLogs() {
	t := fx.t
	t.Helper()
	rawStack, err := os.ReadFile(filepath.Join(fx.sf.StackDir, "stack.json"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawStack, []byte("invite_url")) || bytes.Contains(rawStack, []byte("#token=")) {
		t.Errorf("stack.json contains invite material")
	}
	for _, name := range []string{"serve.log", "signer.log", "worker.log", "ghfake.log"} {
		data, err := os.ReadFile(filepath.Join(fx.sf.StackDir, "logs", name))
		if err != nil {
			continue
		}
		if bytes.Contains(data, []byte("#token=")) {
			t.Errorf("logs/%s contains invite material", name)
		}
	}
	for _, secret := range []string{fx.readToken, fx.proposeToken, fx.ghfakeControlTok, fx.checkToken, fx.m2ControlToken} {
		if secret == "" {
			continue
		}
		if bytes.Contains(rawStack, []byte(secret)) {
			t.Errorf("stack.json contains a registered API/control token")
		}
	}
	fx.requireNoControlTokenLeaks()
}

func (fx *m2Fixture) events() []apigen.EventRecord {
	return fx.sse.Snapshot()
}

func (fx *m2Fixture) waitEvents(desc string, timeout time.Duration, pred func([]apigen.EventRecord) bool) []apigen.EventRecord {
	fx.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	evs, err := fx.sse.waitCtx(ctx, timeout, pred)
	if err != nil {
		fx.t.Fatalf("wait %s: %v", desc, err)
	}
	return evs
}

// latestDecisionRecorded returns the newest decision.recorded for id.
func latestDecisionRecorded(evs []apigen.EventRecord, id string) *apigen.EventRecord {
	recs := decisionsRecordedForID(evs, id)
	if len(recs) == 0 {
		return nil
	}
	ev := recs[len(recs)-1]
	return &ev
}

func latestSignerSettled(evs []apigen.EventRecord, id string) *apigen.EventRecord {
	set := signerSettledForID(evs, id)
	if len(set) == 0 {
		return nil
	}
	ev := set[len(set)-1]
	return &ev
}

func payloadMap(ev apigen.EventRecord, key string) map[string]any {
	m, _ := ev.Payload[key].(map[string]any)
	return m
}

func payloadNumber(ev apigen.EventRecord, key string) float64 {
	v, _ := ev.Payload[key].(float64)
	return v
}

func eventIndexOf(evs []apigen.EventRecord, typ string, match func(apigen.EventRecord) bool) int {
	for i, ev := range evs {
		if ev.Type == typ && match(ev) {
			return i
		}
	}
	return -1
}

// assertDecisionSettlement checks that the latest decision.recorded and
// signer.settled for id agree with the final ghfake check run for head/id.
func (fx *m2Fixture) assertDecisionSettlement(evs []apigen.EventRecord, head, id string, wantOutcome string, wantPasses bool, wantConclusion string) {
	fx.t.Helper()
	rec := latestDecisionRecorded(evs, id)
	if rec == nil {
		fx.t.Errorf("no decision.recorded for decision %s", id)
		return
	}
	if got := payloadString(*rec, "outcome"); got != wantOutcome {
		fx.t.Errorf("decision %s outcome = %q, want %q", id, got, wantOutcome)
	}
	if got, _ := rec.Payload["passes"].(bool); got != wantPasses {
		fx.t.Errorf("decision %s passes = %v, want %v", id, got, wantPasses)
	}
	set := latestSignerSettled(evs, id)
	if set == nil {
		fx.t.Errorf("no signer.settled for decision %s", id)
		return
	}
	if got := payloadString(*set, "conclusion"); got != wantConclusion {
		fx.t.Errorf("signer.settled %s conclusion = %q, want %q", id, got, wantConclusion)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	runs, _, err := fx.checkClient.Checks.ListCheckRunsForRef(ctx, m2Org, m2Repo, head, &github.ListCheckRunsOptions{
		Filter: github.String("all"),
	})
	if err != nil {
		fx.t.Fatalf("list check runs for %s: %v", head, err)
	}
	found := false
	for _, run := range runs.CheckRuns {
		if run.GetName() != "merge-checkers" {
			continue
		}
		if run.GetConclusion() == "neutral" {
			fx.t.Errorf("merge-checkers check run on %s posted neutral", head)
		}
		if run.GetExternalID() != id {
			continue
		}
		if run.GetHeadSHA() != head {
			fx.t.Errorf("check run head = %q, want %q", run.GetHeadSHA(), head)
		}
		if run.GetStatus() == "completed" && run.GetConclusion() == wantConclusion {
			found = true
		}
		if wantConclusion == "failure" && run.GetConclusion() == "success" {
			fx.t.Errorf("check run for held decision %s posted success", id)
		}
	}
	if !found {
		fx.t.Errorf("ghfake has no completed/%s merge-checkers run with external_id %s on %s", wantConclusion, id, head)
	}
	if wantConclusion == "success" && !wantPasses {
		fx.t.Errorf("success check run with passes=false for decision %s", id)
	}
}

func (fx *m2Fixture) findEventByPayload(typ, key, value string) *apigen.EventRecord {
	evs := fx.events()
	for i := len(evs) - 1; i >= 0; i-- {
		ev := evs[i]
		if ev.Type == typ && payloadString(ev, key) == value {
			return &ev
		}
	}
	return nil
}

func (fx *m2Fixture) personIDByLogin(t *testing.T, login string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var id string
	if err := fx.appPool.QueryRow(ctx,
		`SELECT person_id FROM public.persons WHERE org_id=$1 AND lower(github_login)=lower($2)`,
		m2Org, login,
	).Scan(&id); err != nil {
		t.Fatalf("query person id for %s: %v", login, err)
	}
	return id
}

func decodeEventPayload[T any](t *testing.T, ev apigen.EventRecord) T {
	t.Helper()
	raw, err := json.Marshal(ev.Payload)
	if err != nil {
		t.Fatalf("marshal event payload %s seq %d: %v", ev.Type, ev.Seq, err)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode event payload %s seq %d: %v", ev.Type, ev.Seq, err)
	}
	return out
}

func credentialEnrolledByID(t *testing.T, evs []apigen.EventRecord) map[string]facts.CredentialEnrolled {
	t.Helper()
	out := map[string]facts.CredentialEnrolled{}
	for _, ev := range eventsOfType(evs, facts.TypeCredentialEnrolled) {
		p := decodeEventPayload[facts.CredentialEnrolled](t, ev)
		out[p.CredentialID] = p
	}
	return out
}

func eventAtUnix(t *testing.T, ev apigen.EventRecord) int64 {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, ev.At)
	if err != nil {
		t.Fatalf("parse event at %q: %v", ev.At, err)
	}
	return ts.Unix()
}
