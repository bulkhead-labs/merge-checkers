package demo

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

const (
	// Org, Repo and User are the ghfake world the demo sets up.
	Org  = "acme"
	Repo = "app"
	User = "alice"
)

// WorldUser is one ghfake user and its org role in a demo or playground world.
type WorldUser struct {
	Login string
	Role  string
}

// WorldConfig configures the ghfake world setup. Empty Org, Repo and Users
// keep the mc demo defaults: org acme, private repo acme/app and user alice as
// owner.
type WorldConfig struct {
	GhfakeAPIURL string
	GhfakeGitURL string
	ControlToken string
	AppID        string
	// WorkRoot, when set, creates per-user GitPushers with git work dirs under
	// it.
	WorkRoot string
	Secrets  *SecretSet
	Client   *http.Client
	// Now dates the observer App's sign-in. Nil means time.Now; tests set it
	// to ghfake's clock.
	Now func() time.Time
	// Org, Repo and Users generalize the world beyond the demo defaults.
	Org   string
	Repo  string
	Users []WorldUser
}

// World holds the person-side clients for a ghfake org. Person and Git are
// the first configured user (alice); Persons and Gits hold every user.
type World struct {
	Org     string
	Repo    string
	AppID   int64
	Person  *PersonClient
	Checks  *PersonClient
	Git     *GitPusher
	Persons map[string]*PersonClient
	Gits    map[string]*GitPusher
}

// PersonFor returns the REST client for login.
func (w *World) PersonFor(login string) (*PersonClient, error) {
	if w == nil {
		return nil, errors.New("demo: world is nil")
	}
	c := w.Persons[login]
	if c == nil {
		return nil, fmt.Errorf("demo: no ghfake client for user %q", login)
	}
	return c, nil
}

// GitFor returns the git pusher for login.
func (w *World) GitFor(login string) (*GitPusher, error) {
	if w == nil {
		return nil, errors.New("demo: world is nil")
	}
	g := w.Gits[login]
	if g == nil {
		return nil, fmt.Errorf("demo: no git pusher for user %q", login)
	}
	return g, nil
}

func normalizeWorldConfig(cfg WorldConfig) (org, repo string, users []WorldUser, err error) {
	org = strings.TrimSpace(cfg.Org)
	if org == "" {
		org = Org
	}
	repo = strings.TrimSpace(cfg.Repo)
	if repo == "" {
		repo = Repo
	}
	if org == "" || strings.ContainsAny(org, "/ \t\r\n") {
		return "", "", nil, fmt.Errorf("demo: invalid org %q", cfg.Org)
	}
	if repo == "" || strings.ContainsAny(repo, "/ \t\r\n") {
		return "", "", nil, fmt.Errorf("demo: invalid repo %q", cfg.Repo)
	}
	if len(cfg.Users) == 0 {
		users = []WorldUser{{Login: User, Role: "owner"}}
	} else {
		users = make([]WorldUser, 0, len(cfg.Users))
		seen := map[string]bool{}
		for _, u := range cfg.Users {
			login := strings.TrimSpace(u.Login)
			role := strings.TrimSpace(u.Role)
			if login == "" {
				return "", "", nil, errors.New("demo: world user login is required")
			}
			if role == "" {
				return "", "", nil, fmt.Errorf("demo: world user %q role is required", login)
			}
			if seen[login] {
				return "", "", nil, fmt.Errorf("demo: duplicate world user %q", login)
			}
			seen[login] = true
			users = append(users, WorldUser{Login: login, Role: role})
		}
	}
	return org, repo, users, nil
}

type controlClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newControlClient(ghfakeAPIURL, controlToken string, hc *http.Client) (*controlClient, error) {
	const suffix = "/api/v3/"
	if !strings.HasSuffix(ghfakeAPIURL, suffix) {
		return nil, fmt.Errorf("unexpected ghfake API URL %q", ghfakeAPIURL)
	}
	if controlToken == "" {
		return nil, errors.New("ghfake control token is required")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	return &controlClient{
		baseURL: strings.TrimSuffix(ghfakeAPIURL, suffix) + "/_ghfake/v1",
		token:   controlToken,
		http:    hc,
	}, nil
}

func (c *controlClient) do(ctx context.Context, method, path string, body any, want int, out any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ghfake control %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, fmt.Errorf("read ghfake control response: %w", err)
	}
	if resp.StatusCode != want {
		return data, fmt.Errorf("ghfake control %s %s: HTTP %d, want %d: %s", method, path, resp.StatusCode, want, strings.TrimSpace(string(data)))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return data, fmt.Errorf("decode ghfake control %s %s: %w", method, path, err)
		}
	}
	return data, nil
}

// SetupWorld creates a ghfake world: the configured org, users and roles
// (defaults: org acme, user alice as owner), the private repository (default
// acme/app), the dev App's installation and a checks:read observer App whose
// installation token is minted through the real App JWT flow.
func SetupWorld(ctx context.Context, cfg WorldConfig) (*World, error) {
	appID, err := strconv.ParseInt(cfg.AppID, 10, 64)
	if err != nil || appID <= 0 {
		return nil, fmt.Errorf("invalid dev App id %q", cfg.AppID)
	}
	org, repo, users, err := normalizeWorldConfig(cfg)
	if err != nil {
		return nil, err
	}
	secrets := cfg.Secrets
	if secrets == nil {
		secrets = NewSecretSet()
	}
	hc := cfg.Client
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	control, err := newControlClient(cfg.GhfakeAPIURL, cfg.ControlToken, hc)
	if err != nil {
		return nil, err
	}
	secrets.Add(cfg.ControlToken)
	if _, err := control.do(ctx, http.MethodPost, "/orgs", map[string]string{"login": org}, http.StatusCreated, nil); err != nil {
		return nil, err
	}
	userTokens := make(map[string]string, len(users))
	order := make([]string, 0, len(users))
	for _, u := range users {
		if _, err := control.do(ctx, http.MethodPost, "/users", map[string]string{"login": u.Login}, http.StatusCreated, nil); err != nil {
			return nil, err
		}
		if _, err := control.do(ctx, http.MethodPut, "/roles", map[string]string{"user": u.Login, "org": org, "role": u.Role}, http.StatusOK, nil); err != nil {
			return nil, err
		}
		var tokResp struct {
			Token string `json:"token"`
		}
		if _, err := control.do(ctx, http.MethodPost, "/users/"+u.Login+"/token", nil, http.StatusCreated, &tokResp); err != nil {
			return nil, err
		}
		if tokResp.Token == "" {
			return nil, fmt.Errorf("ghfake user token response for %q is empty", u.Login)
		}
		secrets.Add(tokResp.Token)
		userTokens[u.Login] = tokResp.Token
		order = append(order, u.Login)
	}
	if _, err := control.do(ctx, http.MethodPost, "/repos", map[string]any{"owner": org, "name": repo, "private": true}, http.StatusCreated, nil); err != nil {
		return nil, err
	}
	if _, err := control.do(ctx, http.MethodPost, "/installations", map[string]any{
		"app_id": appID, "account": org, "repos": []string{org + "/" + repo},
	}, http.StatusCreated, nil); err != nil {
		return nil, err
	}
	renew := func(ctx context.Context) (string, error) {
		return registerObserver(ctx, control, cfg, org, repo, hc, secrets)
	}
	checkToken, err := renew(ctx)
	if err != nil {
		return nil, err
	}
	return buildWorld(cfg, org, repo, appID, hc, secrets, order, userTokens, checkToken, renew), nil
}

// AttachWorld returns clients for a world SetupWorld already created in
// ghfake, issuing fresh user tokens in memory and registering a new
// checks:read observer App. It never creates orgs, users, repositories or the
// dev App installation, so a resumed mc play run can push and read checks
// without storing tokens in its state file.
func AttachWorld(ctx context.Context, cfg WorldConfig) (*World, error) {
	appID, err := strconv.ParseInt(cfg.AppID, 10, 64)
	if err != nil || appID <= 0 {
		return nil, fmt.Errorf("invalid dev App id %q", cfg.AppID)
	}
	org, repo, users, err := normalizeWorldConfig(cfg)
	if err != nil {
		return nil, err
	}
	secrets := cfg.Secrets
	if secrets == nil {
		secrets = NewSecretSet()
	}
	hc := cfg.Client
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	control, err := newControlClient(cfg.GhfakeAPIURL, cfg.ControlToken, hc)
	if err != nil {
		return nil, err
	}
	secrets.Add(cfg.ControlToken)
	userTokens := make(map[string]string, len(users))
	order := make([]string, 0, len(users))
	for _, u := range users {
		var tokResp struct {
			Token string `json:"token"`
		}
		if _, err := control.do(ctx, http.MethodPost, "/users/"+u.Login+"/token", nil, http.StatusCreated, &tokResp); err != nil {
			return nil, err
		}
		if tokResp.Token == "" {
			return nil, fmt.Errorf("ghfake user token response for %q is empty", u.Login)
		}
		secrets.Add(tokResp.Token)
		userTokens[u.Login] = tokResp.Token
		order = append(order, u.Login)
	}
	renew := func(ctx context.Context) (string, error) {
		return registerObserver(ctx, control, cfg, org, repo, hc, secrets)
	}
	checkToken, err := renew(ctx)
	if err != nil {
		return nil, err
	}
	return buildWorld(cfg, org, repo, appID, hc, secrets, order, userTokens, checkToken, renew), nil
}

// clockSigner signs App JWTs at now, when set, instead of the caller's time.
type clockSigner struct {
	github.AppJWTSigner
	now func() time.Time
}

func (s clockSigner) SignAppJWT(ctx context.Context, appID string, at time.Time) (string, error) {
	if s.now != nil {
		at = s.now()
	}
	return s.AppJWTSigner.SignAppJWT(ctx, appID, at)
}

func registerObserver(ctx context.Context, control *controlClient, cfg WorldConfig, org, repo string, hc *http.Client, secrets *SecretSet) (string, error) {
	// Register a checks:read observer App and mint its installation token
	// through the real App JWT flow.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", fmt.Errorf("generate observer key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", fmt.Errorf("encode observer public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	var obsApp struct {
		ID int64 `json:"id"`
	}
	if _, err := control.do(ctx, http.MethodPost, "/apps", map[string]any{
		"public_key":  string(pubPEM),
		"permissions": map[string]string{"checks": "read"},
	}, http.StatusCreated, &obsApp); err != nil {
		return "", err
	}
	if obsApp.ID <= 0 {
		return "", errors.New("observer App response has no id")
	}
	var obsInstall struct {
		ID int64 `json:"id"`
	}
	if _, err := control.do(ctx, http.MethodPost, "/installations", map[string]any{
		"app_id":  obsApp.ID,
		"account": org,
		"repos":   []string{org + "/" + repo},
	}, http.StatusCreated, &obsInstall); err != nil {
		return "", err
	}
	if obsInstall.ID <= 0 {
		return "", errors.New("observer installation response has no id")
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	defer clear(privPEM)
	signer, err := appkey.FromPEM(privPEM)
	if err != nil {
		return "", fmt.Errorf("observer app key: %w", err)
	}
	ghClient, err := github.New(cfg.GhfakeAPIURL, hc)
	if err != nil {
		return "", err
	}
	appClient, err := ghClient.NewAppClient(clockSigner{signer, cfg.Now}, strconv.FormatInt(obsApp.ID, 10))
	if err != nil {
		return "", err
	}
	installToken, err := appClient.CreateInstallationToken(ctx, obsInstall.ID, map[string]string{"checks": "read"}, []string{org + "/" + repo})
	if err != nil {
		return "", err
	}
	checkToken := installToken.GetToken()
	if checkToken == "" {
		return "", errors.New("observer installation token is empty")
	}
	secrets.Add(checkToken)
	return checkToken, nil
}

func buildWorld(cfg WorldConfig, org, repo string, appID int64, hc *http.Client, secrets *SecretSet, order []string, userTokens map[string]string, checkToken string, renew func(context.Context) (string, error)) *World {
	baseURL := strings.TrimRight(cfg.GhfakeAPIURL, "/")
	w := &World{
		Org:     org,
		Repo:    repo,
		AppID:   appID,
		Checks:  &PersonClient{baseURL: baseURL, token: checkToken, renew: renew, http: hc},
		Persons: make(map[string]*PersonClient, len(order)),
		Gits:    make(map[string]*GitPusher, len(order)),
	}
	for _, login := range order {
		w.Persons[login] = &PersonClient{baseURL: baseURL, token: userTokens[login], http: hc}
		if cfg.WorkRoot != "" {
			w.Gits[login] = NewGitPusherAs(cfg.GhfakeGitURL, userTokens[login], login, cfg.WorkRoot, secrets)
		}
	}
	if len(order) > 0 {
		w.Person = w.Persons[order[0]]
		w.Git = w.Gits[order[0]]
	}
	return w
}

// PersonClient is the small person-side GitHub REST client. It covers only
// the calls the demo needs as alice and as the checks:read observer; it never
// creates the gate's GitHub client.
type PersonClient struct {
	baseURL string
	token   string
	http    *http.Client
	// renew, when set, returns a new token after a 401. A client that has it
	// is not safe for concurrent use.
	renew func(context.Context) (string, error)
}

// do sends one request. When GitHub rejects a token that can be renewed, it
// renews it and tries once more.
func (c *PersonClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	status, data, err := c.send(ctx, method, path, body)
	if err != nil || status != http.StatusUnauthorized || c.renew == nil {
		return status, data, err
	}
	token, err := c.renew(ctx)
	if err != nil {
		return 0, nil, fmt.Errorf("renew expired token: %w", err)
	}
	c.token = token
	return c.send(ctx, method, path, body)
}

func (c *PersonClient) send(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, data, err
	}
	return resp.StatusCode, data, nil
}

// CreatePR opens a pull request and returns its number.
func (c *PersonClient) CreatePR(ctx context.Context, owner, repo, title, head, base string) (int, error) {
	status, data, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/pulls", owner, repo), map[string]string{
		"title": title,
		"head":  head,
		"base":  base,
	})
	if err != nil {
		return 0, fmt.Errorf("create PR %s: %w", head, err)
	}
	if status != http.StatusCreated {
		return 0, fmt.Errorf("create PR %s: HTTP %d: %s", head, status, strings.TrimSpace(string(data)))
	}
	var out struct {
		Number int `json:"number"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Number <= 0 {
		return 0, fmt.Errorf("create PR %s: invalid response: %s", head, strings.TrimSpace(string(data)))
	}
	return out.Number, nil
}

// PRInfo is one pull request's merge state from GET /pulls/{number}.
type PRInfo struct {
	Number         int
	Title          string
	Merged         bool
	MergeCommitSHA string
	State          string
	// MergedAt is zero while the PR is not merged.
	MergedAt time.Time
}

// GetPR reads one pull request's merged state and merge commit sha.
func (c *PersonClient) GetPR(ctx context.Context, owner, repo string, number int) (PRInfo, error) {
	status, data, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/pulls/%d", owner, repo, number), nil)
	if err != nil {
		return PRInfo{}, fmt.Errorf("get PR #%d: %w", number, err)
	}
	if status != http.StatusOK {
		return PRInfo{}, fmt.Errorf("get PR #%d: HTTP %d: %s", number, status, strings.TrimSpace(string(data)))
	}
	var out struct {
		Number         int    `json:"number"`
		Title          string `json:"title"`
		Merged         bool   `json:"merged"`
		MergeCommitSHA string `json:"merge_commit_sha"`
		State          string `json:"state"`

		MergedAt time.Time `json:"merged_at"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return PRInfo{}, fmt.Errorf("get PR #%d: invalid response: %s", number, strings.TrimSpace(string(data)))
	}
	return PRInfo{
		Number:         out.Number,
		Title:          out.Title,
		Merged:         out.Merged,
		MergeCommitSHA: out.MergeCommitSHA,
		MergedAt:       out.MergedAt,
		State:          out.State,
	}, nil
}

// MergePR attempts a merge and returns the HTTP status, the merge commit sha
// on success and the response body.
func (c *PersonClient) MergePR(ctx context.Context, owner, repo string, number int) (int, string, string, error) {
	status, data, err := c.do(ctx, http.MethodPut, fmt.Sprintf("/repos/%s/%s/pulls/%d/merge", owner, repo, number), map[string]string{
		"merge_method": "merge",
	})
	if err != nil {
		return 0, "", "", fmt.Errorf("merge PR #%d: %w", number, err)
	}
	sha := ""
	if status == http.StatusOK {
		var out struct {
			SHA string `json:"sha"`
		}
		if err := json.Unmarshal(data, &out); err != nil {
			return status, "", string(data), fmt.Errorf("decode merge response: %w", err)
		}
		sha = out.SHA
	}
	return status, sha, strings.TrimSpace(string(data)), nil
}

// CreateRuleset creates the required-check ruleset the way mc enforce writes
// it: branch deletion and force pushes blocked, and the per-base
// merge-checkers/main check pinned to appID on the exact refs/heads/main ref,
// with an empty bypass list.
func (c *PersonClient) CreateRuleset(ctx context.Context, owner, repo string, appID int64) (int64, error) {
	context := checkname.ContextFor("main")
	body := map[string]any{
		"name":        context,
		"target":      "branch",
		"enforcement": "active",
		"conditions": map[string]any{
			"ref_name": map[string]any{
				"include": []string{"refs/heads/main"},
				"exclude": []string{},
			},
		},
		"bypass_actors": []any{},
		"rules": []any{
			map[string]any{"type": "deletion"},
			map[string]any{"type": "non_fast_forward"},
			map[string]any{
				"type": "required_status_checks",
				"parameters": map[string]any{
					"required_status_checks": []any{
						map[string]any{
							"context":        context,
							"integration_id": appID,
						},
					},
					"strict_required_status_checks_policy": false,
				},
			},
		},
	}
	status, data, err := c.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/%s/rulesets", owner, repo), body)
	if err != nil {
		return 0, fmt.Errorf("create ruleset: %w", err)
	}
	if status != http.StatusCreated {
		return 0, fmt.Errorf("create ruleset: HTTP %d: %s", status, strings.TrimSpace(string(data)))
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.ID <= 0 {
		return 0, fmt.Errorf("create ruleset: invalid response: %s", strings.TrimSpace(string(data)))
	}
	return out.ID, nil
}

// GetBranchSHA returns the commit sha of branch.
func (c *PersonClient) GetBranchSHA(ctx context.Context, owner, repo, branch string) (string, error) {
	status, data, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/branches/%s", owner, repo, branch), nil)
	if err != nil {
		return "", fmt.Errorf("get branch %s: %w", branch, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("get branch %s: HTTP %d: %s", branch, status, strings.TrimSpace(string(data)))
	}
	var out struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Commit.SHA == "" {
		return "", fmt.Errorf("get branch %s: invalid response: %s", branch, strings.TrimSpace(string(data)))
	}
	return out.Commit.SHA, nil
}

// CheckRun is one check run from the list endpoint.
type CheckRun struct {
	ID         int64   `json:"id"`
	Name       string  `json:"name"`
	HeadSHA    string  `json:"head_sha"`
	Status     string  `json:"status"`
	Conclusion *string `json:"conclusion"`
	ExternalID *string `json:"external_id"`
	// CompletedAt is zero while the run is not completed.
	CompletedAt time.Time `json:"completed_at"`
}

// ConclusionValue returns the run conclusion or "".
func (r CheckRun) ConclusionValue() string {
	if r.Conclusion == nil {
		return ""
	}
	return *r.Conclusion
}

// ExternalIDValue returns the run external_id or "".
func (r CheckRun) ExternalIDValue() string {
	if r.ExternalID == nil {
		return ""
	}
	return *r.ExternalID
}

// ListCheckRuns lists every check run for ref using the checks:read observer
// token.
func (c *PersonClient) ListCheckRuns(ctx context.Context, owner, repo, ref string) ([]CheckRun, error) {
	status, data, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/commits/%s/check-runs?filter=all&per_page=100", owner, repo, ref), nil)
	if err != nil {
		return nil, fmt.Errorf("list check runs for %s: %w", ShortSHA(ref), err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("list check runs for %s: HTTP %d: %s", ShortSHA(ref), status, strings.TrimSpace(string(data)))
	}
	var out struct {
		TotalCount int        `json:"total_count"`
		CheckRuns  []CheckRun `json:"check_runs"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("list check runs for %s: invalid response: %w", ShortSHA(ref), err)
	}
	return out.CheckRuns, nil
}
