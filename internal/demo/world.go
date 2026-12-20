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

	"github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/secrets/appkey"
)

const (
	// Org, Repo and User are the ghfake world the demo sets up.
	Org  = "acme"
	Repo = "app"
	User = "alice"
)

// WorldConfig configures the ghfake world setup.
type WorldConfig struct {
	GhfakeAPIURL string
	GhfakeGitURL string
	ControlToken string
	AppID        string
	// WorkRoot, when set, creates World.Git with git work dirs under it.
	WorkRoot string
	Secrets  *SecretSet
	Client   *http.Client
}

// World holds the person-side clients for the demo's ghfake org.
type World struct {
	Person *PersonClient
	Checks *PersonClient
	Git    *GitPusher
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

// SetupWorld creates the ghfake org acme, user alice (owner), private repo
// acme/app, the dev App's installation and a checks:read observer App whose
// installation token is minted through the real App JWT flow.
func SetupWorld(ctx context.Context, cfg WorldConfig) (*World, error) {
	appID, err := strconv.ParseInt(cfg.AppID, 10, 64)
	if err != nil || appID <= 0 {
		return nil, fmt.Errorf("invalid dev App id %q", cfg.AppID)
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
	if _, err := control.do(ctx, http.MethodPost, "/orgs", map[string]string{"login": Org}, http.StatusCreated, nil); err != nil {
		return nil, err
	}
	if _, err := control.do(ctx, http.MethodPost, "/users", map[string]string{"login": User}, http.StatusCreated, nil); err != nil {
		return nil, err
	}
	if _, err := control.do(ctx, http.MethodPut, "/roles", map[string]string{"user": User, "org": Org, "role": "owner"}, http.StatusOK, nil); err != nil {
		return nil, err
	}
	var tokResp struct {
		Token string `json:"token"`
	}
	if _, err := control.do(ctx, http.MethodPost, "/users/"+User+"/token", nil, http.StatusCreated, &tokResp); err != nil {
		return nil, err
	}
	if tokResp.Token == "" {
		return nil, errors.New("ghfake user token response is empty")
	}
	userToken := tokResp.Token
	secrets.Add(userToken)
	if _, err := control.do(ctx, http.MethodPost, "/repos", map[string]any{"owner": Org, "name": Repo, "private": true}, http.StatusCreated, nil); err != nil {
		return nil, err
	}
	if _, err := control.do(ctx, http.MethodPost, "/installations", map[string]any{
		"app_id": appID, "account": Org, "repos": []string{Org + "/" + Repo},
	}, http.StatusCreated, nil); err != nil {
		return nil, err
	}

	// Register a checks:read observer App and mint its installation token
	// through the real App JWT flow.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate observer key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("encode observer public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	var obsApp struct {
		ID int64 `json:"id"`
	}
	if _, err := control.do(ctx, http.MethodPost, "/apps", map[string]any{
		"public_key":  string(pubPEM),
		"permissions": map[string]string{"checks": "read"},
	}, http.StatusCreated, &obsApp); err != nil {
		return nil, err
	}
	if obsApp.ID <= 0 {
		return nil, errors.New("observer App response has no id")
	}
	var obsInstall struct {
		ID int64 `json:"id"`
	}
	if _, err := control.do(ctx, http.MethodPost, "/installations", map[string]any{
		"app_id":  obsApp.ID,
		"account": Org,
		"repos":   []string{Org + "/" + Repo},
	}, http.StatusCreated, &obsInstall); err != nil {
		return nil, err
	}
	if obsInstall.ID <= 0 {
		return nil, errors.New("observer installation response has no id")
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	defer clear(privPEM)
	signer, err := appkey.FromPEM(privPEM)
	if err != nil {
		return nil, fmt.Errorf("observer app key: %w", err)
	}
	ghClient, err := github.New(cfg.GhfakeAPIURL, hc)
	if err != nil {
		return nil, err
	}
	appClient, err := ghClient.NewAppClient(signer, strconv.FormatInt(obsApp.ID, 10))
	if err != nil {
		return nil, err
	}
	installToken, err := appClient.CreateInstallationToken(ctx, obsInstall.ID, map[string]string{"checks": "read"}, []string{Org + "/" + Repo})
	if err != nil {
		return nil, err
	}
	checkToken := installToken.GetToken()
	if checkToken == "" {
		return nil, errors.New("observer installation token is empty")
	}
	secrets.Add(checkToken)

	person := &PersonClient{
		baseURL: strings.TrimRight(cfg.GhfakeAPIURL, "/"),
		token:   userToken,
		http:    hc,
	}
	checks := &PersonClient{
		baseURL: strings.TrimRight(cfg.GhfakeAPIURL, "/"),
		token:   checkToken,
		http:    hc,
	}
	w := &World{Person: person, Checks: checks}
	if cfg.WorkRoot != "" {
		w.Git = NewGitPusher(cfg.GhfakeGitURL, userToken, cfg.WorkRoot, secrets)
	}
	return w, nil
}

// PersonClient is the small person-side GitHub REST client. It covers only
// the calls the demo needs as alice and as the checks:read observer; it never
// creates the gate's GitHub client.
type PersonClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func (c *PersonClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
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

// CreateRuleset creates the required-check ruleset the way mc enforce will
// write it: merge-checkers required and pinned to appID on ~DEFAULT_BRANCH
// with an empty bypass list.
func (c *PersonClient) CreateRuleset(ctx context.Context, owner, repo string, appID int64) (int64, error) {
	body := map[string]any{
		"name":        "gate",
		"target":      "branch",
		"enforcement": "active",
		"conditions": map[string]any{
			"ref_name": map[string]any{
				"include": []string{"~DEFAULT_BRANCH"},
				"exclude": []string{},
			},
		},
		"bypass_actors": []any{},
		"rules": []any{
			map[string]any{
				"type": "required_status_checks",
				"parameters": map[string]any{
					"required_status_checks": []any{
						map[string]any{
							"context":        "merge-checkers",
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
	status, data, err := c.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/%s/commits/%s/check-runs?filter=all", owner, repo, ref), nil)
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
