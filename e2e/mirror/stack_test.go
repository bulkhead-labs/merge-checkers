//go:build mirrore2e

package mirror

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack"
	"github.com/bulkhead-labs/merge-checkers/internal/devstack/devstacktest"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/flow"
	"github.com/bulkhead-labs/merge-checkers/internal/policystore"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

const (
	gateOrg  = "acme"
	gateRepo = "app"
)

type eventRow struct {
	Org      string
	Seq      int64
	At       time.Time
	Type     string
	Actor    string
	Subject  string
	Writer   string
	PrevHash []byte
	Hash     []byte
	Body     []byte
}

func (e eventRow) prevHex() string { return fmt.Sprintf("%x", e.PrevHash) }
func (e eventRow) hashHex() string { return fmt.Sprintf("%x", e.Hash) }

type eventHead struct {
	Seq  int64
	Hash []byte
}

func (h eventHead) hashHex() string { return fmt.Sprintf("%x", h.Hash) }

type bodyEnvelope struct {
	V       int            `json:"v"`
	Org     string         `json:"org"`
	Seq     int64          `json:"seq"`
	At      string         `json:"at"`
	Type    string         `json:"type"`
	Actor   string         `json:"actor"`
	Subject string         `json:"subject"`
	Writer  string         `json:"writer"`
	Payload map[string]any `json:"payload"`
}

type gateFixture struct {
	r *runEnv

	sf    *devstack.StackFile
	stack *devstacktest.Stack

	controlURL string
	controlTok string
	appID      int64

	userToken   string
	aliceClient *github.Client
	git         *gitHelper
	baseSHA     string

	pool *pgxpool.Pool
}

func newGateFixture(r *runEnv) *gateFixture {
	t := r.t
	st := devstacktest.StartStack(t, devstacktest.Options{
		Bin:      mcBin,
		Root:     r.root,
		Name:     r.stack,
		AuditOrg: r.org,
	})
	g := &gateFixture{r: r, stack: st, sf: st.File()}
	g.controlURL = strings.TrimSuffix(g.sf.Ghfake.APIURL, "/api/v3/") + "/_ghfake/v1"
	data, err := os.ReadFile(filepath.Join(g.sf.StackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read control token: %v", err)
	}
	g.controlTok = strings.TrimSpace(string(data))
	st.AddRedactSecret(g.controlTok)
	r.secrets = append(r.secrets, g.controlTok)
	appID, err := strconv.ParseInt(g.sf.AppID, 10, 64)
	if err != nil {
		t.Fatalf("app_id %q: %v", g.sf.AppID, err)
	}
	g.appID = appID

	g.control(http.MethodPost, "/orgs", map[string]string{"login": gateOrg}, http.StatusCreated)
	g.control(http.MethodPost, "/users", map[string]string{"login": "alice"}, http.StatusCreated)
	g.control(http.MethodPut, "/roles", map[string]string{"user": "alice", "org": gateOrg, "role": "owner"}, http.StatusOK)
	tokData := g.control(http.MethodPost, "/users/alice/token", nil, http.StatusCreated)
	var tokResp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokData, &tokResp); err != nil || tokResp.Token == "" {
		t.Fatalf("user token response: %v %s", err, tokData)
	}
	g.userToken = tokResp.Token
	st.AddRedactSecret(g.userToken)
	r.secrets = append(r.secrets, g.userToken)
	g.control(http.MethodPost, "/repos", map[string]any{"owner": gateOrg, "name": gateRepo, "private": true}, http.StatusCreated)
	g.control(http.MethodPost, "/installations", map[string]any{
		"app_id": g.appID, "account": gateOrg, "repos": []string{gateOrg + "/" + gateRepo},
	}, http.StatusCreated)

	hc := &http.Client{Timeout: 15 * time.Second}
	g.aliceClient = newGHClient(t, g.sf.Ghfake.APIURL, g.userToken, hc)

	// Seed the M1 policy through the real app path/event log.
	appDSN, err := store.DSNAs(g.sf.DatabaseURL, store.RoleApp)
	if err != nil {
		t.Fatalf("app DSN: %v", err)
	}
	seedCtx, cancelSeed := context.WithTimeout(context.Background(), 30*time.Second)
	seedPool, err := pgxpool.New(seedCtx, appDSN)
	if err != nil {
		cancelSeed()
		t.Fatalf("open mc_app pool: %v", err)
	}
	if _, err := policystore.SeedFirst(seedCtx, seedPool, events.NewLog(flow.Projectors()...), policystore.Seed{
		Org:    gateOrg,
		Actor:  "init",
		Policy: checks.M1Policy([]string{"alice"}, []string{gateOrg + "/" + gateRepo}),
	}); err != nil {
		seedPool.Close()
		cancelSeed()
		t.Fatalf("SeedFirst: %v", err)
	}
	seedPool.Close()
	cancelSeed()

	g.git = &gitHelper{t: t, gitURL: g.sf.Ghfake.GitURL, token: g.userToken}
	g.baseSHA = g.git.push("main", map[string]string{
		"README.md": "base " + r.canary + "\n",
	}, "base")
	g.createRuleset(t)

	g.r.ownerDSN, err = store.DSNAs(g.sf.DatabaseURL, store.RoleOwner)
	if err != nil {
		t.Fatalf("owner DSN: %v", err)
	}
	g.r.mirrorDSN, err = store.DSNAs(g.sf.DatabaseURL, store.RoleMirror)
	if err != nil {
		t.Fatalf("mirror DSN: %v", err)
	}
	poolCtx, cancelPool := context.WithTimeout(context.Background(), 15*time.Second)
	pool, err := pgxpool.New(poolCtx, g.r.ownerDSN)
	cancelPool()
	if err != nil {
		t.Fatalf("open owner pool: %v", err)
	}
	g.pool = pool
	t.Cleanup(pool.Close)
	return g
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

func (g *gateFixture) control(method, path string, body any, want int) []byte {
	t := g.r.t
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, g.controlURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+g.controlTok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("control %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read control %s %s: %v", method, path, err)
	}
	if resp.StatusCode != want {
		t.Fatalf("control %s %s status %d body %s, want %d", method, path, resp.StatusCode, data, want)
	}
	return data
}

func (g *gateFixture) createRuleset(t *testing.T) {
	t.Helper()
	target := github.RulesetTargetBranch
	rule := github.RepositoryRulesetRules{
		RequiredStatusChecks: &github.RequiredStatusChecksRuleParameters{
			RequiredStatusChecks: []*github.RuleStatusCheck{
				{Context: checkname.ContextFor("main"), IntegrationID: github.Int64(g.appID)},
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
	if _, _, err := g.aliceClient.Repositories.CreateRuleset(ctx, gateOrg, gateRepo, body); err != nil {
		t.Fatalf("create required-check ruleset: %v", err)
	}
}

func (g *gateFixture) snapshotEvents(t *testing.T) []eventRow {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rows, err := g.pool.Query(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer::text, prev_hash, hash, body
		FROM events WHERE org_id = $1 ORDER BY seq`, g.r.org)
	if err != nil {
		t.Fatalf("query events: %v", err)
	}
	defer rows.Close()
	var out []eventRow
	for rows.Next() {
		var e eventRow
		if err := rows.Scan(&e.Org, &e.Seq, &e.At, &e.Type, &e.Actor, &e.Subject, &e.Writer, &e.PrevHash, &e.Hash, &e.Body); err != nil {
			t.Fatalf("scan event: %v", err)
		}
		e.At = e.At.UTC()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("events rows: %v", err)
	}
	return out
}

func (g *gateFixture) head(t *testing.T) eventHead {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var h eventHead
	if err := g.pool.QueryRow(ctx, `SELECT seq, hash FROM event_heads WHERE org_id = $1`, g.r.org).Scan(&h.Seq, &h.Hash); err != nil {
		t.Fatalf("query event head: %v", err)
	}
	return h
}

func (g *gateFixture) waitEvents(t *testing.T, desc string, timeout time.Duration, pred func([]eventRow) bool) []eventRow {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last []eventRow
	for {
		last = g.snapshotEvents(t)
		if pred(last) {
			return last
		}
		if time.Now().After(deadline) {
			counts := map[string]int{}
			for _, e := range last {
				counts[e.Type]++
			}
			t.Fatalf("timed out waiting for %s; events=%d types=%v", desc, len(last), counts)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func decodeEnvelope(t *testing.T, e eventRow) bodyEnvelope {
	t.Helper()
	var env bodyEnvelope
	if err := json.Unmarshal(e.Body, &env); err != nil {
		t.Fatalf("decode event %d body: %v", e.Seq, err)
	}
	return env
}

// lastForHead returns the newest event of a type for the decision opened on
// head, or nil. A merge moves main, so another open pull request can be decided
// again at any time; a count or the newest event of a type may be that one's.
func lastForHead(t *testing.T, rows []eventRow, head, typ string) *eventRow {
	t.Helper()
	decisionID := ""
	for _, row := range rows {
		if row.Type != "decision.opened" {
			continue
		}
		key, _ := decodeEnvelope(t, row).Payload["key"].(map[string]any)
		if key["head"] == head {
			decisionID = row.Subject
			break
		}
	}
	if decisionID == "" {
		return nil
	}
	for i := len(rows) - 1; i >= 0; i-- {
		if rows[i].Type == typ && rows[i].Subject == decisionID {
			return &rows[i]
		}
	}
	return nil
}

func (g *gateFixture) openPRAndWait(t *testing.T, branch, title string, files map[string]string, message string) (string, int) {
	t.Helper()
	head := g.git.push(branch, files, message)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pr, _, err := g.aliceClient.PullRequests.Create(ctx, gateOrg, gateRepo, github.CreatePullRequest{
		Title: github.String(title),
		Head:  branch,
		Base:  "main",
	})
	if err != nil {
		t.Fatalf("create PR %s: %v", branch, err)
	}
	_ = g.waitEvents(t, "decision.recorded and signer.settled for "+branch, 120*time.Second, func(evs []eventRow) bool {
		return lastForHead(t, evs, head, "decision.recorded") != nil &&
			lastForHead(t, evs, head, "signer.settled") != nil
	})
	return head, pr.GetNumber()
}

func (g *gateFixture) mergePR(t *testing.T, pr int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, resp, err := g.aliceClient.PullRequests.Merge(ctx, gateOrg, gateRepo, pr, "", &github.PullRequestOptions{MergeMethod: "merge"})
	if err != nil {
		t.Fatalf("merge PR #%d: %v", pr, err)
	}
	if resp == nil || resp.StatusCode != http.StatusOK || res == nil || !res.GetMerged() {
		t.Fatalf("merge PR #%d: status=%v result=%+v", pr, resp, res)
	}
}

func assertDecisionOutcome(t *testing.T, rows []eventRow, head, wantOutcome, wantConclusion string) {
	t.Helper()
	for _, want := range []struct{ typ, field, value string }{
		{"decision.recorded", "outcome", wantOutcome},
		{"signer.settled", "conclusion", wantConclusion},
	} {
		row := lastForHead(t, rows, head, want.typ)
		if row == nil {
			t.Fatalf("no %s event for head %s", want.typ, head)
		}
		if got, _ := decodeEnvelope(t, *row).Payload[want.field].(string); got != want.value {
			t.Fatalf("%s %s = %q, want %q", want.typ, want.field, got, want.value)
		}
	}
}

// gitHelper is a minimal copy of the e2e/stack push helper: it uses system git
// against ghfake with credentials only in a per-command config env and a
// temporary HOME.
type gitHelper struct {
	t      *testing.T
	gitURL string
	token  string
}

func (g *gitHelper) git(dir string, env []string, args ...string) string {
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

func (g *gitHelper) push(branch string, files map[string]string, message string) string {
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
	remote := strings.TrimRight(g.gitURL, "/") + "/" + gateOrg + "/" + gateRepo + ".git"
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
