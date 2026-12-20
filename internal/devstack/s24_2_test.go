package devstack

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
	"github.com/jackc/pgx/v5"
)

func ghfakeBase(sf *StackFile) string {
	return strings.TrimSuffix(sf.Ghfake.APIURL, "/api/v3/")
}

func ghControl(t *testing.T, stackDir, method, path string, body any) (int, []byte) {
	t.Helper()
	sf, err := ReadStack(stackDir)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(filepath.Join(stackDir, "ghfake", "control.token"))
	if err != nil {
		t.Fatalf("read control token: %v", err)
	}
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, ghfakeBase(sf)+"/_ghfake/v1"+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("control %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	return resp.StatusCode, out.Bytes()
}

func createGhfakeRepo(t *testing.T, stackDir, org, repo string) string {
	t.Helper()
	mustControl := func(method, path string, body any, want int) []byte {
		t.Helper()
		status, data := ghControl(t, stackDir, method, path, body)
		if status != want {
			t.Fatalf("control %s %s status %d body %s, want %d", method, path, status, data, want)
		}
		return data
	}
	mustControl(http.MethodPost, "/orgs", map[string]string{"login": org}, http.StatusCreated)
	mustControl(http.MethodPost, "/users", map[string]string{"login": "alice"}, http.StatusCreated)
	mustControl(http.MethodPut, "/roles", map[string]string{"user": "alice", "org": org, "role": "owner"}, http.StatusOK)
	tokenData := mustControl(http.MethodPost, "/users/alice/token", nil, http.StatusCreated)
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(tokenData, &tok); err != nil || tok.Token == "" {
		t.Fatalf("user token response: %v %s", err, tokenData)
	}
	mustControl(http.MethodPost, "/repos", map[string]any{"owner": org, "name": repo, "private": true}, http.StatusCreated)
	return tok.Token
}

func githubClient(t *testing.T, apiURL, token string) *github.Client {
	t.Helper()
	client, err := github.NewClient(
		github.WithAuthToken(token),
		github.WithEnterpriseURLs(apiURL, apiURL),
	)
	if err != nil {
		t.Fatal(err)
	}
	return client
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

func TestS_24_2_TwoStacksSideBySideAndMemory(t *testing.T) {
	root := tempWorktreeRoot(t)
	p1 := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-a"})
	p2 := startSupervisorConfig(t, helperConfig{Root: root, Name: "s24-b"})

	s1, s2 := p1.stack, p2.stack
	if s1.StackDir == s2.StackDir {
		t.Fatalf("stack dirs equal: %s", s1.StackDir)
	}
	if s1.DatabaseURL == s2.DatabaseURL {
		t.Fatalf("database DSNs equal: %s", s1.DatabaseURL)
	}
	sock1, sock2 := dsnHost(t, s1.DatabaseURL), dsnHost(t, s2.DatabaseURL)
	if sock1 == sock2 {
		t.Errorf("socket dirs equal: %s", sock1)
	}
	pg1, pg2 := readPostgresPID(t, s1.StackDir), readPostgresPID(t, s2.StackDir)
	if pg1 == pg2 {
		t.Errorf("postgres pids equal: %d", pg1)
	}
	if !processAlive(pg1) || !processAlive(pg2) {
		t.Errorf("postgres not alive: %d %d", pg1, pg2)
	}
	u1, _ := url.Parse(s1.Ghfake.APIURL)
	u2, _ := url.Parse(s2.Ghfake.APIURL)
	if u1.Port() == u2.Port() {
		t.Errorf("ghfake ports equal: %s", u1.Port())
	}
	for _, sf := range []*StackFile{s1, s2} {
		u, _ := url.Parse(sf.Ghfake.APIURL)
		if u.Hostname() != "127.0.0.1" {
			t.Errorf("ghfake host = %q, want 127.0.0.1", u.Hostname())
		}
	}

	// Both databases answer and both ghfake instances serve at once.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i, sf := range []*StackFile{s1, s2} {
		conn, err := pgx.Connect(ctx, sf.DatabaseURL)
		if err != nil {
			t.Fatalf("connect stack %d database: %v", i+1, err)
		}
		var one int
		if err := conn.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil || one != 1 {
			t.Fatalf("stack %d SELECT 1 = %d, %v", i+1, one, err)
		}
		_ = conn.Close(context.Background())
	}

	tok1 := createGhfakeRepo(t, s1.StackDir, "acme", "shared-name")
	_ = createGhfakeRepo(t, s2.StackDir, "acme", "other")
	c1 := githubClient(t, s1.Ghfake.APIURL, tok1)
	if repo, _, err := c1.Repositories.Get(ctx, "acme", "shared-name"); err != nil || repo.GetName() != "shared-name" {
		t.Fatalf("stack 1 repo get: %v", err)
	}
	// Create a client for stack 2 using the same user token shape; the repo
	// created in stack 1 must be absent there.
	tok2Data := func() string {
		status, data := ghControl(t, s2.StackDir, http.MethodPost, "/users/alice/token", nil)
		if status != http.StatusCreated {
			t.Fatalf("stack 2 token status %d %s", status, data)
		}
		var tok struct {
			Token string `json:"token"`
		}
		if err := json.Unmarshal(data, &tok); err != nil || tok.Token == "" {
			t.Fatalf("stack 2 token: %v %s", err, data)
		}
		return tok.Token
	}()
	c2 := githubClient(t, s2.Ghfake.APIURL, tok2Data)
	if repo, _, err := c2.Repositories.Get(ctx, "acme", "other"); err != nil || repo.GetName() != "other" {
		t.Fatalf("stack 2 own repo get: %v", err)
	}
	if _, resp, err := c2.Repositories.Get(ctx, "acme", "shared-name"); err == nil || resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("stack 1 repo visible in stack 2: err=%v resp=%v", err, resp)
	}

	// Memory per stack is measured and logged, not asserted to a fixed number.
	for _, sf := range []*StackFile{s1, s2} {
		report, err := MeasurePSS(sf.StackDir)
		if err != nil {
			t.Fatalf("MeasurePSS(%s): %v", sf.Name, err)
		}
		if report.PSSBytes == 0 || report.Processes == 0 {
			t.Errorf("stack %s memory report empty: %+v", sf.Name, report)
		}
		t.Logf("stack %s PSS = %.1f MiB across %d processes", sf.Name, report.MiB(), report.Processes)
	}
}

func TestS_24_2_TwoWorktreeRootsSameNameStaySeparate(t *testing.T) {
	rootA := tempWorktreeRoot(t)
	rootB := tempWorktreeRoot(t)
	pA := startSupervisorConfig(t, helperConfig{Root: rootA, Name: "worktree"})
	pB := startSupervisorConfig(t, helperConfig{Root: rootB, Name: "worktree"})
	a, b := pA.stack, pB.stack
	if a.StackDir == b.StackDir {
		t.Fatalf("two roots share stack dir %s", a.StackDir)
	}
	if a.DatabaseURL == b.DatabaseURL || dsnHost(t, a.DatabaseURL) == dsnHost(t, b.DatabaseURL) {
		t.Errorf("two roots share database/socket: %s vs %s", a.DatabaseURL, b.DatabaseURL)
	}
	if readPostgresPID(t, a.StackDir) == readPostgresPID(t, b.StackDir) {
		t.Errorf("two roots share postgres pid")
	}
	ua, _ := url.Parse(a.Ghfake.APIURL)
	ub, _ := url.Parse(b.Ghfake.APIURL)
	if ua.Port() == ub.Port() {
		t.Errorf("two roots share ghfake port %s", ua.Port())
	}
	if !processAlive(readPostgresPID(t, a.StackDir)) || !processAlive(readPostgresPID(t, b.StackDir)) {
		t.Errorf("worktree stacks not both running")
	}
	for _, sf := range []*StackFile{a, b} {
		if !strings.HasPrefix(sf.StackDir, filepath.Join(rootA, ".mc")) && !strings.HasPrefix(sf.StackDir, filepath.Join(rootB, ".mc")) {
			t.Errorf("unexpected stack dir %s", sf.StackDir)
		}
	}
	fmt.Fprintf(os.Stderr, "")
}
