package ghfake_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/google/go-github/v93/github"
)

func localGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func stripDiffHeader(diff string) string {
	idx := strings.Index(diff, "@@")
	if idx < 0 {
		return ""
	}
	return diff[idx:]
}

func TestS_12_2_PushPRCompareAndDiffAreReal(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)

	oldContent := strings.Repeat("line one\nline two\nline three\nline four\n", 5)
	baseSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{
		"README.md":     "hello\nworld\n",
		"old.txt":       oldContent,
		"del.txt":       "delete me\n",
		"bin.dat":       []byte{0, 1, 2, 3},
		"sub/inner.txt": "inner\n",
	}, "base commit")
	featureSHA := env.PushWith(t, "alice", "acme", "r1", "feature", "feature commit", func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\nnew\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "added.txt"), []byte("added\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "del.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(dir, "old.txt"), filepath.Join(dir, "renamed.txt")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "renamed.txt"), []byte(strings.Replace(oldContent, "line one\n", "line ONE\n", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "bin.dat"), []byte{0, 255, 3}, 0o644); err != nil {
			t.Fatal(err)
		}
	})

	bareDir := filepath.Join(env.Dir, "repos", "acme", "r1.git")
	if got := strings.TrimSpace(localGit(t, "", "-C", bareDir, "rev-parse", "--is-bare-repository")); got != "true" {
		t.Fatalf("repo dir is not a real bare repo: %q", got)
	}

	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("Feature PR"),
		Head:  "feature",
		Base:  "main",
		Body:  github.String("the body"),
	})
	if err != nil {
		t.Fatalf("Create PR: %v", err)
	}
	if pr.GetNumber() != 1 || pr.GetHead().GetSHA() != featureSHA || pr.GetHead().GetRef() != "feature" || pr.GetBase().GetRef() != "main" {
		t.Fatalf("unexpected PR: number=%d head=%s ref=%s base=%s", pr.GetNumber(), pr.GetHead().GetSHA(), pr.GetHead().GetRef(), pr.GetBase().GetRef())
	}
	if pr.GetBody() != "the body" || pr.GetUser().GetLogin() != "alice" || pr.GetState() != "open" {
		t.Errorf("unexpected PR fields: body=%q user=%q state=%q", pr.GetBody(), pr.GetUser().GetLogin(), pr.GetState())
	}

	cmp, _, err := client.Repositories.CompareCommits(ctx, "acme", "r1", "main", "feature", nil)
	if err != nil {
		t.Fatalf("CompareCommits: %v", err)
	}
	if cmp.GetStatus() != "ahead" || cmp.GetAheadBy() != 1 || cmp.GetBehindBy() != 0 || cmp.GetTotalCommits() != 1 || len(cmp.Commits) != 1 {
		t.Errorf("compare metadata = status %q ahead %d behind %d total %d commits %d", cmp.GetStatus(), cmp.GetAheadBy(), cmp.GetBehindBy(), cmp.GetTotalCommits(), len(cmp.Commits))
	}
	if cmp.Commits[0].GetSHA() != featureSHA {
		t.Errorf("compare commit = %s, want %s", cmp.Commits[0].GetSHA(), featureSHA)
	}

	files, _, err := client.PullRequests.ListFiles(ctx, "acme", "r1", 1, &github.ListOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("ListFiles: %v", err)
	}
	byName := map[string]*github.CommitFile{}
	for _, f := range files {
		byName[f.GetFilename()] = f
	}
	if len(byName) != 5 {
		t.Fatalf("PR files = %d (%v), want 5", len(byName), func() []string {
			var names []string
			for n := range byName {
				names = append(names, n)
			}
			return names
		}())
	}
	wants := map[string]struct {
		status   string
		previous string
		add, del int
	}{
		"README.md":   {"modified", "", 1, 1},
		"added.txt":   {"added", "", 1, 0},
		"del.txt":     {"removed", "", 0, 1},
		"renamed.txt": {"renamed", "old.txt", 1, 1},
		"bin.dat":     {"modified", "", 0, 0},
	}
	for name, want := range wants {
		f := byName[name]
		if f == nil {
			t.Errorf("missing file %s", name)
			continue
		}
		if f.GetStatus() != want.status || f.GetPreviousFilename() != want.previous || f.GetAdditions() != want.add || f.GetDeletions() != want.del {
			t.Errorf("%s: status=%q prev=%q add=%d del=%d changes=%d, want %+v", name, f.GetStatus(), f.GetPreviousFilename(), f.GetAdditions(), f.GetDeletions(), f.GetChanges(), want)
		}
		if name == "bin.dat" {
			if f.GetPatch() != "" {
				t.Errorf("binary file has patch %q", f.GetPatch())
			}
		}
	}
	for _, f := range cmp.Files {
		if f.GetFilename() != "bin.dat" && f.GetPatch() == "" {
			t.Errorf("compare file %s missing patch", f.GetFilename())
		}
	}

	// Independent local clone for diff/patch comparison.
	clone := filepath.Join(t.TempDir(), "clone")
	localGit(t, "", "clone", "-q", bareDir, clone)
	localDiff := localGit(t, clone, "diff", "-M", "main...origin/feature")
	rawDiff, _, err := client.PullRequests.GetRaw(ctx, "acme", "r1", 1, github.RawOptions{Type: github.Diff})
	if err != nil {
		t.Fatalf("GetRaw diff: %v", err)
	}
	if rawDiff != localDiff {
		t.Errorf("PR .diff differs from git diff main...feature\n--- got ---\n%s\n--- want ---\n%s", rawDiff, localDiff)
	}
	compareDiff, _, err := client.Repositories.CompareCommitsRaw(ctx, "acme", "r1", "main", "feature", github.RawOptions{Type: github.Diff})
	if err != nil {
		t.Fatalf("CompareCommitsRaw diff: %v", err)
	}
	if compareDiff != localDiff {
		t.Errorf("compare .diff differs from git diff main...feature")
	}
	// Patch media type is git's own format-patch output; compare has patch_url/diff_url and returns a diff too.
	rawPatch, _, err := client.PullRequests.GetRaw(ctx, "acme", "r1", 1, github.RawOptions{Type: github.Patch})
	if err != nil {
		t.Fatalf("GetRaw patch: %v", err)
	}
	if !strings.Contains(rawPatch, "From "+featureSHA) || !strings.Contains(rawPatch, "Subject: [PATCH] feature commit") {
		t.Errorf("PR .patch does not look like format-patch output: %q", rawPatch)
	}

	for _, f := range files {
		name := f.GetFilename()
		if name == "bin.dat" {
			continue
		}
		args := []string{"diff", "-M", "main...origin/feature", "--"}
		if prev := f.GetPreviousFilename(); prev != "" {
			args = append(args, prev)
		}
		args = append(args, name)
		wantPatch := stripDiffHeader(localGit(t, clone, args...))
		if f.GetPatch() != wantPatch {
			t.Errorf("%s patch mismatch\n--- got ---\n%q\n--- want ---\n%q", name, f.GetPatch(), wantPatch)
		}
	}

	// Contents at base and head SHAs, JSON and raw.
	baseContent, _, _, err := client.Repositories.GetContents(ctx, "acme", "r1", "README.md", &github.RepositoryContentGetOptions{Ref: baseSHA})
	if err != nil {
		t.Fatalf("GetContents base: %v", err)
	}
	text, err := baseContent.GetContent()
	if err != nil || text != "hello\nworld\n" {
		t.Errorf("base content = %q, err=%v", text, err)
	}
	headContent, _, _, err := client.Repositories.GetContents(ctx, "acme", "r1", "README.md", &github.RepositoryContentGetOptions{Ref: featureSHA})
	if err != nil {
		t.Fatalf("GetContents head: %v", err)
	}
	text, err = headContent.GetContent()
	if err != nil || text != "hello\nnew\n" {
		t.Errorf("head content = %q, err=%v", text, err)
	}
	rawRes := doHTTP(t, "GET", env.APIURL+"repos/acme/r1/contents/README.md?ref="+featureSHA, map[string]string{
		"Authorization": "Bearer " + env.Token(t, "alice"),
		"Accept":        "application/vnd.github.raw",
	}, nil)
	mustStatus(t, rawRes, http.StatusOK)
	if string(rawRes.Body) != "hello\nnew\n" {
		t.Errorf("raw content = %q, want head content", rawRes.Body)
	}
	_, dirContent, _, err := client.Repositories.GetContents(ctx, "acme", "r1", "sub", nil)
	if err != nil {
		t.Fatalf("GetContents directory: %v", err)
	}
	if len(dirContent) != 1 || dirContent[0].GetName() != "inner.txt" || dirContent[0].GetPath() != "sub/inner.txt" || dirContent[0].GetType() != "file" {
		t.Errorf("directory contents = %+v", dirContent)
	}
	// Two-dot compare and cross-repo refs return 501 rather than a silent success.
	twoDot := doAPI(t, env, "GET", "/repos/acme/r1/compare/main..feature", env.Token(t, "alice"), nil, nil)
	if twoDot.Status != http.StatusNotImplemented {
		t.Errorf("two-dot compare status = %d, want 501; body=%s", twoDot.Status, twoDot.Body)
	}
	crossRepo := doAPI(t, env, "GET", "/repos/acme/r1/compare/alice:main...feature", env.Token(t, "alice"), nil, nil)
	if crossRepo.Status != http.StatusNotImplemented {
		t.Errorf("cross-repo compare status = %d, want 501; body=%s", crossRepo.Status, crossRepo.Body)
	}

	// ETag / 304 / rate limit headers on a GET.
	res1 := doAPI(t, env, "GET", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, nil)
	mustStatus(t, res1, http.StatusOK)
	etag := res1.Header.Get("ETag")
	if etag == "" {
		t.Fatal("GET pull missing ETag")
	}
	remaining1 := res1.Header.Get("X-RateLimit-Remaining")
	res2 := doAPI(t, env, "GET", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), map[string]string{"If-None-Match": etag}, nil)
	if res2.Status != http.StatusNotModified {
		t.Fatalf("conditional GET status = %d, want 304", res2.Status)
	}
	if res2.Header.Get("X-RateLimit-Remaining") != remaining1 {
		t.Errorf("304 changed rate remaining from %s to %s", remaining1, res2.Header.Get("X-RateLimit-Remaining"))
	}
	if res2.Header.Get("X-RateLimit-Limit") == "" || res2.Header.Get("X-RateLimit-Reset") == "" || res2.Header.Get("X-GitHub-Request-Id") == "" {
		t.Errorf("missing rate/request headers on 304: %v", res2.Header)
	}

	// A second push moves head.sha and emits pull_request synchronize.
	var mu sync.Mutex
	var events []ghfake.Event
	unsub := env.Fake.Subscribe(func(ev ghfake.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	defer unsub()
	newSHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{
		"README.md": "hello again\n",
	}, "second commit")
	pr2, _, err := client.PullRequests.Get(ctx, "acme", "r1", 1)
	if err != nil {
		t.Fatalf("Get PR after push: %v", err)
	}
	if pr2.GetHead().GetSHA() != newSHA {
		t.Errorf("PR head after push = %s, want %s", pr2.GetHead().GetSHA(), newSHA)
	}
	mu.Lock()
	sawSync := false
	sawPush := false
	for _, ev := range events {
		if ev.Type == "push" {
			sawPush = true
		}
		if ev.Type == "pull_request" && ev.Action == "synchronize" {
			if num, ok := ev.Payload["number"].(float64); ok {
				_ = num
			}
			if pr, ok := ev.Payload["pull_request"].(map[string]any); ok {
				if head, ok := pr["head"].(map[string]any); ok && head["sha"] == newSHA {
					sawSync = true
				}
			}
		}
	}
	mu.Unlock()
	if !sawPush {
		t.Error("push event not emitted")
	}
	if !sawSync {
		t.Errorf("pull_request synchronize event not emitted with new head sha; events=%v", events)
	}
	// Closing the PR emits pull_request closed.
	closedRes := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"state": "closed"})
	mustStatus(t, closedRes, http.StatusOK)
	mu.Lock()
	sawClosed := false
	for _, ev := range events {
		if ev.Type == "pull_request" && ev.Action == "closed" {
			sawClosed = true
		}
	}
	mu.Unlock()
	if !sawClosed {
		t.Errorf("pull_request closed event not emitted; events=%v", events)
	}
}

func TestS_12_2_PRValidation(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	if _, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("ok"), Head: "feature", Base: "main",
	}); err != nil {
		t.Fatalf("initial PR create: %v", err)
	}
	cases := []struct {
		name string
		head string
		base string
	}{
		{"missing_head_branch", "nope", "main"},
		{"missing_base_branch", "feature", "nope"},
		{"no_commits_between", "main", "main"},
		{"duplicate_pr", "feature", "main"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, resp, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
				Title: github.String("bad"), Head: tc.head, Base: tc.base,
			})
			if err == nil {
				t.Fatal("CreatePullRequest succeeded, want 422")
			}
			var errResp *github.ErrorResponse
			if !errors.As(err, &errResp) {
				t.Fatalf("error = %v, want *github.ErrorResponse", err)
			}
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422; message=%q", resp.StatusCode, errResp.Message)
			}
			if errResp.Message == "" {
				t.Error("empty error message")
			}
		})
	}
}
