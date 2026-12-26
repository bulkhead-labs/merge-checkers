package ghfake_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
)

func TestS204_MergedPRKeepsBaseSHAAndDiff(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	featureSHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{
		"README.md":   "feature\n",
		"feature.txt": "feature\n",
	}, "feature")

	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr := env.CreatePR(t, "alice", "acme", "r1", "feature", "body", "feature", "main")

	// An open PR follows the base branch tip; a later merge must keep this
	// earlier base SHA rather than replacing it with the merge commit.
	advancedMain := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"main2.txt": "main2\n"}, "advance main")
	got, _, err := client.PullRequests.Get(ctx, "acme", "r1", pr)
	if err != nil {
		t.Fatalf("get open PR: %v", err)
	}
	if got.GetBase().GetSHA() != advancedMain {
		t.Fatalf("open PR base.sha = %s, want %s", got.GetBase().GetSHA(), advancedMain)
	}

	mergeRes, _, err := env.Merge(t, "alice", "acme", "r1", pr)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	mergeSHA := mergeRes.GetSHA()
	if mergeSHA == "" || mergeSHA == advancedMain {
		t.Fatalf("merge sha = %q, want a new merge commit", mergeSHA)
	}

	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", pr)
	if err != nil {
		t.Fatalf("get merged PR: %v", err)
	}
	if !got.GetMerged() || got.GetState() != "closed" || got.GetMergeCommitSHA() != mergeSHA {
		t.Fatalf("merged PR state=%q merged=%v merge_commit_sha=%q, want closed merged %s", got.GetState(), got.GetMerged(), got.GetMergeCommitSHA(), mergeSHA)
	}
	if got.GetBase().GetRef() != "main" || got.GetBase().GetSHA() != advancedMain {
		t.Errorf("merged PR base = %s@%s, want main@%s (not merge commit %s)", got.GetBase().GetRef(), got.GetBase().GetSHA(), advancedMain, mergeSHA)
	}
	if got.GetHead().GetSHA() != featureSHA {
		t.Errorf("merged PR head.sha = %s, want %s", got.GetHead().GetSHA(), featureSHA)
	}
	if got.GetMergedAt().IsZero() || got.GetMergedAt().Time.Before(got.GetCreatedAt().Time) {
		t.Errorf("merged_at = %v, want at/after created_at %v", got.GetMergedAt(), got.GetCreatedAt())
	}

	// The merged PR still has its diff and commits.
	files, _, err := client.PullRequests.ListFiles(ctx, "acme", "r1", pr, &github.ListOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("list merged PR files: %v", err)
	}
	byName := map[string]*github.CommitFile{}
	for _, f := range files {
		byName[f.GetFilename()] = f
	}
	if f := byName["feature.txt"]; f == nil || f.GetStatus() != "added" {
		t.Errorf("merged PR feature.txt = %+v, want added; files=%v", f, byName)
	}
	if f := byName["README.md"]; f == nil || f.GetStatus() != "modified" {
		t.Errorf("merged PR README.md = %+v, want modified; files=%v", f, byName)
	}
	commits, _, err := client.PullRequests.ListCommits(ctx, "acme", "r1", pr, &github.ListOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("list merged PR commits: %v", err)
	}
	if len(commits) != 1 || commits[0].GetSHA() != featureSHA {
		t.Errorf("merged PR commits = %v, want only %s", commitSHAs(commits), featureSHA)
	}

	// The closed-PR listing exposes the same merged metadata for backtests.
	closed, _, err := client.PullRequests.List(ctx, "acme", "r1", &github.PullRequestListOptions{
		State: "closed", Sort: "updated", Direction: "desc", ListOptions: github.ListOptions{PerPage: 100},
	})
	if err != nil {
		t.Fatalf("list closed PRs: %v", err)
	}
	if len(closed) != 1 || closed[0].GetNumber() != pr {
		t.Fatalf("closed PRs = %+v, want PR %d", closed, pr)
	}
	listed := closed[0]
	if listed.GetBase().GetRef() != "main" || listed.GetBase().GetSHA() != advancedMain ||
		listed.GetHead().GetSHA() != featureSHA || listed.GetMergedAt().IsZero() {
		t.Errorf("listed merged PR = base %s@%s head %s merged_at %v", listed.GetBase().GetRef(), listed.GetBase().GetSHA(), listed.GetHead().GetSHA(), listed.GetMergedAt())
	}
}

func TestS204_MergedPRUsesMergeTimeBaseDiff(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r2", true)
	env.Push(t, "alice", "acme", "r2", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r2", "a", map[string]any{"a.txt": "a\n"}, "a")
	env.Push(t, "alice", "acme", "r2", "b", map[string]any{"b.txt": "b\n", "b2.txt": "b2\n"}, "b")

	prA := env.CreatePR(t, "alice", "acme", "r2", "a", "body", "a", "main")
	prB := env.CreatePR(t, "alice", "acme", "r2", "b", "body", "b", "main")
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()

	// Merge A through the API: this moves main without refreshing open PR B's
	// stored base SHA (only a push to main refreshes it).
	mergeA, _, err := env.Merge(t, "alice", "acme", "r2", prA)
	if err != nil {
		t.Fatalf("merge A: %v", err)
	}
	mainTip := mergeA.GetSHA()
	if mainTip == "" {
		t.Fatal("merge A returned no sha")
	}

	// Bring main into B's branch and push, so B's diff against main is only
	// B's own files both before and at merge.
	work := t.TempDir()
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	gitAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+env.Token(t, "alice")))
	gitEnv := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "HOME="+home)
	runGit := func(args ...string) string {
		t.Helper()
		full := append([]string{"-c", "http.extraHeader=Authorization: " + gitAuth}, args...)
		cmd := exec.Command("git", full...)
		cmd.Dir = work
		cmd.Env = gitEnv
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-q", "-b", "b")
	runGit("config", "user.name", "alice")
	runGit("config", "user.email", "alice@ghfake.local")
	runGit("remote", "add", "origin", env.URL+"/acme/r2.git")
	runGit("fetch", "-q", "origin", "main:refs/remotes/origin/main")
	runGit("fetch", "-q", "origin", "b:refs/remotes/origin/b")
	runGit("reset", "--hard", "-q", "origin/b")
	runGit("merge", "--no-edit", "origin/main")
	runGit("push", "-q", "origin", "HEAD:refs/heads/b")

	fileNames := func(number int) []string {
		t.Helper()
		files, _, err := client.PullRequests.ListFiles(ctx, "acme", "r2", number, &github.ListOptions{PerPage: 100})
		if err != nil {
			t.Fatalf("list PR %d files: %v", number, err)
		}
		out := make([]string, 0, len(files))
		for _, f := range files {
			out = append(out, f.GetFilename())
		}
		return out
	}
	wantFiles := []string{"b.txt", "b2.txt"}
	if got := fileNames(prB); len(got) != len(wantFiles) || got[0] != wantFiles[0] || got[1] != wantFiles[1] {
		t.Fatalf("open PR B files = %v, want %v", got, wantFiles)
	}

	if _, _, err := env.Merge(t, "alice", "acme", "r2", prB); err != nil {
		t.Fatalf("merge B: %v", err)
	}
	gotPR, _, err := client.PullRequests.Get(ctx, "acme", "r2", prB)
	if err != nil {
		t.Fatalf("get merged PR B: %v", err)
	}
	if gotPR.GetMerged() == false || gotPR.GetState() != "closed" {
		t.Fatalf("PR B merged=%v state=%q, want closed merged", gotPR.GetMerged(), gotPR.GetState())
	}
	if gotPR.GetBase().GetSHA() != mainTip {
		t.Errorf("merged PR B base.sha = %s, want merge-time main tip %s", gotPR.GetBase().GetSHA(), mainTip)
	}
	if got := fileNames(prB); len(got) != len(wantFiles) || got[0] != wantFiles[0] || got[1] != wantFiles[1] {
		t.Errorf("merged PR B files = %v, want %v (merge-time diff, not A's files)", got, wantFiles)
	}
}

func TestS204_ListPullsSortAndDirection(t *testing.T) {
	now := newTestClock(time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	env := startEnvAt(t, now)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	for i, branch := range []string{"one", "two", "three"} {
		env.Push(t, "alice", "acme", "r1", branch, map[string]any{branch + ".txt": branch + "\n"}, branch)
		now.Advance(time.Minute + time.Duration(i)*time.Minute)
	}
	now.Advance(time.Minute)
	pr1 := env.CreatePR(t, "alice", "acme", "r1", "first", "body", "one", "main")
	now.Advance(time.Minute)
	pr2 := env.CreatePR(t, "alice", "acme", "r1", "second", "body", "two", "main")
	now.Advance(time.Minute)
	pr3 := env.CreatePR(t, "alice", "acme", "r1", "third", "body", "three", "main")
	// Touch PR 1 so updated order differs from created order.
	now.Advance(time.Minute)
	client := env.Client(t, env.Token(t, "alice"))
	if _, _, err := client.PullRequests.Edit(context.Background(), "acme", "r1", pr1, &github.PullRequest{Title: github.String("first edited")}); err != nil {
		t.Fatalf("edit PR1: %v", err)
	}

	list := func(query string) []int {
		t.Helper()
		res := doAPI(t, env, "GET", "/repos/acme/r1/pulls?"+query, env.Token(t, "alice"), nil, nil)
		mustStatus(t, res, http.StatusOK)
		var raw []map[string]any
		decodeJSON(t, res.Body, &raw)
		out := make([]int, 0, len(raw))
		for _, item := range raw {
			out = append(out, int(item["number"].(float64)))
		}
		return out
	}
	assertOrder := func(name string, got []int, want ...int) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s = %v, want %v", name, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s = %v, want %v", name, got, want)
			}
		}
	}

	assertOrder("default created desc", list("state=all"), pr3, pr2, pr1)
	assertOrder("created asc", list("state=all&sort=created&direction=asc"), pr1, pr2, pr3)
	assertOrder("updated asc default direction", list("state=all&sort=updated"), pr2, pr3, pr1)
	assertOrder("updated desc", list("state=all&sort=updated&direction=desc"), pr1, pr3, pr2)

	// Invalid sort and direction fail closed with 422.
	res := doAPI(t, env, "GET", "/repos/acme/r1/pulls?state=all&sort=number", env.Token(t, "alice"), nil, nil)
	mustStatus(t, res, http.StatusUnprocessableEntity)
	res = doAPI(t, env, "GET", "/repos/acme/r1/pulls?state=all&direction=sideways", env.Token(t, "alice"), nil, nil)
	mustStatus(t, res, http.StatusUnprocessableEntity)

	// Pagination keeps the requested sort and direction.
	res = doAPI(t, env, "GET", "/repos/acme/r1/pulls?state=all&sort=updated&direction=desc&per_page=1&page=2", env.Token(t, "alice"), nil, nil)
	mustStatus(t, res, http.StatusOK)
	var page []map[string]any
	decodeJSON(t, res.Body, &page)
	if len(page) != 1 || int(page[0]["number"].(float64)) != pr3 {
		t.Fatalf("page 2 = %v, want PR %d", page, pr3)
	}
	link := res.Header.Get("Link")
	if !strings.Contains(link, "sort=updated") || !strings.Contains(link, "direction=desc") {
		t.Errorf("Link header = %q, want sort=updated and direction=desc preserved", link)
	}
}
