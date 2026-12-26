package ghfake_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func TestS_15_1_GhfakeTreesBlobsReviews(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	mainSHA := env.PushWith(t, "alice", "acme", "app", "main", "base", func(dir string) {
		mustWrite(t, dir, "README.md", "hello\n")
		mustWrite(t, dir, "sub/inner.txt", "inner\n")
		mustSymlink(t, dir, ".github/workflows/x.yml", "../../scripts/x.yml")
	})
	featureSHA := env.Push(t, "alice", "acme", "app", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "app", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}

	// Trees: non-recursive and recursive, mode/type/size/sha.
	root, _, err := client.Git.GetTree(ctx, "acme", "app", mainSHA, false)
	if err != nil {
		t.Fatalf("GetTree: %v", err)
	}
	if root.GetTruncated() || root.GetSHA() == "" || len(root.Entries) == 0 {
		t.Fatalf("root tree = %+v", root)
	}
	var readme *github.TreeEntry
	var sub *github.TreeEntry
	for _, e := range root.Entries {
		switch e.GetPath() {
		case "README.md":
			readme = e
		case "sub":
			sub = e
		}
	}
	if readme == nil || readme.GetMode() != "100644" || readme.GetType() != "blob" || readme.GetSize() != len("hello\n") {
		t.Fatalf("README tree entry = %+v", readme)
	}
	if sub == nil || sub.GetMode() != "040000" || sub.GetType() != "tree" {
		t.Fatalf("sub tree entry = %+v", sub)
	}
	recursive, _, err := client.Git.GetTree(ctx, "acme", "app", mainSHA, true)
	if err != nil {
		t.Fatalf("GetTree recursive: %v", err)
	}
	foundInner, foundLink := false, false
	for _, e := range recursive.Entries {
		if e.GetPath() == "sub/inner.txt" {
			foundInner = true
		}
		if e.GetPath() == ".github/workflows/x.yml" {
			foundLink = true
			if e.GetMode() != "120000" {
				t.Errorf("symlink mode = %q, want 120000", e.GetMode())
			}
		}
	}
	if !foundInner || !foundLink {
		t.Fatalf("recursive tree missing entries: inner=%v link=%v", foundInner, foundLink)
	}

	blob, _, err := client.Git.GetBlob(ctx, "acme", "app", readme.GetSHA())
	if err != nil {
		t.Fatalf("GetBlob: %v", err)
	}
	if blob.GetEncoding() != "base64" || blob.GetSHA() != readme.GetSHA() {
		t.Errorf("blob = %+v", blob)
	}
	decoded, err := base64.StdEncoding.DecodeString(blob.GetContent())
	if err != nil || string(decoded) != "hello\n" {
		t.Errorf("blob content = %q, %v", decoded, err)
	}
	if blob.GetSize() != len("hello\n") {
		t.Errorf("blob size = %d", blob.GetSize())
	}

	// Reviews: create, list, webhook, and latest APPROVED state.
	var events []ghfake.Event
	env.Fake.Subscribe(func(ev ghfake.Event) {
		if ev.Type == "pull_request_review" {
			events = append(events, ev)
		}
	})
	review, _, err := client.PullRequests.CreateReview(ctx, "acme", "app", pr.GetNumber(), &github.PullRequestReviewRequest{
		Event: github.String("APPROVE"),
		Body:  github.String("looks good"),
	})
	if err != nil {
		t.Fatalf("CreateReview: %v", err)
	}
	if review.GetState() != "APPROVED" || review.GetUser().GetLogin() != "alice" || review.GetCommitID() != featureSHA {
		t.Errorf("review = %+v", review)
	}
	if len(events) != 1 || events[0].Action != "submitted" {
		t.Errorf("review webhook events = %+v", events)
	}
	if _, _, err := client.PullRequests.CreateReview(ctx, "acme", "app", pr.GetNumber(), &github.PullRequestReviewRequest{
		Event: github.String("COMMENT"),
		Body:  github.String("note"),
	}); err != nil {
		t.Fatalf("second CreateReview: %v", err)
	}
	reviews, _, err := client.PullRequests.ListReviews(ctx, "acme", "app", pr.GetNumber(), nil)
	if err != nil {
		t.Fatalf("ListReviews: %v", err)
	}
	if len(reviews) != 2 || reviews[0].GetState() != "APPROVED" || reviews[1].GetState() != "COMMENTED" {
		t.Errorf("reviews = %+v", reviews)
	}

	// A moved base branch updates an open PR's base.sha (push event only).
	newMain := env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "main moved\n"}, "move main")
	gotPR, _, err := client.PullRequests.Get(ctx, "acme", "app", pr.GetNumber())
	if err != nil {
		t.Fatal(err)
	}
	if gotPR.GetBase().GetSHA() != newMain {
		t.Errorf("open PR base.sha = %s, want moved main %s", gotPR.GetBase().GetSHA(), newMain)
	}
}

func TestS_15_3_GhfakeRateLimitRefusal(t *testing.T) {
	now := newTestClock(time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC))
	env := startEnvAt(t, now)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	token := env.Token(t, "alice")

	// A 304 still costs nothing.
	reset := now.Now().Add(time.Hour)
	env.Fake.SetRateLimit(token, 10, 2, reset)
	res1 := doAPI(t, env, "GET", "/repos/acme/r1", token, nil, nil)
	mustStatus(t, res1, http.StatusOK)
	if got := res1.Header.Get("X-RateLimit-Remaining"); got != "1" {
		t.Fatalf("remaining after first GET = %q, want 1", got)
	}
	etag := res1.Header.Get("ETag")
	if etag == "" {
		t.Fatal("first GET has no ETag")
	}
	res304 := doAPI(t, env, "GET", "/repos/acme/r1", token, map[string]string{"If-None-Match": etag}, nil)
	mustStatus(t, res304, http.StatusNotModified)
	if got := res304.Header.Get("X-RateLimit-Remaining"); got != "1" {
		t.Errorf("remaining after 304 = %q, want unchanged 1", got)
	}
	res2 := doAPI(t, env, "GET", "/repos/acme/r1", token, nil, nil)
	mustStatus(t, res2, http.StatusOK)
	if got := res2.Header.Get("X-RateLimit-Remaining"); got != "0" {
		t.Fatalf("remaining after second GET = %q, want 0", got)
	}
	res3 := doAPI(t, env, "GET", "/repos/acme/r1", token, nil, nil)
	mustStatus(t, res3, http.StatusForbidden)
	if got := res3.Header.Get("X-RateLimit-Remaining"); got != "0" {
		t.Errorf("403 remaining = %q, want 0", got)
	}
	if !strings.Contains(string(res3.Body), "API rate limit exceeded") {
		t.Errorf("403 body = %s", res3.Body)
	}
	assertErrorShape(t, res3, http.StatusForbidden)
	// After Reset the bucket refills.
	now.Set(reset.Add(time.Second))
	env.Fake.SetRateLimit(token, 10, 0, reset) // reset still in the past; peek rolls the window
	res4 := doAPI(t, env, "GET", "/repos/acme/r1", token, nil, nil)
	mustStatus(t, res4, http.StatusOK)
}

func TestS_15_4_GhfakeFilesCap(t *testing.T) {
	env := startEnv(t)
	mainSHA := setupRepoWithMainCommit(t, env, "acme", "app", "alice")
	env.PushManyFiles(t, "alice", "acme", "app", "many", "f", 3001, "many files")
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "app", github.CreatePullRequest{
		Title: github.String("many"), Head: "many", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	if pr.GetChangedFiles() != 3001 {
		t.Errorf("changed_files = %d, want 3001", pr.GetChangedFiles())
	}
	total := 0
	opts := &github.ListOptions{PerPage: 100}
	for page := 1; page <= 100; page++ {
		opts.Page = page
		files, resp, err := client.PullRequests.ListFiles(ctx, "acme", "app", pr.GetNumber(), opts)
		if err != nil {
			t.Fatalf("ListFiles page %d: %v", page, err)
		}
		if len(files) == 0 {
			break
		}
		total += len(files)
		if resp.NextPage == 0 {
			break
		}
	}
	if total != 3000 {
		t.Errorf("listed files = %d, want 3000 cap", total)
	}
	// The tree/blob endpoints read real git objects.
	tree, _, err := client.Git.GetTree(ctx, "acme", "app", mainSHA, false)
	if err != nil || len(tree.Entries) == 0 {
		t.Errorf("GetTree main: %v %+v", err, tree)
	}
}

func mustWrite(t *testing.T, dir, rel, content string) {
	t.Helper()
	ghfaketest.MustWriteFile(t, dir, rel, content)
}

func mustSymlink(t *testing.T, dir, rel, target string) {
	t.Helper()
	ghfaketest.MustSymlink(t, dir, rel, target)
}
