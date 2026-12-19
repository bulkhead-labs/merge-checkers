package ghfake_test

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-github/v93/github"
)

func TestS13_1_MergeRefusedUntilAppCheckPasses(t *testing.T) {
	methods := []string{"merge", "squash", "rebase"}
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			env := startEnv(t)
			mainSHA := setupS13Repo(t, env, "acme", "r1")
			featureSHA := env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
			appA, checksA, _ := appWithChecks(t, env, "acme", nil)
			appID := appA.ID
			rules := requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers", IntegrationID: &appID}}, false, nil)
			env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset("gate", []string{"~DEFAULT_BRANCH"}, []*github.BypassActor{}, rules))

			writerClient := env.Client(t, env.Token(t, "writer"))
			pr, _, err := writerClient.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{
				Title: github.String("feature"), Head: "feature", Base: "main",
			})
			if err != nil {
				t.Fatalf("create PR: %v", err)
			}

			// No passing check on the head: refused, base unchanged.
			_, status, err := mergePR(writerClient, "acme", "r1", pr.GetNumber(), &github.PullRequestOptions{MergeMethod: method})
			if status != http.StatusMethodNotAllowed || err == nil {
				t.Fatalf("merge before check: status=%d err=%v, want 405", status, err)
			}
			if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
				t.Fatalf("base moved to %s, want %s", got, mainSHA)
			}

			// In-progress and failure runs do not satisfy the check.
			createCheckRun(t, checksA, "acme", "r1", "merge-checkers", featureSHA, "in_progress", "")
			_, status, _ = mergePR(writerClient, "acme", "r1", pr.GetNumber(), &github.PullRequestOptions{MergeMethod: method})
			if status != http.StatusMethodNotAllowed {
				t.Fatalf("merge with in_progress: status=%d, want 405", status)
			}
			createCheckRun(t, checksA, "acme", "r1", "merge-checkers", featureSHA, "completed", "failure")
			_, status, _ = mergePR(writerClient, "acme", "r1", pr.GetNumber(), &github.PullRequestOptions{MergeMethod: method})
			if status != http.StatusMethodNotAllowed {
				t.Fatalf("merge with failure: status=%d, want 405", status)
			}
			if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
				t.Fatalf("base moved after failed merges: %s", got)
			}

			// A passing check from the pinned App lets the merge succeed.
			createCheckRun(t, checksA, "acme", "r1", "merge-checkers", featureSHA, "completed", "success")
			res, status, err := mergePR(writerClient, "acme", "r1", pr.GetNumber(), &github.PullRequestOptions{MergeMethod: method})
			if err != nil || status != http.StatusOK {
				t.Fatalf("merge after passing check: status=%d err=%v", status, err)
			}
			if !res.GetMerged() || res.GetSHA() == "" {
				t.Fatalf("merge result = %+v", res)
			}
			if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != res.GetSHA() {
				t.Fatalf("base tip = %s, want merge commit %s", got, res.GetSHA())
			}
			mergedPR, _, err := writerClient.PullRequests.Get(context.Background(), "acme", "r1", pr.GetNumber())
			if err != nil {
				t.Fatalf("get PR: %v", err)
			}
			if !mergedPR.GetMerged() || mergedPR.GetState() != "closed" || mergedPR.GetMergeCommitSHA() != res.GetSHA() {
				t.Errorf("merged PR = state %q merged %v sha %q", mergedPR.GetState(), mergedPR.GetMerged(), mergedPR.GetMergeCommitSHA())
			}
			parents := bareCommitParents(t, env, "acme", "r1", res.GetSHA())
			switch method {
			case "merge":
				if len(parents) != 2 {
					t.Errorf("%s merge commit has %d parents, want 2", method, len(parents))
				}
			case "squash", "rebase":
				if len(parents) != 1 {
					t.Errorf("%s merge commit has %d parents, want 1", method, len(parents))
				}
			}
			if got := bareRef(t, env, "acme", "r1", "refs/heads/feature"); got != featureSHA {
				t.Errorf("feature branch moved to %s, want %s", got, featureSHA)
			}
			dir := filepath.Join(env.Dir, "repos", "acme", "r1.git")
			if got := strings.TrimSpace(localGit(t, "", "-C", dir, "show", res.GetSHA()+":README.md")); got != "feature" {
				t.Errorf("%s merge content = %q, want feature", method, got)
			}
		})
	}
}

func TestS13_1_MergeConflictAndClosedPR(t *testing.T) {
	env := startEnv(t)
	setupS13Repo(t, env, "acme", "r1")
	featureSHA := env.Push(t, "writer", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	writer := env.Client(t, env.Token(t, "writer"))
	pr, _, err := writer.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{Title: github.String("conflict"), Head: "feature", Base: "main"})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	// Advance main with a conflicting edit.
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "main changed\n"}, "main change")
	mainBefore := bareRef(t, env, "acme", "r1", "refs/heads/main")
	_, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), nil)
	if status != http.StatusMethodNotAllowed || err == nil {
		t.Fatalf("conflicting merge: status=%d err=%v, want 405", status, err)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainBefore {
		t.Fatalf("main moved after conflict: %s", got)
	}
	// Close the PR; merging it returns 405.
	stateClosed := "closed"
	if _, _, err := writer.PullRequests.Edit(context.Background(), "acme", "r1", pr.GetNumber(), &github.PullRequest{State: &stateClosed}); err != nil {
		t.Fatalf("close PR: %v", err)
	}
	if _, status, err := mergePR(writer, "acme", "r1", pr.GetNumber(), nil); status != http.StatusMethodNotAllowed || err == nil {
		t.Fatalf("merge closed PR: status=%d err=%v, want 405", status, err)
	}
	_ = featureSHA
}
