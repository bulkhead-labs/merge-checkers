package ingest_test

import (
	"context"
	"slices"
	"sort"
	"testing"
	"time"
)

func TestS_182_EverApprovedReviewersCountAsInitiators(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", env.org, env.repo, "main", map[string]any{"README.md": "base\n"}, "base")

	wantIDs := func(logins ...string) []int64 {
		ids := make([]int64, 0, len(logins))
		for _, login := range logins {
			id, ok := env.userIDs[login]
			if !ok {
				t.Fatalf("unknown test user %q", login)
			}
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		return ids
	}
	check := func(pr int, wantComplete bool, wantLogins ...string) {
		t.Helper()
		if err := env.svc.IngestPR(ctx, env.org+"/"+env.repo, int64(pr)); err != nil {
			t.Fatalf("IngestPR(%d): %v", pr, err)
		}
		snap := env.latestSnapshot(int64(pr))
		want := wantIDs(wantLogins...)
		if !slices.Equal(snap.Initiators, want) {
			t.Errorf("PR %d initiators = %v, want %v", pr, snap.Initiators, want)
		}
		if snap.InitiatorsComplete != wantComplete {
			t.Errorf("PR %d initiators_complete = %v, want %v", pr, snap.InitiatorsComplete, wantComplete)
		}
	}

	// APPROVED followed by COMMENTED still counts the approver.
	env.fake.Push(t, "alice", env.org, env.repo, "approve-comment", map[string]any{"comment.txt": "x\n"}, "comment")
	prComment := env.createPR("alice", "approved then commented", "body", "approve-comment", "main")
	env.createReview("bob", prComment.GetNumber(), "APPROVE")
	env.createReview("bob", prComment.GetNumber(), "COMMENT")
	check(prComment.GetNumber(), true, "alice", "bob")

	// An APPROVED review that was later dismissed still counts; GitHub reports
	// only DISMISSED, not the prior APPROVED state.
	env.fake.Push(t, "alice", env.org, env.repo, "approve-dismiss", map[string]any{"dismiss.txt": "x\n"}, "dismiss")
	prDismiss := env.createPR("alice", "approved then dismissed", "body", "approve-dismiss", "main")
	review := env.fake.CreateReview(t, "bob", env.org, env.repo, prDismiss.GetNumber(), "APPROVE", "review APPROVE")
	env.fake.DismissReview(t, env.org, env.repo, prDismiss.GetNumber(), review.GetID())
	reviews, _, err := env.fake.Client(t, env.fake.Token(t, "alice")).PullRequests.ListReviews(ctx, env.org, env.repo, prDismiss.GetNumber(), nil)
	if err != nil {
		t.Fatalf("ListReviews after dismiss: %v", err)
	}
	if len(reviews) != 1 || reviews[0].GetUser().GetLogin() != "bob" || reviews[0].GetState() != "DISMISSED" {
		t.Fatalf("reviews after dismiss = %+v, want one bob DISMISSED review", reviews)
	}
	check(prDismiss.GetNumber(), true, "alice", "bob")

	// APPROVED followed by CHANGES_REQUESTED still counts the approver.
	env.fake.Push(t, "alice", env.org, env.repo, "approve-changes", map[string]any{"changes.txt": "x\n"}, "changes")
	prChanges := env.createPR("alice", "approved then changes requested", "body", "approve-changes", "main")
	env.createReview("bob", prChanges.GetNumber(), "APPROVE")
	env.createReview("bob", prChanges.GetNumber(), "REQUEST_CHANGES")
	check(prChanges.GetNumber(), true, "alice", "bob")

	// COMMENTED reviews never approved do not add the reviewer.
	env.fake.Push(t, "alice", env.org, env.repo, "comments-only", map[string]any{"only.txt": "x\n"}, "comments")
	prComments := env.createPR("alice", "comments only", "body", "comments-only", "main")
	env.createReview("bob", prComments.GetNumber(), "COMMENT")
	check(prComments.GetNumber(), true, "alice")
}
