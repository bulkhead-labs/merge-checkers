package github_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/google/go-github/v93/github"
)

func listedPull(number int, baseRef, baseSHA, headSHA string, merged bool, mergedAt, updatedAt string) map[string]any {
	item := map[string]any{
		"number":     number,
		"state":      "closed",
		"title":      fmt.Sprintf("pr %d", number),
		"body":       "body",
		"user":       map[string]any{"login": "alice", "id": 1},
		"head":       map[string]any{"ref": "feature", "sha": headSHA, "repo": map[string]any{"name": "app", "owner": map[string]any{"login": "acme"}}},
		"base":       map[string]any{"ref": baseRef, "sha": baseSHA, "repo": map[string]any{"name": "app", "owner": map[string]any{"login": "acme"}}},
		"created_at": "2026-12-01T00:00:00Z",
		"updated_at": updatedAt,
		"merged_at":  nil,
	}
	if merged {
		item["merged_at"] = mergedAt
		item["merge_commit_sha"] = "merge" + headSHA
	}
	return item
}

func writePullsPage(t *testing.T, w http.ResponseWriter, pulls []map[string]any, next string) {
	t.Helper()
	if next != "" {
		w.Header().Set("Link", `<`+next+`>; rel="next"`)
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(pulls); err != nil {
		t.Fatalf("encode pulls: %v", err)
	}
}

func TestS204_ListMergedPullsFiltersSortsAndFollowsPages(t *testing.T) {
	var requests atomic.Int32
	var sawAuth, sawQuery bool
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") == "Bearer ghs_test_token" {
			sawAuth = true
		}
		q := r.URL.Query()
		if q.Get("state") == "closed" && q.Get("sort") == "updated" && q.Get("direction") == "desc" && q.Get("per_page") == "100" {
			sawQuery = true
		}
		page := q.Get("page")
		if page == "" {
			page = "1"
		}
		switch page {
		case "1":
			// Updated order: PR 101 has the newest update but an older merge;
			// PR 102 is unmerged; PR 103 targets another branch; PR 104 is a
			// fork PR merged into main.
			writePullsPage(t, w, []map[string]any{
				listedPull(101, "main", "b101", "h101", true, "2026-12-20T12:00:00Z", "2026-12-25T12:00:00Z"),
				listedPull(102, "main", "b102", "h102", false, "", "2026-12-24T12:00:00Z"),
				listedPull(103, "dev", "b103", "h103", true, "2026-12-23T12:00:00Z", "2026-12-23T12:00:00Z"),
				listedPull(104, "main", "b104", "h104", true, "2026-12-18T12:00:00Z", "2026-12-22T12:00:00Z"),
			}, srv.URL+"/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed&page=2")
		case "2":
			writePullsPage(t, w, []map[string]any{
				listedPull(105, "main", "b105", "h105", true, "2026-12-21T12:00:00Z", "2026-12-21T12:00:00Z"),
			}, "")
		default:
			t.Fatalf("unexpected page %q", page)
		}
	}))
	defer srv.Close()

	client, err := gh.New(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient("ghs_test_token")
	if err != nil {
		t.Fatal(err)
	}
	res, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 3)
	if err != nil {
		t.Fatalf("ListMergedPulls: %v", err)
	}
	if !sawAuth || !sawQuery {
		t.Errorf("sawAuth=%v sawQuery=%v", sawAuth, sawQuery)
	}
	if got := requests.Load(); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
	if res.Partial {
		t.Error("Partial = true, want false")
	}
	if len(res.Pulls) != 3 {
		t.Fatalf("pulls = %+v, want 3", res.Pulls)
	}
	wantOrder := []int64{105, 101, 104}
	for i, want := range wantOrder {
		if res.Pulls[i].Number != want {
			t.Fatalf("pull[%d] = %d, want %d (order must be newest merge first)", i, res.Pulls[i].Number, want)
		}
	}
	// The fork PR keeps base repo and head repo details and the earlier base SHA.
	fork := res.Pulls[2]
	if fork.Base.SHA != "b104" || fork.Head.SHA != "h104" || fork.Base.Ref != "main" ||
		fork.BaseRepo.Owner != "acme" || fork.BaseRepo.Name != "app" ||
		fork.HeadRepo.Owner != "acme" || fork.HeadRepo.Name != "app" {
		t.Errorf("fork pull = %+v", fork)
	}
	if fork.MergedAt == nil || !fork.MergedAt.Equal(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("fork merged_at = %v", fork.MergedAt)
	}
	if !fork.Merged || fork.MergeCommitSHA != "mergeh104" {
		t.Errorf("fork merged=%v merge_commit_sha=%q", fork.Merged, fork.MergeCommitSHA)
	}

	// Clear removes the token and refuses further calls without a request.
	ic.Clear()
	before := requests.Load()
	if _, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 1); err == nil {
		t.Error("ListMergedPulls after Clear succeeded")
	}
	if requests.Load() != before {
		t.Error("cleared client made a request")
	}
}

func TestS204_ListMergedPullsStopsOnceNoLaterMergeCanBeNewer(t *testing.T) {
	var requests atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		// Limit 1: PR 10 merged 12-20, PR 11 merged 12-19. The page's oldest
		// updated_at is 12-19, strictly older than the cutoff 12-20, so page 2
		// cannot contain a newer merge and must not be fetched.
		writePullsPage(t, w, []map[string]any{
			listedPull(10, "main", "b10", "h10", true, "2026-12-20T12:00:00Z", "2026-12-25T12:00:00Z"),
			listedPull(11, "main", "b11", "h11", true, "2026-12-19T12:00:00Z", "2026-12-19T12:00:00Z"),
		}, srv.URL+"/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed&page=2")
	}))
	defer srv.Close()

	client, _ := gh.New(srv.URL, nil)
	ic, _ := client.InstallationClient("tok")
	res, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 1)
	if err != nil {
		t.Fatalf("ListMergedPulls: %v", err)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("requests = %d, want 1 (stop after proving cutoff)", got)
	}
	if res.Partial || len(res.Pulls) != 1 || res.Pulls[0].Number != 10 {
		t.Errorf("result = %+v, want only PR 10 and Partial=false", res)
	}
}

func TestS204_ListMergedPullsPageBoundIsPartial(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		updated := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC).Add(-time.Duration(n) * time.Hour).Format(time.RFC3339)
		merged := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC).Add(-time.Duration(n) * time.Hour).Format(time.RFC3339)
		next := fmt.Sprintf("/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed&page=%d", n+1)
		writePullsPage(t, w, []map[string]any{
			listedPull(1000+int(n), "main", "b", "h", true, merged, updated),
		}, next)
	}))
	defer srv.Close()

	client, _ := gh.New(srv.URL, nil)
	ic, _ := client.InstallationClient("tok")
	res, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 100)
	if err != nil {
		t.Fatalf("ListMergedPulls: %v", err)
	}
	if got := requests.Load(); got != gh.MergedPullsMaxPages {
		t.Errorf("requests = %d, want page bound %d", got, gh.MergedPullsMaxPages)
	}
	if !res.Partial {
		t.Error("Partial = false, want true at page bound with a next page")
	}
	if len(res.Pulls) != gh.MergedPullsMaxPages {
		t.Errorf("pulls = %d, want %d", len(res.Pulls), gh.MergedPullsMaxPages)
	}
}

func TestS204_ListMergedPullsFailClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid arguments", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("request made for invalid arguments")
		}))
		defer srv.Close()
		client, _ := gh.New(srv.URL, nil)
		ic, _ := client.InstallationClient("tok")
		for _, args := range []struct {
			owner, repo, branch string
			limit               int
		}{
			{"", "app", "main", 1},
			{"acme", "", "main", 1},
			{"acme", "app", "", 1},
			{"acme", "app", "main", 0},
			{"acme", "app", "main", -1},
			{"acme", "app", "main", gh.MaxMergedPulls + 1},
		} {
			if _, err := ic.ListMergedPulls(ctx, args.owner, args.repo, args.branch, args.limit); err == nil {
				t.Errorf("args %+v succeeded, want validation error", args)
			}
		}
	})

	for _, tc := range []struct {
		name string
		item map[string]any
	}{
		{
			name: "empty merged_at without merged field",
			item: func() map[string]any {
				item := listedPull(1, "main", "b", "h", false, "", "2026-12-25T12:00:00Z")
				item["merged_at"] = ""
				return item
			}(),
		},
		{
			name: "malformed merged_at without merged field",
			item: func() map[string]any {
				item := listedPull(1, "main", "b", "h", false, "", "2026-12-25T12:00:00Z")
				item["merged_at"] = "not-a-time"
				return item
			}(),
		},
		{
			name: "merged field without merged_at",
			item: func() map[string]any {
				item := listedPull(1, "main", "b", "h", false, "", "2026-12-25T12:00:00Z")
				item["merged_at"] = nil
				item["merged"] = true
				return item
			}(),
		},
		{
			name: "merged pull missing base/head sha",
			item: func() map[string]any {
				item := listedPull(1, "main", "", "h", true, "2026-12-25T12:00:00Z", "2026-12-25T12:00:00Z")
				return item
			}(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writePullsPage(t, w, []map[string]any{tc.item}, "")
			}))
			defer srv.Close()
			client, _ := gh.New(srv.URL, nil)
			ic, _ := client.InstallationClient("tok")
			if _, err := ic.ListMergedPulls(ctx, "acme", "app", "main", 1); err == nil {
				t.Error("malformed listed pull succeeded, want fail-closed error")
			}
		})
	}

	t.Run("foreign next link refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writePullsPage(t, w, []map[string]any{
				listedPull(1, "main", "b", "h", true, "2026-12-25T12:00:00Z", "2026-12-25T12:00:00Z"),
			}, "https://evil.example/steal")
		}))
		defer srv.Close()
		client, _ := gh.New(srv.URL, nil)
		ic, _ := client.InstallationClient("tok")
		if _, err := ic.ListMergedPulls(ctx, "acme", "app", "main", 5); err == nil || !strings.Contains(err.Error(), "leaves the configured API base") {
			t.Errorf("foreign link err = %v", err)
		}
	})

	t.Run("pagination loop guard", func(t *testing.T) {
		var requests atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			writePullsPage(t, w, []map[string]any{
				listedPull(1, "main", "b", "h", true, "2026-12-25T12:00:00Z", "2026-12-25T12:00:00Z"),
			}, srv.URL+"/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed")
		}))
		defer srv.Close()
		client, _ := gh.New(srv.URL, nil)
		ic, _ := client.InstallationClient("tok")
		if _, err := ic.ListMergedPulls(ctx, "acme", "app", "main", 5); err == nil || !strings.Contains(err.Error(), "loop") {
			t.Errorf("loop err = %v", err)
		}
		if requests.Load() > 2 {
			t.Errorf("loop guard made %d requests", requests.Load())
		}
	})

	t.Run("redirect refused", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("redirect target was requested")
		}))
		defer target.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/x", http.StatusFound)
		}))
		defer srv.Close()
		client, _ := gh.New(srv.URL, nil)
		ic, _ := client.InstallationClient("tok")
		if _, err := ic.ListMergedPulls(ctx, "acme", "app", "main", 5); err == nil {
			t.Error("redirected listing succeeded")
		}
	})
}

func TestS204_ListMergedPullsDedupesOverlappingPages(t *testing.T) {
	var requests atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Query().Get("page") {
		case "":
			writePullsPage(t, w, []map[string]any{
				listedPull(5, "main", "b5", "h5", true, "2026-12-20T12:00:00Z", "2026-12-25T12:00:00Z"),
				listedPull(4, "main", "b4", "h4", true, "2026-12-19T12:00:00Z", "2026-12-24T12:00:00Z"),
			}, srv.URL+"/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed&page=2")
		case "2":
			// PR 4 shifted onto page 2 after a PR was updated between reads.
			writePullsPage(t, w, []map[string]any{
				listedPull(4, "main", "b4", "h4", true, "2026-12-19T12:00:00Z", "2026-12-24T12:00:00Z"),
				listedPull(3, "main", "b3", "h3", true, "2026-12-18T12:00:00Z", "2026-12-23T12:00:00Z"),
			}, "")
		default:
			t.Fatalf("unexpected page")
		}
	}))
	defer srv.Close()

	client, _ := gh.New(srv.URL, nil)
	ic, _ := client.InstallationClient("tok")
	res, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 3)
	if err != nil {
		t.Fatalf("ListMergedPulls: %v", err)
	}
	if got := requests.Load(); got != 2 {
		t.Errorf("requests = %d, want 2", got)
	}
	if len(res.Pulls) != 3 || res.Pulls[0].Number != 5 || res.Pulls[1].Number != 4 || res.Pulls[2].Number != 3 {
		t.Fatalf("pulls = %v, want [5 4 3] with one entry per PR", pullNumbers(res.Pulls))
	}
	if !res.Partial {
		t.Error("Partial = false, want true after a repeated PR number proved the list shifted")
	}
}

func TestS204_ListMergedPullsCountsUniqueForCutoff(t *testing.T) {
	var requests atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Query().Get("page") {
		case "":
			writePullsPage(t, w, []map[string]any{
				listedPull(5, "main", "b5", "h5", true, "2026-12-20T12:00:00Z", "2026-12-25T12:00:00Z"),
			}, srv.URL+"/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed&page=2")
		case "2":
			// The duplicate of PR 5 must not count as the second unique PR for
			// the cutoff; otherwise the scan would stop here and miss PR 6.
			writePullsPage(t, w, []map[string]any{
				listedPull(5, "main", "b5", "h5", true, "2026-12-20T12:00:00Z", "2026-12-21T00:00:00Z"),
				listedPull(4, "main", "b4", "h4", true, "2026-12-18T12:00:00Z", "2026-12-19T02:00:00Z"),
			}, srv.URL+"/repos/acme/app/pulls?direction=desc&per_page=100&sort=updated&state=closed&page=3")
		case "3":
			writePullsPage(t, w, []map[string]any{
				listedPull(6, "main", "b6", "h6", true, "2026-12-19T00:30:00Z", "2026-12-19T01:00:00Z"),
			}, "")
		default:
			t.Fatalf("unexpected page")
		}
	}))
	defer srv.Close()

	client, _ := gh.New(srv.URL, nil)
	ic, _ := client.InstallationClient("tok")
	res, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 2)
	if err != nil {
		t.Fatalf("ListMergedPulls: %v", err)
	}
	if got := requests.Load(); got != 3 {
		t.Errorf("requests = %d, want 3 (unique cutoff must fetch page 3)", got)
	}
	if len(res.Pulls) != 2 || res.Pulls[0].Number != 5 || res.Pulls[1].Number != 6 {
		t.Fatalf("pulls = %v, want [5 6]", pullNumbers(res.Pulls))
	}
	if !res.Partial {
		t.Error("Partial = false, want true after a repeated PR number")
	}
}

func pullNumbers(pulls []gh.Pull) []int64 {
	out := make([]int64, 0, len(pulls))
	for _, p := range pulls {
		out = append(out, p.Number)
	}
	return out
}

func TestS204_ListMergedPullsAgainstGhfake(t *testing.T) {
	env := ghfaketest.Start(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "app", true)
	mainSHA := env.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "app", "dev", map[string]any{"dev.txt": "dev\n"}, "dev")
	env.Push(t, "alice", "acme", "app", "feature", map[string]any{"README.md": "feature\n", "feature.txt": "feature\n"}, "feature")
	env.Push(t, "alice", "acme", "app", "other", map[string]any{"other.txt": "other\n"}, "other")

	mergedMain := env.CreatePR(t, "alice", "acme", "app", "merged main", "body", "feature", "main")
	unmerged := env.CreatePR(t, "alice", "acme", "app", "unmerged", "body", "other", "main")
	mergedDev := env.CreatePR(t, "alice", "acme", "app", "merged dev", "body", "other", "dev")
	if _, _, err := env.Merge(t, "alice", "acme", "app", mergedMain); err != nil {
		t.Fatalf("merge main PR: %v", err)
	}
	if _, _, err := env.Merge(t, "alice", "acme", "app", mergedDev); err != nil {
		t.Fatalf("merge dev PR: %v", err)
	}
	closed := "closed"
	if _, _, err := env.Client(t, env.Token(t, "alice")).PullRequests.Edit(context.Background(), "acme", "app", unmerged, &github.PullRequest{State: &closed}); err != nil {
		t.Fatalf("close unmerged PR: %v", err)
	}

	client, err := gh.New(env.APIURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	ic, err := client.InstallationClient(env.Token(t, "alice"))
	if err != nil {
		t.Fatal(err)
	}
	defer ic.Clear()
	res, err := ic.ListMergedPulls(context.Background(), "acme", "app", "main", 10)
	if err != nil {
		t.Fatalf("ListMergedPulls: %v", err)
	}
	if res.Partial {
		t.Error("Partial = true, want false")
	}
	if len(res.Pulls) != 1 {
		t.Fatalf("pulls = %+v, want only merged main PR %d", res.Pulls, mergedMain)
	}
	got := res.Pulls[0]
	if got.Number != int64(mergedMain) || got.Base.Ref != "main" || got.Base.SHA != mainSHA ||
		got.Head.SHA == "" || got.MergedAt == nil || !got.Merged {
		t.Errorf("merged pull = %+v, want base main@%s and merges only into main", got, mainSHA)
	}
}
