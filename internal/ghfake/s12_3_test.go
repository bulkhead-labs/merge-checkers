package ghfake_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func setupCheckEnv(t *testing.T) (*ghfaketest.Env, *ghfaketest.App, int64, string, string) {
	t.Helper()
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	featureSHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	userClient := env.Client(t, env.Token(t, "alice"))
	if _, _, err := userClient.PullRequests.Create(context.Background(), "acme", "r1", github.CreatePullRequest{
		Title: github.String("Feature PR"), Head: "feature", Base: "main",
	}); err != nil {
		t.Fatalf("create PR: %v", err)
	}
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	inst := env.InstallApp(t, app, "acme", nil, nil)
	return env, app, inst.ID, mainSHA, featureSHA
}

func checksTokenClient(t *testing.T, env *ghfaketest.Env, app *ghfaketest.App, instID int64, level string) *github.Client {
	t.Helper()
	jwtClient := env.Client(t, ghfaketest.AppJWT(app, time.Now()))
	tok, _, err := jwtClient.Apps.CreateInstallationToken(context.Background(), instID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Checks: github.String(level)},
	})
	if err != nil {
		t.Fatalf("CreateInstallationToken(checks:%s): %v", level, err)
	}
	return env.Client(t, tok.GetToken())
}

func TestS_12_3_CheckRunStoredAndReturned(t *testing.T) {
	env, app, instID, _, featureSHA := setupCheckEnv(t)
	client := checksTokenClient(t, env, app, instID, "write")
	ctx := context.Background()

	var mu sync.Mutex
	var events []ghfake.Event
	unsub := env.Fake.Subscribe(func(ev ghfake.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	defer unsub()

	run, resp, err := client.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name:       "merge-checkers",
		HeadSHA:    featureSHA,
		DetailsURL: github.String("https://example.test/details"),
		ExternalID: github.String("ext-1"),
		Status:     github.String("in_progress"),
	})
	if err != nil {
		t.Fatalf("CreateCheckRun: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("create status = %d, want 201", resp.StatusCode)
	}
	if run.GetName() != "merge-checkers" || run.GetHeadSHA() != featureSHA || run.GetStatus() != "in_progress" || run.GetConclusion() != "" {
		t.Errorf("created check run = name %q head %q status %q conclusion %q", run.GetName(), run.GetHeadSHA(), run.GetStatus(), run.GetConclusion())
	}
	if run.GetID() == 0 || run.GetDetailsURL() != "https://example.test/details" || run.GetExternalID() != "ext-1" {
		t.Errorf("created check run id=%d details=%q external=%q", run.GetID(), run.GetDetailsURL(), run.GetExternalID())
	}
	if run.GetApp() == nil || run.GetApp().GetID() != app.ID {
		t.Errorf("check run app = %+v, want app id %d", run.GetApp(), app.ID)
	}
	if len(run.PullRequests) != 1 || run.PullRequests[0].GetNumber() != 1 {
		t.Errorf("check run pull_requests = %+v, want PR #1", run.PullRequests)
	}
	runID := run.GetID()
	mu.Lock()
	sawCreated := false
	for _, ev := range events {
		if ev.Type == "check_run" && ev.Action == "created" {
			sawCreated = true
		}
	}
	mu.Unlock()
	if !sawCreated {
		t.Errorf("check_run created event not emitted; events=%v", events)
	}

	updated, _, err := client.Checks.UpdateCheckRun(ctx, "acme", "r1", runID, github.UpdateCheckRunOptions{
		Name:       "merge-checkers",
		Status:     github.String("completed"),
		Conclusion: github.String("failure"),
		Output: &github.CheckRunOutput{
			Title:   github.String("Held"),
			Summary: github.String("1 finding"),
			Text:    github.String("details here"),
		},
	})
	if err != nil {
		t.Fatalf("UpdateCheckRun: %v", err)
	}
	if updated.GetStatus() != "completed" || updated.GetConclusion() != "failure" {
		t.Errorf("updated status=%q conclusion=%q, want completed/failure", updated.GetStatus(), updated.GetConclusion())
	}
	if updated.GetOutput() == nil || updated.GetOutput().GetTitle() != "Held" || updated.GetOutput().GetSummary() != "1 finding" || updated.GetOutput().GetText() != "details here" {
		t.Errorf("updated output = %+v", updated.GetOutput())
	}
	if updated.GetCompletedAt().IsZero() {
		t.Error("completed_at missing")
	}
	mu.Lock()
	sawCompleted := false
	for _, ev := range events {
		if ev.Type == "check_run" && ev.Action == "completed" {
			sawCompleted = true
		}
	}
	mu.Unlock()
	if !sawCompleted {
		t.Errorf("check_run completed event not emitted; events=%v", events)
	}

	// Validation failure paths: unknown commit and completed without conclusion.
	_, badResp, err := client.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: "0000000000000000000000000000000000000000", Status: github.String("queued"),
	})
	if err == nil || badResp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("unknown head_sha: err=%v status=%v, want 422", err, badResp)
	} else {
		var e *github.ErrorResponse
		if errors.As(err, &e) && !strings.Contains(e.Message, "No commit found for SHA") {
			t.Errorf("unknown head_sha message = %q", e.Message)
		}
	}
	_, badResp, err = client.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: featureSHA, Status: github.String("completed"),
	})
	if err == nil || badResp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("completed without conclusion: err=%v status=%v, want 422", err, badResp)
	}

	got, _, err := client.Checks.GetCheckRun(ctx, "acme", "r1", runID)
	if err != nil {
		t.Fatalf("GetCheckRun: %v", err)
	}
	if got.GetID() != runID || got.GetName() != "merge-checkers" || got.GetConclusion() != "failure" || got.GetOutput().GetSummary() != "1 finding" {
		t.Errorf("GetCheckRun returned %+v", got)
	}

	listed, _, err := client.Checks.ListCheckRunsForRef(ctx, "acme", "r1", featureSHA, &github.ListCheckRunsOptions{
		CheckName: github.String("merge-checkers"),
		Filter:    github.String("latest"),
		AppID:     github.Int64(app.ID),
	})
	if err != nil {
		t.Fatalf("ListCheckRunsForRef: %v", err)
	}
	if listed.GetTotal() != 1 || len(listed.CheckRuns) != 1 || listed.CheckRuns[0].GetID() != runID {
		t.Fatalf("latest list = total %d runs %d", listed.GetTotal(), len(listed.CheckRuns))
	}
	if len(listed.CheckRuns[0].PullRequests) != 1 || listed.CheckRuns[0].PullRequests[0].GetNumber() != 1 {
		t.Errorf("listed pull_requests = %+v", listed.CheckRuns[0].PullRequests)
	}
	wrongApp, _, err := client.Checks.ListCheckRunsForRef(ctx, "acme", "r1", featureSHA, &github.ListCheckRunsOptions{
		AppID:  github.Int64(app.ID + 100),
		Filter: github.String("all"),
	})
	if err != nil {
		t.Fatalf("ListCheckRunsForRef wrong app_id: %v", err)
	}
	if wrongApp.GetTotal() != 0 {
		t.Errorf("wrong app_id total = %d, want 0", wrongApp.GetTotal())
	}

	// A second run with the same name is the latest; filter=all sees both.
	second, _, err := client.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name:    "merge-checkers",
		HeadSHA: featureSHA,
		Status:  github.String("queued"),
	})
	if err != nil {
		t.Fatalf("Create second check run: %v", err)
	}
	latest, _, err := client.Checks.ListCheckRunsForRef(ctx, "acme", "r1", featureSHA, &github.ListCheckRunsOptions{
		Filter: github.String("latest"),
	})
	if err != nil {
		t.Fatalf("ListCheckRunsForRef latest: %v", err)
	}
	if latest.GetTotal() != 1 || latest.CheckRuns[0].GetID() != second.GetID() {
		t.Errorf("latest filter total=%d run=%d, want only second run %d", latest.GetTotal(), latest.CheckRuns[0].GetID(), second.GetID())
	}
	all, _, err := client.Checks.ListCheckRunsForRef(ctx, "acme", "r1", featureSHA, &github.ListCheckRunsOptions{
		Filter: github.String("all"),
	})
	if err != nil {
		t.Fatalf("ListCheckRunsForRef all: %v", err)
	}
	if all.GetTotal() != 2 {
		t.Errorf("filter=all total = %d, want 2", all.GetTotal())
	}
}

func TestS_12_3_WithoutChecksWriteIs403(t *testing.T) {
	env, app, instID, mainSHA, _ := setupCheckEnv(t)
	ctx := context.Background()

	readClient := checksTokenClient(t, env, app, instID, "read")
	_, resp, err := readClient.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: mainSHA, Status: github.String("queued"),
	})
	if err == nil {
		t.Fatal("checks:read token created check run, want 403")
	}
	var errResp *github.ErrorResponse
	if !errors.As(err, &errResp) || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("error = %v status=%v, want 403 ErrorResponse", err, resp)
	}
	if got := resp.Header.Get("X-Accepted-GitHub-Permissions"); !strings.Contains(got, "checks") || !strings.Contains(got, "write") {
		t.Errorf("X-Accepted-GitHub-Permissions = %q, want checks write", got)
	}

	userClient := env.Client(t, env.Token(t, "alice"))
	_, resp, err = userClient.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: mainSHA, Status: github.String("queued"),
	})
	if err == nil {
		t.Fatal("user token created check run, want 403")
	}
	var userErr *github.ErrorResponse
	if !errors.As(err, &userErr) {
		t.Fatalf("error = %v, want ErrorResponse", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("user create check status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(userErr.Message, "must authenticate via a GitHub App") {
		t.Errorf("user create check message = %q", userErr.Message)
	}

	writeClient := checksTokenClient(t, env, app, instID, "write")
	first, _, err := writeClient.Checks.CreateCheckRun(ctx, "acme", "r1", github.CreateCheckRunOptions{
		Name: "merge-checkers", HeadSHA: mainSHA, Status: github.String("queued"),
	})
	if err != nil {
		t.Fatalf("create first check run: %v", err)
	}
	app2 := env.NewApp(t, ghfaketest.DesignPermissions())
	inst2 := env.InstallApp(t, app2, "acme", nil, nil)
	otherClient := checksTokenClient(t, env, app2, inst2.ID, "write")
	_, resp, err = otherClient.Checks.UpdateCheckRun(ctx, "acme", "r1", first.GetID(), github.UpdateCheckRunOptions{
		Name: "merge-checkers", Status: github.String("completed"), Conclusion: github.String("success"),
	})
	if err == nil {
		t.Fatal("second App updated first App's check run, want 403")
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-app update status = %d, want 403", resp.StatusCode)
	}
}
