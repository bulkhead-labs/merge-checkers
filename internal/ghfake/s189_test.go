package ghfake_test

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

type s189EventLog struct {
	mu     sync.Mutex
	events []ghfake.Event
}

func (l *s189EventLog) add(ev ghfake.Event) {
	l.mu.Lock()
	l.events = append(l.events, ev)
	l.mu.Unlock()
}

func (l *s189EventLog) snapshot() []ghfake.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]ghfake.Event(nil), l.events...)
}

func (l *s189EventLog) edited() []ghfake.Event {
	var out []ghfake.Event
	for _, ev := range l.snapshot() {
		if ev.Type == "pull_request" && ev.Action == "edited" {
			out = append(out, ev)
		}
	}
	return out
}

func watchS189Events(env *ghfaketest.Env) (*s189EventLog, func()) {
	log := &s189EventLog{}
	unsub := env.Fake.Subscribe(log.add)
	return log, unsub
}

func TestS189_PatchBaseBranchAndEditedWebhook(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{
		"README.md": "main\n",
		"base.txt":  "base\n",
	}, "main base")
	// dev starts at the same commit as main.
	pushDev := env.PushExisting(t, "alice", "acme", "r1", "main", "dev", false)
	if pushDev.Err != nil || pushDev.Rejected {
		t.Fatalf("create dev at main sha: err=%v rejected=%v", pushDev.Err, pushDev.Rejected)
	}
	// feature has two commits: the first one will later be included in dev so
	// the second retarget's file/commit diff proves the new base is used.
	f1SHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{
		"shared.txt": "shared\n",
	}, "feature shared")
	f2SHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{
		"README.md":   "feature\n",
		"feature.txt": "feature\n",
	}, "feature")

	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "dev",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	if pr.GetBase().GetRef() != "dev" || pr.GetBase().GetSHA() != mainSHA {
		t.Fatalf("initial PR base = %s@%s, want dev@%s", pr.GetBase().GetRef(), pr.GetBase().GetSHA(), mainSHA)
	}

	recv := ghfaketest.NewReceiver(t)
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"pull_request"}, recv.URL, "hook-secret")
	flush(t, env)
	recv.Reset()

	events, unsub := watchS189Events(env)
	defer unsub()

	// Retarget dev -> main as bob (not the PR author); both branches point at
	// the same commit, so only the base ref name changes.
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "bob"), nil, map[string]any{"base": "main"})
	mustStatus(t, res, http.StatusOK)
	var updated map[string]any
	if err := json.Unmarshal(res.Body, &updated); err != nil {
		t.Fatalf("decode PATCH response: %v", err)
	}
	base, _ := updated["base"].(map[string]any)
	if base["ref"] != "main" || base["sha"] != mainSHA {
		t.Errorf("PATCH response base = %+v, want main@%s", base, mainSHA)
	}

	got, _, err := client.PullRequests.Get(ctx, "acme", "r1", 1)
	if err != nil {
		t.Fatalf("get PR: %v", err)
	}
	if got.GetBase().GetRef() != "main" || got.GetBase().GetSHA() != mainSHA {
		t.Errorf("GET PR base = %s@%s, want main@%s", got.GetBase().GetRef(), got.GetBase().GetSHA(), mainSHA)
	}

	edited := events.edited()
	if len(edited) != 1 {
		t.Fatalf("pull_request edited events = %d (%+v), want 1", len(edited), edited)
	}
	payload := edited[0].Payload
	if payload["action"] != "edited" {
		t.Errorf("event payload action = %v, want edited", payload["action"])
	}
	prPayload, _ := payload["pull_request"].(map[string]any)
	basePayload, _ := prPayload["base"].(map[string]any)
	if basePayload["ref"] != "main" || basePayload["sha"] != mainSHA {
		t.Errorf("event pull_request.base = %+v, want main@%s", basePayload, mainSHA)
	}
	userPayload, _ := prPayload["user"].(map[string]any)
	if userPayload["login"] != "alice" {
		t.Errorf("event pull_request.user = %+v, want alice (PR author)", prPayload["user"])
	}
	changes, _ := payload["changes"].(map[string]any)
	baseChanges, _ := changes["base"].(map[string]any)
	refChanges, _ := baseChanges["ref"].(map[string]any)
	shaChanges, _ := baseChanges["sha"].(map[string]any)
	if refChanges["from"] != "dev" || shaChanges["from"] != mainSHA {
		t.Errorf("event changes.base = %+v, want from dev@%s", baseChanges, mainSHA)
	}
	sender, _ := payload["sender"].(map[string]any)
	if sender["login"] != "bob" {
		t.Errorf("event sender = %+v, want bob (actor, not PR author)", payload["sender"])
	}

	flush(t, env)
	recs := receivedByEvent(recv.Deliveries(), "pull_request")
	var editedDeliveries []ghfaketest.ReceivedDelivery
	var editedBody map[string]any
	for _, d := range recs {
		var candidate map[string]any
		if err := json.Unmarshal(d.Body, &candidate); err != nil {
			t.Fatalf("decode webhook body: %v", err)
		}
		if candidate["action"] == "edited" {
			editedDeliveries = append(editedDeliveries, d)
			editedBody = candidate
		}
	}
	if len(editedDeliveries) != 1 {
		t.Fatalf("pull_request edited webhook deliveries = %d (%+v), want 1", len(editedDeliveries), recs)
	}
	d := editedDeliveries[0]
	if !recv.Verify("hook-secret", d) {
		t.Error("edited delivery signature did not verify")
	}
	body := editedBody
	wpr, _ := body["pull_request"].(map[string]any)
	wbase, _ := wpr["base"].(map[string]any)
	if wbase["ref"] != "main" || wbase["sha"] != mainSHA {
		t.Errorf("webhook pull_request.base = %+v, want main@%s", wbase, mainSHA)
	}
	wsender, _ := body["sender"].(map[string]any)
	if wsender["login"] != "bob" {
		t.Errorf("webhook sender = %+v, want bob", body["sender"])
	}
	wchanges, _ := body["changes"].(map[string]any)
	wbaseChanges, _ := wchanges["base"].(map[string]any)
	wref, _ := wbaseChanges["ref"].(map[string]any)
	wsha, _ := wbaseChanges["sha"].(map[string]any)
	if wref["from"] != "dev" || wsha["from"] != mainSHA {
		t.Errorf("webhook changes.base = %+v, want from dev@%s", wbaseChanges, mainSHA)
	}

	// Move dev to include feature's first commit only; the prune to dev must
	// leave shared.txt out of the PR diff and leave one commit.
	if _, _, err := client.Git.UpdateRef(ctx, "acme", "r1", "heads/dev", github.UpdateRef{
		SHA: f1SHA, Force: github.Bool(false),
	}); err != nil {
		t.Fatalf("move dev to feature first commit: %v", err)
	}
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "dev"})
	mustStatus(t, res, http.StatusOK)
	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", 1)
	if err != nil {
		t.Fatalf("get PR after second retarget: %v", err)
	}
	if got.GetBase().GetRef() != "dev" || got.GetBase().GetSHA() != f1SHA {
		t.Errorf("GET PR base = %s@%s, want dev@%s", got.GetBase().GetRef(), got.GetBase().GetSHA(), f1SHA)
	}
	files, _, err := client.PullRequests.ListFiles(ctx, "acme", "r1", 1, &github.ListOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("list files: %v", err)
	}
	byName := map[string]*github.CommitFile{}
	for _, f := range files {
		byName[f.GetFilename()] = f
	}
	if f := byName["shared.txt"]; f != nil {
		t.Errorf("shared.txt file = %+v, want absent (already in new base)", f)
	}
	if f := byName["feature.txt"]; f == nil || f.GetStatus() != "added" {
		t.Errorf("feature.txt file = %+v, want added", f)
	}
	if f := byName["README.md"]; f == nil || f.GetStatus() != "modified" {
		t.Errorf("README.md file = %+v, want modified", f)
	}
	commits, _, err := client.PullRequests.ListCommits(ctx, "acme", "r1", 1, &github.ListOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("list commits: %v", err)
	}
	if len(commits) != 1 || commits[0].GetSHA() != f2SHA {
		t.Errorf("PR commits = %v, want only %s", commitSHAs(commits), f2SHA)
	}
}

func commitSHAs(commits []*github.RepositoryCommit) []string {
	out := make([]string, 0, len(commits))
	for _, c := range commits {
		out = append(out, c.GetSHA())
	}
	return out
}

func TestS189_BaseChangeValidationAndExistingEdits(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "main\n"}, "main")
	env.Push(t, "alice", "acme", "r1", "dev", map[string]any{"README.md": "dev\n"}, "dev")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n"}, "feature")
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	num := pr.GetNumber()
	events, unsub := watchS189Events(env)
	defer unsub()

	invalidBodies := []struct {
		name string
		body any
		want int
	}{
		{"empty_base", map[string]any{"base": ""}, http.StatusUnprocessableEntity},
		{"missing_base_branch", map[string]any{"base": "nope"}, http.StatusUnprocessableEntity},
		{"missing_base_branch_with_title", map[string]any{"base": "nope", "title": "should not apply"}, http.StatusUnprocessableEntity},
		{"invalid_base_name", map[string]any{"base": "bad..name"}, http.StatusUnprocessableEntity},
		{"wrong_base_type", map[string]any{"base": 42}, http.StatusUnprocessableEntity},
		{"null_base", map[string]any{"base": nil}, http.StatusUnprocessableEntity},
		{"unknown_field", map[string]any{"base": "dev", "bogus": true}, http.StatusUnprocessableEntity},
		{"unsupported_known_field", map[string]any{"maintainer_can_modify": true}, http.StatusNotImplemented},
	}
	for _, tc := range invalidBodies {
		t.Run(tc.name, func(t *testing.T) {
			before := len(events.snapshot())
			res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, tc.body)
			if res.Status != tc.want {
				t.Errorf("status = %d, want %d; body=%s", res.Status, tc.want, res.Body)
			}
			if after := events.snapshot(); len(after) != before {
				t.Errorf("rejected PATCH emitted events: %+v", after[before:])
			}
		})
	}
	got, _, err := client.PullRequests.Get(ctx, "acme", "r1", num)
	if err != nil {
		t.Fatalf("get PR: %v", err)
	}
	if got.GetBase().GetRef() != "main" {
		t.Errorf("base after rejected PATCHes = %q, want main", got.GetBase().GetRef())
	}
	if got.GetTitle() != "feature" {
		t.Errorf("title after rejected PATCHes = %q, want feature", got.GetTitle())
	}

	// Retargeting to a base that already has an open PR for the same head is
	// refused like creating a duplicate PR.
	if _, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("duplicate target"), Head: "feature", Base: "dev",
	}); err != nil {
		t.Fatalf("create second PR into dev: %v", err)
	}
	before := len(events.snapshot())
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "dev", "title": "duplicate title"})
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("duplicate head/base retarget status = %d, want 422; body=%s", res.Status, res.Body)
	}
	if after := events.snapshot(); len(after) != before {
		t.Errorf("rejected duplicate retarget emitted events: %+v", after[before:])
	}
	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", num)
	if err != nil {
		t.Fatalf("get PR after duplicate retarget: %v", err)
	}
	if got.GetTitle() != "feature" || got.GetBase().GetRef() != "main" {
		t.Errorf("rejected duplicate retarget changed PR: title %q base %q", got.GetTitle(), got.GetBase().GetRef())
	}

	// Existing title/body/state edit semantics remain intact.
	editBody := "new body"
	edited, _, err := client.PullRequests.Edit(ctx, "acme", "r1", num, &github.PullRequest{
		Title: github.String("new title"),
		Body:  &editBody,
	})
	if err != nil {
		t.Fatalf("edit title/body: %v", err)
	}
	if edited.GetTitle() != "new title" || edited.GetBody() != "new body" {
		t.Errorf("edited PR = title %q body %q", edited.GetTitle(), edited.GetBody())
	}
	closedState := "closed"
	if _, _, err := client.PullRequests.Edit(ctx, "acme", "r1", num, &github.PullRequest{State: &closedState}); err != nil {
		t.Fatalf("close PR: %v", err)
	}
	sawClosed := false
	for _, ev := range events.snapshot() {
		if ev.Type == "pull_request" && ev.Action == "closed" {
			sawClosed = true
		}
	}
	if !sawClosed {
		t.Error("closing PR did not emit pull_request closed")
	}
	// staging is a valid, non-duplicate target: only the closed guard refuses
	// retargeting PR 1 to it.
	pushStaging := env.PushExisting(t, "alice", "acme", "r1", "main", "staging", false)
	if pushStaging.Err != nil || pushStaging.Rejected {
		t.Fatalf("create staging branch: err=%v rejected=%v", pushStaging.Err, pushStaging.Rejected)
	}
	before = len(events.snapshot())
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "staging", "title": "closed title"})
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("retarget closed PR status = %d, want 422; body=%s", res.Status, res.Body)
	}
	if after := events.snapshot(); len(after) != before {
		t.Errorf("rejected closed-PR retarget emitted events: %+v", after[before:])
	}
	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", num)
	if err != nil {
		t.Fatalf("get closed PR: %v", err)
	}
	if got.GetBase().GetRef() != "main" || got.GetTitle() != "new title" {
		t.Errorf("rejected closed-PR retarget changed PR: base %q title %q", got.GetBase().GetRef(), got.GetTitle())
	}

	openState := "open"
	if _, _, err := client.PullRequests.Edit(ctx, "acme", "r1", num, &github.PullRequest{State: &openState}); err != nil {
		t.Fatalf("reopen PR: %v", err)
	}
	// Retargeting back to the same base is a no-op with no new edited event.
	before = len(events.snapshot())
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "main"})
	mustStatus(t, res, http.StatusOK)
	if after := events.snapshot(); len(after) != before {
		t.Errorf("same-base PATCH emitted events: %+v", after[before:])
	}
}

func TestS189_BaseChangeRejectsBasesCreateRefuses(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "main\n"}, "main")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n", "feature.txt": "feature\n"}, "feature")
	featureCopy := env.PushExisting(t, "alice", "acme", "r1", "feature", "featurecopy", false)
	if featureCopy.Err != nil || featureCopy.Rejected {
		t.Fatalf("create featurecopy at feature sha: err=%v rejected=%v", featureCopy.Err, featureCopy.Rejected)
	}
	orphan := env.PushNewRoot(t, "alice", "acme", "r1", "orphan", map[string]any{"orphan.txt": "orphan\n"}, "orphan")
	if orphan.Err != nil || orphan.Rejected {
		t.Fatalf("create unrelated orphan branch: err=%v rejected=%v", orphan.Err, orphan.Rejected)
	}

	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	events, unsub := watchS189Events(env)
	defer unsub()

	for _, base := range []string{"feature", "featurecopy", "orphan"} {
		t.Run(base, func(t *testing.T) {
			before := len(events.snapshot())
			res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{
				"base": base, "title": "should not apply",
			})
			if res.Status != http.StatusUnprocessableEntity {
				t.Errorf("PATCH base %q status = %d, want 422; body=%s", base, res.Status, res.Body)
			}
			if after := events.snapshot(); len(after) != before {
				t.Errorf("rejected PATCH base %q emitted events: %+v", base, after[before:])
			}
			got, _, err := client.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
			if err != nil {
				t.Fatalf("get PR: %v", err)
			}
			if got.GetBase().GetRef() != "main" || got.GetTitle() != "feature" {
				t.Errorf("rejected PATCH base %q changed PR: base %q title %q", base, got.GetBase().GetRef(), got.GetTitle())
			}
			if _, _, err := client.PullRequests.ListFiles(ctx, "acme", "r1", pr.GetNumber(), &github.ListOptions{PerPage: 100}); err != nil {
				t.Errorf("list files after rejected PATCH base %q: %v", base, err)
			}
			if _, _, err := client.PullRequests.ListCommits(ctx, "acme", "r1", pr.GetNumber(), &github.ListOptions{PerPage: 100}); err != nil {
				t.Errorf("list commits after rejected PATCH base %q: %v", base, err)
			}
		})
	}
}

func TestS189_SameBasePatchRefreshesStaleSHAWithoutEvent(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "main\n"}, "main")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"README.md": "feature\n", "feature.txt": "feature\n"}, "feature")

	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	events, unsub := watchS189Events(env)
	defer unsub()

	closedState := "closed"
	if _, _, err := client.PullRequests.Edit(ctx, "acme", "r1", pr.GetNumber(), &github.PullRequest{State: &closedState}); err != nil {
		t.Fatalf("close PR: %v", err)
	}
	// Push to main while the PR is closed: afterPush only refreshes open PRs,
	// so the stored base SHA goes stale.
	newMainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"main2.txt": "main2\n"}, "advance main")
	if newMainSHA == mainSHA {
		t.Fatal("push to main did not create a new commit")
	}
	got, _, err := client.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("get closed PR: %v", err)
	}
	if got.GetBase().GetRef() != "main" || got.GetBase().GetSHA() != mainSHA {
		t.Fatalf("closed PR base = %s@%s, want stale main@%s", got.GetBase().GetRef(), got.GetBase().GetSHA(), mainSHA)
	}
	openState := "open"
	if _, _, err := client.PullRequests.Edit(ctx, "acme", "r1", pr.GetNumber(), &github.PullRequest{State: &openState}); err != nil {
		t.Fatalf("reopen PR: %v", err)
	}

	before := len(events.snapshot())
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "main"})
	mustStatus(t, res, http.StatusOK)
	if after := events.snapshot(); len(after) != before {
		t.Errorf("same-base PATCH after reopen emitted events: %+v", after[before:])
	}
	if edited := events.edited(); len(edited) != 0 {
		t.Errorf("same-base PATCH emitted pull_request.edited: %+v", edited)
	}
	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("get reopened PR: %v", err)
	}
	if got.GetBase().GetRef() != "main" || got.GetBase().GetSHA() != newMainSHA {
		t.Errorf("reopened PR base after same-base PATCH = %s@%s, want main@%s", got.GetBase().GetRef(), got.GetBase().GetSHA(), newMainSHA)
	}
}

func TestS189_BaseChangeMergeUsesNewBase(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "main\n"}, "main")
	env.Push(t, "alice", "acme", "r1", "dev", map[string]any{"dev.txt": "dev\n"}, "dev")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"feature.txt": "feature\n"}, "feature")

	env.CreateRuleset(t, "alice", "acme", "r1", baseRuleset(
		"main-only", []string{"refs/heads/main"}, []*github.BypassActor{},
		requiredChecksRule([]*github.RuleStatusCheck{{Context: "merge-checkers"}}, false, nil),
	))

	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	pr, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	events, unsub := watchS189Events(env)
	defer unsub()
	// Without a passing check, main is protected and the merge is refused.
	if _, _, err := env.Merge(t, "alice", "acme", "r1", pr.GetNumber()); err == nil {
		t.Fatal("merge into protected main succeeded without check")
	}
	// Retarget to dev, which has no ruleset: the same PR now merges into dev.
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "dev"})
	mustStatus(t, res, http.StatusOK)
	mergeRes, _, err := env.Merge(t, "alice", "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("merge after retarget to dev: %v", err)
	}
	if mergeRes.GetSHA() == "" {
		t.Fatal("merge sha empty")
	}
	got, _, err := client.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("get merged PR: %v", err)
	}
	if !got.GetMerged() || got.GetBase().GetRef() != "dev" {
		t.Errorf("merged PR = merged %v base %q", got.GetMerged(), got.GetBase().GetRef())
	}
	if ref := bareRef(t, env, "acme", "r1", "refs/heads/main"); ref != mainSHA {
		t.Errorf("main moved to %s, want unchanged %s", ref, mainSHA)
	}
	if ref := bareRef(t, env, "acme", "r1", "refs/heads/dev"); ref != mergeRes.GetSHA() {
		t.Errorf("dev = %s, want merge commit %s", ref, mergeRes.GetSHA())
	}

	// A merged PR cannot be retargeted either; main is a valid non-duplicate
	// target for the merged PR's head.
	before := len(events.snapshot())
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "main", "title": "merged title"})
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("retarget merged PR status = %d, want 422; body=%s", res.Status, res.Body)
	}
	if after := events.snapshot(); len(after) != before {
		t.Errorf("rejected merged-PR retarget emitted events: %+v", after[before:])
	}
	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("get merged PR after rejected retarget: %v", err)
	}
	if !got.GetMerged() || got.GetBase().GetRef() != "dev" || got.GetTitle() != "feature" {
		t.Errorf("rejected merged-PR retarget changed PR: merged %v base %q title %q", got.GetMerged(), got.GetBase().GetRef(), got.GetTitle())
	}
}
