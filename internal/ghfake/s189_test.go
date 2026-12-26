package ghfake_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func TestS189_PatchBaseBranchAndEditedWebhook(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{
		"README.md": "main\n",
		"base.txt":  "base\n",
	}, "main base")
	// dev starts at the same commit as main.
	pushDev := env.PushExisting(t, "alice", "acme", "r1", "main", "dev", false)
	if pushDev.Err != nil || pushDev.Rejected {
		t.Fatalf("create dev at main sha: err=%v rejected=%v", pushDev.Err, pushDev.Rejected)
	}
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{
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

	var mu sync.Mutex
	var events []ghfake.Event
	unsub := env.Fake.Subscribe(func(ev ghfake.Event) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	defer unsub()

	// Retarget dev -> main; both branches point at the same commit, so only the
	// base ref name changes.
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "main"})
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

	mu.Lock()
	var edited []ghfake.Event
	for _, ev := range events {
		if ev.Type == "pull_request" && ev.Action == "edited" {
			edited = append(edited, ev)
		}
	}
	events = nil
	mu.Unlock()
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
	changes, _ := payload["changes"].(map[string]any)
	baseChanges, _ := changes["base"].(map[string]any)
	refChanges, _ := baseChanges["ref"].(map[string]any)
	shaChanges, _ := baseChanges["sha"].(map[string]any)
	if refChanges["from"] != "dev" || shaChanges["from"] != mainSHA {
		t.Errorf("event changes.base = %+v, want from dev@%s", baseChanges, mainSHA)
	}
	sender, _ := payload["sender"].(map[string]any)
	if sender["login"] != "alice" {
		t.Errorf("event sender = %+v, want alice", payload["sender"])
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
	wchanges, _ := body["changes"].(map[string]any)
	wbaseChanges, _ := wchanges["base"].(map[string]any)
	wref, _ := wbaseChanges["ref"].(map[string]any)
	wsha, _ := wbaseChanges["sha"].(map[string]any)
	if wref["from"] != "dev" || wsha["from"] != mainSHA {
		t.Errorf("webhook changes.base = %+v, want from dev@%s", wbaseChanges, mainSHA)
	}

	// Moving dev ahead of main and reading the PR after retargeting shows the
	// new base ref and sha, and files are computed against the new base.
	devSHA := env.Push(t, "alice", "acme", "r1", "dev", map[string]any{
		"dev.txt": "dev only\n",
	}, "advance dev")
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "dev"})
	mustStatus(t, res, http.StatusOK)
	got, _, err = client.PullRequests.Get(ctx, "acme", "r1", 1)
	if err != nil {
		t.Fatalf("get PR after second retarget: %v", err)
	}
	if got.GetBase().GetRef() != "dev" || got.GetBase().GetSHA() != devSHA {
		t.Errorf("GET PR base = %s@%s, want dev@%s", got.GetBase().GetRef(), got.GetBase().GetSHA(), devSHA)
	}
	files, _, err := client.PullRequests.ListFiles(ctx, "acme", "r1", 1, &github.ListOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("list files: %v", err)
	}
	byName := map[string]*github.CommitFile{}
	for _, f := range files {
		byName[f.GetFilename()] = f
	}
	if f := byName["dev.txt"]; f != nil {
		t.Errorf("dev.txt file = %+v, want absent (base-only change)", f)
	}
	if f := byName["feature.txt"]; f == nil || f.GetStatus() != "added" {
		t.Errorf("feature.txt file = %+v, want added", f)
	}
	if f := byName["README.md"]; f == nil || f.GetStatus() != "modified" {
		t.Errorf("README.md file = %+v, want modified", f)
	}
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

	invalidBodies := []struct {
		name string
		body any
		want int
	}{
		{"empty_base", map[string]any{"base": ""}, http.StatusUnprocessableEntity},
		{"missing_base_branch", map[string]any{"base": "nope"}, http.StatusUnprocessableEntity},
		{"invalid_base_name", map[string]any{"base": "bad..name"}, http.StatusUnprocessableEntity},
		{"wrong_base_type", map[string]any{"base": 42}, http.StatusUnprocessableEntity},
		{"null_base", map[string]any{"base": nil}, http.StatusUnprocessableEntity},
		{"unknown_field", map[string]any{"base": "dev", "bogus": true}, http.StatusUnprocessableEntity},
		{"unsupported_known_field", map[string]any{"maintainer_can_modify": true}, http.StatusNotImplemented},
	}
	for _, tc := range invalidBodies {
		t.Run(tc.name, func(t *testing.T) {
			res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, tc.body)
			if res.Status != tc.want {
				t.Errorf("status = %d, want %d; body=%s", res.Status, tc.want, res.Body)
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

	// Retargeting to a base that already has an open PR for the same head is
	// refused like creating a duplicate PR.
	if _, _, err := client.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("duplicate target"), Head: "feature", Base: "dev",
	}); err != nil {
		t.Fatalf("create second PR into dev: %v", err)
	}
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "dev"})
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("duplicate head/base retarget status = %d, want 422; body=%s", res.Status, res.Body)
	}

	// Existing title/body/state edit semantics remain intact.
	var events []ghfake.Event
	var mu sync.Mutex
	env.Fake.Subscribe(func(ev ghfake.Event) {
		if ev.Type == "pull_request" {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
	})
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
	mu.Lock()
	sawClosed := false
	for _, ev := range events {
		if ev.Action == "closed" {
			sawClosed = true
		}
	}
	mu.Unlock()
	if !sawClosed {
		t.Error("closing PR did not emit pull_request closed")
	}
	// A closed PR cannot be retargeted.
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "dev"})
	if res.Status != http.StatusUnprocessableEntity {
		t.Errorf("retarget closed PR status = %d, want 422; body=%s", res.Status, res.Body)
	}
	openState := "open"
	if _, _, err := client.PullRequests.Edit(ctx, "acme", "r1", num, &github.PullRequest{State: &openState}); err != nil {
		t.Fatalf("reopen PR: %v", err)
	}
	// Retargeting back to the same base is a no-op with no new edited event.
	before := len(func() []ghfake.Event {
		mu.Lock()
		defer mu.Unlock()
		return append([]ghfake.Event(nil), events...)
	}())
	res = doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "alice"), nil, map[string]any{"base": "main"})
	mustStatus(t, res, http.StatusOK)
	mu.Lock()
	after := append([]ghfake.Event(nil), events...)
	mu.Unlock()
	if len(after) != before {
		t.Errorf("same-base PATCH emitted events: %+v", after[before:])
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
}

var _ = strings.TrimSpace
