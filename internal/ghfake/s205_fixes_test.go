package ghfake_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func s205ActivityRawRepo(t *testing.T, env *ghfaketest.Env, token, repo, query string) ([]map[string]any, http.Header, int) {
	t.Helper()
	path := "/repos/acme/" + repo + "/activity"
	if query != "" {
		path += "?" + query
	}
	res := doAPI(t, env, "GET", path, token, nil, nil)
	if res.Status != http.StatusOK {
		return nil, res.Header, res.Status
	}
	var out []map[string]any
	if err := json.Unmarshal(res.Body, &out); err != nil {
		t.Fatalf("decode activity response: %v; body=%s", err, res.Body)
	}
	return out, res.Header, res.Status
}

func TestS205_RefusedPushRecordsNothing(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	aliceClient := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()

	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-refused-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	countActivities := func() int {
		return len(s205ListActivities(t, aliceClient, "acme", "r1"))
	}
	expectNoDeliveries := func(t *testing.T) {
		t.Helper()
		flush(t, env)
		if d := recv.Deliveries(); len(d) != 0 {
			t.Errorf("refused push emitted %d webhook deliveries: %+v", len(d), d)
		}
	}

	if n := countActivities(); n != 1 {
		t.Fatalf("baseline activities = %d, want 1", n)
	}

	// Git receive-pack refuses deleting the current/default branch and exits
	// 0; this must record no activity, emit no webhook, and leave a staged
	// actor override for the next real change.
	env.SetNextRefActor(t, "refused-bot[bot]", "Bot")
	del := env.DeleteBranch(t, "bob", "acme", "r1", "main")
	if del.Err == nil && !del.Rejected {
		t.Fatalf("delete main succeeded: %s", del.Output)
	}
	if !strings.Contains(del.Output, "refusing to delete the current branch") {
		t.Errorf("delete main output = %q, want refusal", del.Output)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/main"); got != mainSHA {
		t.Errorf("main after refused delete = %s, want %s", got, mainSHA)
	}
	if n := countActivities(); n != 1 {
		t.Errorf("activities after refused delete main = %d, want 1", n)
	}
	for _, it := range s205ListActivities(t, aliceClient, "acme", "r1") {
		if it.GetActivityType() == "branch_deletion" || it.GetRef() == "refs/heads/main" && it.GetActivityType() != "branch_creation" {
			t.Errorf("refused delete main recorded activity: %s %s", it.GetActivityType(), it.GetRef())
		}
	}
	expectNoDeliveries(t)

	// The staged override was not consumed by the refused push.
	createA := env.PushExisting(t, "alice", "acme", "r1", "main", "a", false)
	if createA.Err != nil || createA.Rejected {
		t.Fatalf("create a: err=%v rejected=%v output=%s", createA.Err, createA.Rejected, createA.Output)
	}
	acts := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(acts) != 2 || acts[0].GetRef() != "refs/heads/a" || acts[0].GetActivityType() != "branch_creation" {
		t.Fatalf("activities after create a = %+v", acts)
	}
	if act := acts[0].GetActor(); act == nil || act.GetLogin() != "refused-bot[bot]" || act.GetType() != "Bot" {
		t.Errorf("actor after refused push = %+v, want staged refused-bot[bot] Bot", act)
	}
	flush(t, env)
	recv.Reset()

	// A ref-name conflict: creating a/b while a exists is refused by git
	// while the other ref in the same push succeeds (ok).
	conflict := env.PushMany(t, "alice", "acme", "r1", "main", false, "HEAD:refs/heads/a/b", "HEAD:refs/heads/ok")
	if conflict.Err == nil && !conflict.Rejected {
		t.Fatalf("push creating a/b while a exists succeeded: %s", conflict.Output)
	}
	if !strings.Contains(conflict.Output, "failed to update ref") && !strings.Contains(conflict.Output, "cannot lock ref") {
		t.Errorf("ref conflict output = %q", conflict.Output)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/ok"); got != mainSHA {
		t.Errorf("ok branch = %s, want %s", got, mainSHA)
	}
	if _, _, err := aliceClient.Git.GetRef(ctx, "acme", "r1", "heads/a/b"); err == nil {
		t.Error("refs/heads/a/b exists despite conflict refusal")
	}
	acts = s205ListActivities(t, aliceClient, "acme", "r1")
	if len(acts) != 3 || acts[0].GetRef() != "refs/heads/ok" || acts[0].GetActivityType() != "branch_creation" {
		t.Fatalf("activities after conflicting push = %+v", acts)
	}
	for _, it := range acts {
		if it.GetRef() == "refs/heads/a/b" {
			t.Errorf("refused refs/heads/a/b recorded as activity: %s", it.GetActivityType())
		}
	}
	flush(t, env)
	pushes := s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("push deliveries after conflicting push = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("push signature did not verify")
	}
	body := s205DecodeDelivery(t, pushes[0])
	if body["ref"] != "refs/heads/ok" || body["before"] != strings.Repeat("0", 40) || body["after"] != mainSHA ||
		body["created"] != true || body["deleted"] != false {
		t.Errorf("conflicting push webhook = %+v, want only refs/heads/ok created", body)
	}
	recv.Reset()

	// Reverse conflict: creating x while x/y exists fails, ok2 succeeds.
	createXY := env.PushExisting(t, "alice", "acme", "r1", "main", "x/y", false)
	if createXY.Err != nil || createXY.Rejected {
		t.Fatalf("create x/y: err=%v rejected=%v output=%s", createXY.Err, createXY.Rejected, createXY.Output)
	}
	flush(t, env)
	recv.Reset()
	beforeCount := countActivities()
	reverse := env.PushMany(t, "alice", "acme", "r1", "main", false, "HEAD:refs/heads/x", "HEAD:refs/heads/ok2")
	if reverse.Err == nil && !reverse.Rejected {
		t.Fatalf("push creating x while x/y exists succeeded: %s", reverse.Output)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/ok2"); got != mainSHA {
		t.Errorf("ok2 branch = %s, want %s", got, mainSHA)
	}
	if got := bareRef(t, env, "acme", "r1", "refs/heads/x/y"); got != mainSHA {
		t.Errorf("x/y branch = %s, want %s", got, mainSHA)
	}
	if _, _, err := aliceClient.Git.GetRef(ctx, "acme", "r1", "heads/x"); err == nil {
		t.Error("refs/heads/x exists despite conflict refusal")
	}
	acts = s205ListActivities(t, aliceClient, "acme", "r1")
	if len(acts) != beforeCount+1 || acts[0].GetRef() != "refs/heads/ok2" {
		t.Fatalf("activities after reverse conflict = %d newest %s, want %d newest refs/heads/ok2",
			len(acts), acts[0].GetRef(), beforeCount+1)
	}
	flush(t, env)
	pushes = s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 || s205DecodeDelivery(t, pushes[0])["ref"] != "refs/heads/ok2" {
		t.Fatalf("push deliveries after reverse conflict = %d (%+v), want only refs/heads/ok2", len(pushes), pushes)
	}
}

func TestS205_MergeUpdatesSharedHeadPRsAndBases(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	alice, _ := env.User(t, "alice")
	bob, _ := env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	aliceClient := env.Client(t, env.Token(t, "alice"))
	bobClient := env.Client(t, env.Token(t, "bob"))
	ctx := context.Background()

	main0 := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	if r := env.PushExisting(t, "alice", "acme", "r1", "main", "dev", false); r.Err != nil || r.Rejected {
		t.Fatalf("create dev: err=%v rejected=%v output=%s", r.Err, r.Rejected, r.Output)
	}
	dev1 := env.Push(t, "alice", "acme", "r1", "dev", map[string]any{"dev.txt": "1\n"}, "dev commit")
	if r := env.PushExisting(t, "alice", "acme", "r1", "dev", "feat", false); r.Err != nil || r.Rejected {
		t.Fatalf("create feat: err=%v rejected=%v output=%s", r.Err, r.Rejected, r.Output)
	}
	env.Push(t, "alice", "acme", "r1", "feat", map[string]any{"feat.txt": "1\n"}, "feat commit")
	if r := env.PushExisting(t, "alice", "acme", "r1", "dev", "other", false); r.Err != nil || r.Rejected {
		t.Fatalf("create other: err=%v rejected=%v output=%s", r.Err, r.Rejected, r.Output)
	}
	env.Push(t, "alice", "acme", "r1", "other", map[string]any{"other.txt": "1\n"}, "other commit")
	prA := env.CreatePR(t, "alice", "acme", "r1", "dev to main", "", "dev", "main")
	prB := env.CreatePR(t, "alice", "acme", "r1", "feat to dev", "", "feat", "dev")
	prC := env.CreatePR(t, "alice", "acme", "r1", "other to dev", "", "other", "dev")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-shared-head-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	mergeRes, status, err := mergePR(bobClient, "acme", "r1", prB, nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("merge feat -> dev: status=%d err=%v", status, err)
	}
	mergeCommit := mergeRes.GetSHA()
	if mergeCommit == "" {
		t.Fatal("merge did not return a commit SHA")
	}

	gotA, _, err := aliceClient.PullRequests.Get(ctx, "acme", "r1", prA)
	if err != nil {
		t.Fatalf("get PR dev -> main: %v", err)
	}
	if gotA.GetHead().GetSHA() != mergeCommit {
		t.Errorf("dev -> main PR head.sha = %s, want %s after merge into dev", gotA.GetHead().GetSHA(), mergeCommit)
	}
	if gotA.GetBase().GetSHA() != main0 {
		t.Errorf("dev -> main PR base.sha = %s, want unchanged %s", gotA.GetBase().GetSHA(), main0)
	}
	gotC, _, err := aliceClient.PullRequests.Get(ctx, "acme", "r1", prC)
	if err != nil {
		t.Fatalf("get PR other -> dev: %v", err)
	}
	if gotC.GetBase().GetSHA() != mergeCommit {
		t.Errorf("other -> dev PR base.sha = %s, want %s after merge into dev", gotC.GetBase().GetSHA(), mergeCommit)
	}

	flush(t, env)
	pushes := s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("merge push deliveries = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("merge push signature did not verify")
	}
	pushBody := s205DecodeDelivery(t, pushes[0])
	if pushBody["ref"] != "refs/heads/dev" || pushBody["before"] != dev1 || pushBody["after"] != mergeCommit {
		t.Errorf("merge push payload = %+v, want dev %s..%s", pushBody, dev1, mergeCommit)
	}
	if sender, _ := pushBody["sender"].(map[string]any); sender["login"] != "bob" || int64(sender["id"].(float64)) != bob.ID {
		t.Errorf("merge push sender = %+v, want bob", pushBody["sender"])
	}

	var syncDeliveries []ghfaketest.ReceivedDelivery
	for _, d := range s205DeliveriesFor(recv, "pull_request") {
		body := s205DecodeDelivery(t, d)
		if body["action"] == "synchronize" {
			syncDeliveries = append(syncDeliveries, d)
		}
	}
	if len(syncDeliveries) != 1 {
		t.Fatalf("synchronize deliveries after merge = %d, want 1 (for dev -> main PR)", len(syncDeliveries))
	}
	if !recv.Verify(secret, syncDeliveries[0]) {
		t.Error("synchronize signature did not verify")
	}
	syncBody := s205DecodeDelivery(t, syncDeliveries[0])
	spr, _ := syncBody["pull_request"].(map[string]any)
	if int(spr["number"].(float64)) != prA {
		t.Errorf("synchronize PR number = %v, want %d", spr["number"], prA)
	}
	if head, _ := spr["head"].(map[string]any); head["sha"] != mergeCommit {
		t.Errorf("synchronize head.sha = %v, want %s", head["sha"], mergeCommit)
	}
	if sender, _ := syncBody["sender"].(map[string]any); sender["login"] != "bob" || int64(sender["id"].(float64)) != bob.ID || sender["type"] != "User" {
		t.Errorf("synchronize sender = %+v, want bob id=%d User", syncBody["sender"], bob.ID)
	}
	if alice.ID == 0 {
		t.Fatal("alice id missing")
	}

	// The stale-head 409 is gone: the dev -> main PR is mergeable.
	_, statusA, errA := mergePR(bobClient, "acme", "r1", prA, nil)
	if errA != nil || statusA != http.StatusOK {
		t.Fatalf("merge dev -> main after merge into dev: status=%d err=%v", statusA, errA)
	}
}

func TestS205_ForkPRHeadIgnoresBaseRepoBranchPush(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	bob, _ := env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.CreateRepo(t, "acme", "fork", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	aliceClient := env.Client(t, env.Token(t, "alice"))

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	baseFeature := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "1\n"}, "f1")
	env.Push(t, "alice", "acme", "fork", "feature", map[string]any{"f.txt": "fork\n"}, "fork f1")
	pr := env.CreatePR(t, "alice", "acme", "r1", "fork feature", "", "feature", "main")
	env.SetPullHeadRepo(t, "acme", "r1", pr, "acme", "fork")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-fork-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	bobFeature := env.Push(t, "bob", "acme", "r1", "feature", map[string]any{"f.txt": "2\n"}, "base repo edit")
	flush(t, env)
	got, _, err := aliceClient.PullRequests.Get(context.Background(), "acme", "r1", pr)
	if err != nil {
		t.Fatalf("get fork PR: %v", err)
	}
	if got.GetHead().GetSHA() != baseFeature {
		t.Errorf("fork PR head.sha after base repo push = %s, want %s", got.GetHead().GetSHA(), baseFeature)
	}
	if got.GetHead().GetRepo().GetFullName() != "acme/fork" {
		t.Errorf("fork PR head.repo = %s, want acme/fork", got.GetHead().GetRepo().GetFullName())
	}
	if prs := s205DeliveriesFor(recv, "pull_request"); len(prs) != 0 {
		t.Errorf("base repo push emitted %d pull_request events for fork PR, want 0", len(prs))
	}
	pushes := s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("base repo push deliveries = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("base repo push signature did not verify")
	}
	body := s205DecodeDelivery(t, pushes[0])
	if body["ref"] != "refs/heads/feature" || body["before"] != baseFeature || body["after"] != bobFeature {
		t.Errorf("base repo push payload = %+v", body)
	}
	if sender, _ := body["sender"].(map[string]any); sender["login"] != "bob" || int64(sender["id"].(float64)) != bob.ID {
		t.Errorf("base repo push sender = %+v, want bob", body["sender"])
	}
	acts := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(acts) == 0 || acts[0].GetRef() != "refs/heads/feature" || acts[0].GetAfter() != bobFeature {
		t.Errorf("newest activity after base repo push = %+v", acts)
	}
	recv.Reset()

	// The pull_request payload identifies the fork head repo.
	res := doAPI(t, env, "PATCH", fmt.Sprintf("/repos/acme/r1/pulls/%d", pr), env.Token(t, "alice"), nil, map[string]any{"state": "closed"})
	mustStatus(t, res, http.StatusOK)
	flush(t, env)
	var closed map[string]any
	for _, d := range s205DeliveriesFor(recv, "pull_request") {
		b := s205DecodeDelivery(t, d)
		if b["action"] == "closed" {
			closed = b
		}
	}
	if closed == nil {
		t.Fatal("no closed delivery for fork PR")
	}
	cpr, _ := closed["pull_request"].(map[string]any)
	head, _ := cpr["head"].(map[string]any)
	headRepo, _ := head["repo"].(map[string]any)
	if headRepo["full_name"] != "acme/fork" || head["label"] != "acme:feature" {
		t.Errorf("closed head = %+v repo=%+v, want acme/fork label acme:feature", head, headRepo)
	}
	base, _ := cpr["base"].(map[string]any)
	baseRepo, _ := base["repo"].(map[string]any)
	if baseRepo["full_name"] != "acme/r1" || base["label"] != "acme:main" {
		t.Errorf("closed base = %+v repo=%+v, want acme/r1 label acme:main", base, baseRepo)
	}
}

func TestS205_TagPushForcedFlag(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	main0 := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-tag-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	created := env.PushMany(t, "alice", "acme", "r1", "main", false, "HEAD:refs/tags/v1")
	if created.Err != nil || created.Rejected {
		t.Fatalf("create tag: err=%v rejected=%v output=%s", created.Err, created.Rejected, created.Output)
	}
	flush(t, env)
	pushes := s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("tag create push deliveries = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("tag create push signature did not verify")
	}
	body := s205DecodeDelivery(t, pushes[0])
	if body["ref"] != "refs/tags/v1" || body["before"] != strings.Repeat("0", 40) || body["after"] != main0 ||
		body["created"] != true || body["deleted"] != false || body["forced"] != false {
		t.Errorf("tag create payload = %+v, want created non-forced refs/tags/v1", body)
	}
	recv.Reset()

	main1 := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "second\n"}, "second")
	flush(t, env)
	recv.Reset()
	moved := env.PushMany(t, "alice", "acme", "r1", "main", true, "HEAD:refs/tags/v1")
	if moved.Err != nil || moved.Rejected {
		t.Fatalf("move tag: err=%v rejected=%v output=%s", moved.Err, moved.Rejected, moved.Output)
	}
	flush(t, env)
	pushes = s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("tag move push deliveries = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("tag move push signature did not verify")
	}
	body = s205DecodeDelivery(t, pushes[0])
	if body["ref"] != "refs/tags/v1" || body["before"] != main0 || body["after"] != main1 ||
		body["created"] != false || body["deleted"] != false || body["forced"] != true {
		t.Errorf("moved tag payload = %+v, want forced update refs/tags/v1 %s..%s", body, main0, main1)
	}
}

func TestS205_HeadBranchDeletionKeepsPRHeadSHA(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	aliceClient := env.Client(t, env.Token(t, "alice"))

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	featureSHA := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "1\n"}, "f1")
	pr := env.CreatePR(t, "alice", "acme", "r1", "feature", "", "feature", "main")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-delete-head-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	del := env.DeleteBranch(t, "alice", "acme", "r1", "feature")
	if del.Err != nil || del.Rejected {
		t.Fatalf("delete feature: err=%v rejected=%v output=%s", del.Err, del.Rejected, del.Output)
	}
	flush(t, env)
	got, _, err := aliceClient.PullRequests.Get(context.Background(), "acme", "r1", pr)
	if err != nil {
		t.Fatalf("get PR after head deletion: %v", err)
	}
	if got.GetHead().GetSHA() != featureSHA {
		t.Errorf("PR head.sha after deleting head branch = %s, want %s (not zeros)", got.GetHead().GetSHA(), featureSHA)
	}
	if prs := s205DeliveriesFor(recv, "pull_request"); len(prs) != 0 {
		t.Errorf("head branch deletion emitted %d pull_request events, want 0", len(prs))
	}
	pushes := s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("head deletion push deliveries = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("head deletion push signature did not verify")
	}
	body := s205DecodeDelivery(t, pushes[0])
	if body["ref"] != "refs/heads/feature" || body["before"] != featureSHA ||
		body["after"] != strings.Repeat("0", 40) || body["deleted"] != true {
		t.Errorf("head deletion push payload = %+v", body)
	}
	acts := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(acts) == 0 || acts[0].GetActivityType() != "branch_deletion" || acts[0].GetRef() != "refs/heads/feature" ||
		acts[0].GetAfter() != strings.Repeat("0", 40) {
		t.Errorf("newest activity after head deletion = %+v", acts)
	}
}

func TestS205_ActivityPagingDefaultsAndRetention(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.CreateRepo(t, "acme", "r2", true)
	token := env.Token(t, "alice")
	ts := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	ids, err := env.Fake.SeedActivityForTest("acme", "r1", 104, ts)
	if err != nil {
		t.Fatalf("seed r1 activity: %v", err)
	}

	defaultRaw, _, status := s205ActivityRawRepo(t, env, token, "r1", "")
	if status != http.StatusOK || len(defaultRaw) != 30 {
		t.Fatalf("default per_page returned status=%d items=%d, want 200/30", status, len(defaultRaw))
	}
	if int64(defaultRaw[0]["id"].(float64)) != ids[103] || int64(defaultRaw[29]["id"].(float64)) != ids[74] {
		t.Errorf("default page ids = %v..%v, want newest 30 ids %d..%d",
			defaultRaw[0]["id"], defaultRaw[29]["id"], ids[103], ids[74])
	}
	clamped, _, status := s205ActivityRawRepo(t, env, token, "r1", "per_page=101")
	if status != http.StatusOK || len(clamped) != 100 {
		t.Fatalf("per_page=101 returned status=%d items=%d, want 200/100", status, len(clamped))
	}
	if int64(clamped[0]["id"].(float64)) != ids[103] || int64(clamped[99]["id"].(float64)) != ids[4] {
		t.Errorf("clamped page ids = %v..%v, want %d..%d",
			clamped[0]["id"], clamped[99]["id"], ids[103], ids[4])
	}
	clampedAt, _, status := s205ActivityRawRepo(t, env, token, "r1", "per_page=500")
	if status != http.StatusOK || len(clampedAt) != 100 {
		t.Fatalf("per_page=500 returned status=%d items=%d, want 200/100", status, len(clampedAt))
	}

	// 5,000-entry retention: seed 5,005 and check the oldest five were dropped.
	seedIDs, err := env.Fake.SeedActivityForTest("acme", "r2", 5005, ts)
	if err != nil {
		t.Fatalf("seed r2 activity: %v", err)
	}
	asc, _, status := s205ActivityRawRepo(t, env, token, "r2", "direction=asc&per_page=1")
	if status != http.StatusOK || len(asc) != 1 {
		t.Fatalf("r2 oldest activity status=%d items=%d, want 200/1", status, len(asc))
	}
	if got := int64(asc[0]["id"].(float64)); got != seedIDs[5] {
		t.Errorf("oldest retained r2 activity id = %d, want %d (first 5 of 5005 dropped)", got, seedIDs[5])
	}
	desc, _, status := s205ActivityRawRepo(t, env, token, "r2", "per_page=1")
	if status != http.StatusOK || len(desc) != 1 {
		t.Fatalf("r2 newest activity status=%d items=%d, want 200/1", status, len(desc))
	}
	if got := int64(desc[0]["id"].(float64)); got != seedIDs[5004] {
		t.Errorf("newest retained r2 activity id = %d, want %d", got, seedIDs[5004])
	}
}

func TestS205_ActivityTimePeriodExcludesOldEntries(t *testing.T) {
	clock := newTestClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	env := startEnvAt(t, clock)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "old\n"}, "old")
	clock.Advance(48 * time.Hour)
	newSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "new\n"}, "new")

	day, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{TimePeriod: "day", PerPage: 100})
	if err != nil {
		t.Fatalf("time_period=day: %v", err)
	}
	if len(day) != 1 || day[0].GetAfter() != newSHA {
		t.Errorf("time_period=day = %d items (%v), want only newest %s", len(day), s205ActivityTypes(day), newSHA)
	}
	week, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{TimePeriod: "week", PerPage: 100})
	if err != nil {
		t.Fatalf("time_period=week: %v", err)
	}
	if len(week) != 2 {
		t.Errorf("time_period=week = %d items, want 2 (48h old still in week)", len(week))
	}
}

func TestS205_AppInstallationRefActor(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	aliceClient := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-app-actor-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	app := env.NewApp(t, map[string]string{"contents": "write"})
	inst := env.InstallApp(t, app, "acme", nil, nil)
	tok := env.InstallationToken(t, app, inst.ID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Contents: github.String("write")},
	})
	appClient := env.Client(t, tok.GetToken())
	if _, _, err := appClient.Git.CreateRef(ctx, "acme", "r1", github.CreateRef{Ref: "refs/heads/app-branch", SHA: mainSHA}); err != nil {
		t.Fatalf("app create ref: %v", err)
	}
	wantLogin := app.Slug + "[bot]"
	acts := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(acts) == 0 || acts[0].GetRef() != "refs/heads/app-branch" || acts[0].GetActivityType() != "branch_creation" {
		t.Fatalf("newest activity after app ref create = %+v", acts)
	}
	act := acts[0].GetActor()
	if act == nil || act.GetLogin() != wantLogin || act.GetType() != "Bot" || act.GetID() == 0 {
		t.Errorf("app ref activity actor = %+v, want %s Bot with id", act, wantLogin)
	}
	flush(t, env)
	pushes := s205DeliveriesFor(recv, "push")
	if len(pushes) != 1 {
		t.Fatalf("app ref push deliveries = %d, want 1", len(pushes))
	}
	if !recv.Verify(secret, pushes[0]) {
		t.Error("app ref push signature did not verify")
	}
	sender, _ := s205DecodeDelivery(t, pushes[0])["sender"].(map[string]any)
	if sender["login"] != wantLogin || sender["type"] != "Bot" {
		t.Errorf("app ref push sender = %+v, want %s Bot", sender, wantLogin)
	}
}
