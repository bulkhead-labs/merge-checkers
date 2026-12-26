package ghfake_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/google/go-github/v93/github"
)

func s205FindLink(h http.Header, rel string) string {
	for _, part := range strings.Split(h.Get("Link"), ",") {
		segs := strings.Split(strings.TrimSpace(part), ";")
		if len(segs) < 2 {
			continue
		}
		target := strings.Trim(strings.TrimSpace(segs[0]), "<>")
		for _, p := range segs[1:] {
			if strings.TrimSpace(p) == `rel="`+rel+`"` {
				return target
			}
		}
	}
	return ""
}

func s205DecodeDelivery(t *testing.T, d ghfaketest.ReceivedDelivery) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(d.Body, &body); err != nil {
		t.Fatalf("decode %s webhook body: %v", d.Event, err)
	}
	return body
}

func s205DeliveriesFor(recv *ghfaketest.Receiver, event string) []ghfaketest.ReceivedDelivery {
	return receivedByEvent(recv.Deliveries(), event)
}

func s205ActivityRaw(t *testing.T, env *ghfaketest.Env, token, query string) ([]map[string]any, http.Header, int) {
	t.Helper()
	path := "/repos/acme/r1/activity"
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

func s205ListActivities(t *testing.T, client *github.Client, owner, repo string) []*github.RepositoryActivity {
	t.Helper()
	items, _, err := client.Repositories.ListRepositoryActivities(context.Background(), owner, repo, &github.ListRepositoryActivityOptions{PerPage: 100})
	if err != nil {
		t.Fatalf("ListRepositoryActivities: %v", err)
	}
	return items
}

func s205ActivityTypes(items []*github.RepositoryActivity) []string {
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.GetActivityType())
	}
	return out
}

func TestS205_ActivityAPIRecordsAndMatchesPushWebhooks(t *testing.T) {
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

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-hook-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	zeros := strings.Repeat("0", 40)
	mainSHA := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	main2 := env.Push(t, "bob", "acme", "r1", "main", map[string]any{"README.md": "bob\n"}, "bob edit")
	feat1 := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"feature.txt": "1\n"}, "feature 1")
	rewrite := env.PushNewRoot(t, "bob", "acme", "r1", "rewrite", map[string]any{"feature.txt": "forced\n"}, "rewritten")
	if rewrite.Err != nil || rewrite.Rejected {
		t.Fatalf("rewrite push failed: %v %s", rewrite.Err, rewrite.Output)
	}
	forcedSHA := rewrite.SHA
	forced := env.PushExisting(t, "bob", "acme", "r1", "rewrite", "feature", true)
	if forced.Err != nil || forced.Rejected {
		t.Fatalf("force push failed: %v %s", forced.Err, forced.Output)
	}
	deleted := env.DeleteBranch(t, "alice", "acme", "r1", "feature")
	if deleted.Err != nil || deleted.Rejected {
		t.Fatalf("branch delete failed: %v %s", deleted.Err, deleted.Output)
	}
	if _, _, err := bobClient.Git.CreateRef(ctx, "acme", "r1", github.CreateRef{Ref: "refs/heads/api-branch", SHA: main2}); err != nil {
		t.Fatalf("REST create ref: %v", err)
	}
	if _, _, err := bobClient.Git.UpdateRef(ctx, "acme", "r1", "heads/api-branch", github.UpdateRef{SHA: feat1, Force: github.Bool(false)}); err != nil {
		t.Fatalf("REST update ref: %v", err)
	}
	if _, _, err := bobClient.Git.UpdateRef(ctx, "acme", "r1", "heads/api-branch", github.UpdateRef{SHA: forcedSHA, Force: github.Bool(true)}); err != nil {
		t.Fatalf("REST force update ref: %v", err)
	}
	if _, err := bobClient.Git.DeleteRef(ctx, "acme", "r1", "heads/api-branch"); err != nil {
		t.Fatalf("REST delete ref: %v", err)
	}
	mergeFeat := env.Push(t, "alice", "acme", "r1", "merge-feat", map[string]any{"m.txt": "m\n"}, "merge feat")
	pr, _, err := aliceClient.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("merge me"), Head: "merge-feat", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	mergeRes, mergeStatus, err := mergePR(bobClient, "acme", "r1", pr.GetNumber(), nil)
	if err != nil || mergeStatus != http.StatusOK {
		t.Fatalf("merge PR: status=%d err=%v", mergeStatus, err)
	}
	mergeCommit := mergeRes.GetSHA()

	type wantActivity struct {
		typ    string
		ref    string
		before string
		after  string
		actor  *ghfake.User
	}
	want := []wantActivity{
		{"branch_creation", "refs/heads/main", zeros, mainSHA, alice},
		{"push", "refs/heads/main", mainSHA, main2, bob},
		{"branch_creation", "refs/heads/feature", zeros, feat1, alice},
		{"branch_creation", "refs/heads/rewrite", zeros, forcedSHA, bob},
		{"force_push", "refs/heads/feature", feat1, forcedSHA, bob},
		{"branch_deletion", "refs/heads/feature", forcedSHA, zeros, alice},
		{"branch_creation", "refs/heads/api-branch", zeros, main2, bob},
		{"push", "refs/heads/api-branch", main2, feat1, bob},
		{"force_push", "refs/heads/api-branch", feat1, forcedSHA, bob},
		{"branch_deletion", "refs/heads/api-branch", forcedSHA, zeros, bob},
		{"branch_creation", "refs/heads/merge-feat", zeros, mergeFeat, alice},
		{"pr_merge", "refs/heads/main", main2, mergeCommit, bob},
	}
	items := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(items) != len(want) {
		t.Fatalf("activities = %d (%v), want %d", len(items), s205ActivityTypes(items), len(want))
	}
	// Newest first: compare against the reversed chronological list.
	for i, it := range items {
		w := want[len(want)-1-i]
		if it.GetActivityType() != w.typ || it.GetRef() != w.ref || it.GetBefore() != w.before || it.GetAfter() != w.after {
			t.Errorf("activity[%d] = %s %s %s..%s, want %s %s %s..%s", i,
				it.GetActivityType(), it.GetRef(), it.GetBefore(), it.GetAfter(), w.typ, w.ref, w.before, w.after)
		}
		if it.GetID() == 0 || it.GetNodeID() == "" || it.GetTimestamp().IsZero() {
			t.Errorf("activity[%d] missing id/node_id/timestamp: %+v", i, it)
		}
		if it.GetActor() == nil || it.GetActor().GetLogin() != w.actor.Login || it.GetActor().GetID() != w.actor.ID || it.GetActor().GetType() != "User" {
			t.Errorf("activity[%d] actor = %+v, want %s id=%d type=User", i, it.GetActor(), w.actor.Login, w.actor.ID)
		}
		if i > 0 && items[i].GetID() >= items[i-1].GetID() {
			t.Errorf("activities not newest-first: ids %d then %d", items[i-1].GetID(), items[i].GetID())
		}
	}

	// Raw shape: actor is a simple-user object with id/login/type; timestamps
	// are RFC3339 Z strings.
	raw, _, _ := s205ActivityRaw(t, env, env.Token(t, "alice"), "per_page=1")
	if len(raw) != 1 {
		t.Fatalf("raw activity per_page=1 = %d items", len(raw))
	}
	actor, ok := raw[0]["actor"].(map[string]any)
	if !ok || actor["login"] != "bob" || actor["type"] != "User" {
		t.Errorf("raw actor = %+v, want bob/User", raw[0]["actor"])
	}
	if raw[0]["after"] != mergeCommit || raw[0]["ref"] != "refs/heads/main" {
		t.Errorf("raw newest activity = %+v, want merge commit on main", raw[0])
	}

	// Every ref change also produced a signed push webhook whose SHAs match
	// the activity record.
	flush(t, env)
	pushRecs := s205DeliveriesFor(recv, "push")
	if len(pushRecs) != len(want) {
		t.Fatalf("push deliveries = %d, want %d", len(pushRecs), len(want))
	}
	for _, d := range pushRecs {
		if !recv.Verify(secret, d) {
			t.Fatalf("push delivery signature did not verify: %s", d.Body)
		}
	}
	for _, w := range want {
		var matched map[string]any
		for _, d := range pushRecs {
			body := s205DecodeDelivery(t, d)
			if body["ref"] == w.ref && body["before"] == w.before && body["after"] == w.after {
				matched = body
				break
			}
		}
		if matched == nil {
			t.Errorf("no push webhook for %s %s..%s", w.ref, w.before, w.after)
			continue
		}
		sender, _ := matched["sender"].(map[string]any)
		if sender["login"] != w.actor.Login || int64(sender["id"].(float64)) != w.actor.ID || sender["type"] != "User" {
			t.Errorf("push sender for %s %s..%s = %+v, want %s id=%d", w.ref, w.before, w.after, matched["sender"], w.actor.Login, w.actor.ID)
		}
		pusher, _ := matched["pusher"].(map[string]any)
		if pusher["name"] != w.actor.Login || pusher["email"] != w.actor.Login+"@ghfake.local" {
			t.Errorf("push pusher for %s %s..%s = %+v, want %s", w.ref, w.before, w.after, matched["pusher"], w.actor.Login)
		}
		if matched["created"] != (w.typ == "branch_creation") || matched["deleted"] != (w.typ == "branch_deletion") || matched["forced"] != (w.typ == "force_push") {
			t.Errorf("push flags for %s (%s) = created:%v deleted:%v forced:%v", w.ref, w.typ, matched["created"], matched["deleted"], matched["forced"])
		}
	}

	// The merge emitted pull_request.closed with the merger as sender.
	var closed map[string]any
	for _, d := range s205DeliveriesFor(recv, "pull_request") {
		body := s205DecodeDelivery(t, d)
		if body["action"] == "closed" {
			closed = body
		}
	}
	if closed == nil {
		t.Fatal("no pull_request.closed delivery after merge")
	}
	csender, _ := closed["sender"].(map[string]any)
	if csender["login"] != "bob" || int64(csender["id"].(float64)) != bob.ID {
		t.Errorf("merge closed sender = %+v, want bob id=%d", closed["sender"], bob.ID)
	}

	// Activity survives a reopen from the same state directory.
	env.Server.Close()
	if err := env.Fake.Close(); err != nil {
		t.Fatalf("close fake: %v", err)
	}
	env2 := ghfaketest.StartWithConfig(t, ghfake.Config{StateDir: env.Dir})
	env2.UseToken("alice", env.Token(t, "alice"))
	items2 := s205ListActivities(t, env2.Client(t, env.Token(t, "alice")), "acme", "r1")
	if len(items2) != len(want) {
		t.Fatalf("activities after reopen = %d, want %d", len(items2), len(want))
	}
	if items2[0].GetAfter() != mergeCommit || items2[len(items2)-1].GetAfter() != mainSHA {
		t.Errorf("reopened activity order changed: first=%s last=%s", items2[0].GetAfter(), items2[len(items2)-1].GetAfter())
	}
}

func TestS205_ActivityAPIFiltersAndCursorPaging(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	client := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "1\n"}, "f1")
	for i, login := range []string{"bob", "alice", "bob", "alice", "bob"} {
		env.Push(t, login, "acme", "r1", "feature", map[string]any{"f.txt": strconv.Itoa(i+2) + "\n"}, "f")
	}
	all := s205ListActivities(t, client, "acme", "r1")
	if len(all) != 7 {
		t.Fatalf("activities = %d (%v), want 7", len(all), s205ActivityTypes(all))
	}

	// Default direction is desc (newest first); asc reverses it.
	asc, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{Direction: "asc", PerPage: 100})
	if err != nil {
		t.Fatalf("asc activities: %v", err)
	}
	if len(asc) != 7 || asc[0].GetID() >= asc[6].GetID() || asc[0].GetAfter() != all[6].GetAfter() || asc[6].GetAfter() != all[0].GetAfter() {
		t.Errorf("asc order wrong: first=%s last=%s", asc[0].GetAfter(), asc[6].GetAfter())
	}

	byRef, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{Ref: "feature", PerPage: 100})
	if err != nil || len(byRef) != 6 {
		t.Fatalf("ref=feature = %d items err=%v, want 6", len(byRef), err)
	}
	byFullRef, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{Ref: "refs/heads/feature", PerPage: 100})
	if err != nil || len(byFullRef) != 6 {
		t.Fatalf("ref=refs/heads/feature = %d items err=%v, want 6", len(byFullRef), err)
	}
	for _, it := range byRef {
		if it.GetRef() != "refs/heads/feature" {
			t.Errorf("ref filter returned %s", it.GetRef())
		}
	}

	byActor, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{Actor: "bob", PerPage: 100})
	if err != nil || len(byActor) != 3 {
		t.Fatalf("actor=bob = %d items err=%v, want 3", len(byActor), err)
	}
	for _, it := range byActor {
		if it.GetActor() == nil || it.GetActor().GetLogin() != "bob" {
			t.Errorf("actor filter returned actor %+v", it.GetActor())
		}
	}

	pushes, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{ActivityType: "push", PerPage: 100})
	if err != nil || len(pushes) != 5 {
		t.Fatalf("activity_type=push = %d items err=%v, want 5", len(pushes), err)
	}
	creations, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{ActivityType: "branch_creation", PerPage: 100})
	if err != nil || len(creations) != 2 {
		t.Fatalf("activity_type=branch_creation = %d items err=%v, want 2", len(creations), err)
	}
	queue, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{ActivityType: "merge_queue_merge", PerPage: 100})
	if err != nil || len(queue) != 0 {
		t.Fatalf("activity_type=merge_queue_merge = %d items err=%v, want 0", len(queue), err)
	}
	today, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{TimePeriod: "day", PerPage: 100})
	if err != nil || len(today) != 7 {
		t.Fatalf("time_period=day = %d items err=%v, want 7", len(today), err)
	}
	empty, _, err := client.Repositories.ListRepositoryActivities(ctx, "acme", "r1", &github.ListRepositoryActivityOptions{Ref: "no-such-branch", PerPage: 100})
	if err != nil || len(empty) != 0 {
		t.Fatalf("unknown branch = %d items err=%v, want 0 (200 [])", len(empty), err)
	}

	// Invalid query parameters are 422.
	for _, q := range []string{
		"per_page=0", "per_page=abc", "page=1", "direction=up", "activity_type=merge",
		"time_period=century", "ref=refs/heads/..bad", "before=not-a-cursor",
		"after=not-a-cursor", "before=not-a-cursor&after=not-a-cursor",
	} {
		_, _, status := s205ActivityRaw(t, env, env.Token(t, "alice"), q)
		if status != http.StatusUnprocessableEntity {
			t.Errorf("query %q status = %d, want 422", q, status)
		}
	}

	// per_page is clamped to 100, not refused.
	clamped, _, status := s205ActivityRaw(t, env, env.Token(t, "alice"), "per_page=101")
	if status != http.StatusOK || len(clamped) != 7 {
		t.Errorf("per_page=101 status=%d items=%d, want 200/7", status, len(clamped))
	}

	// Walk every page through the Link header cursor (never page numbers) in
	// ascending order and compare with the unpaginated list.
	next := ""
	seen := map[int64]bool{}
	var walked []int64
	for step := 0; step < 20; step++ {
		query := "per_page=2&direction=asc"
		if next != "" {
			query = next
		}
		raw, hdr, status := s205ActivityRaw(t, env, env.Token(t, "alice"), query)
		if status != http.StatusOK {
			t.Fatalf("page step %d status=%d", step, status)
		}
		for _, it := range raw {
			id := int64(it["id"].(float64))
			if seen[id] {
				t.Fatalf("cursor paging returned duplicate id %d", id)
			}
			seen[id] = true
			walked = append(walked, id)
		}
		if step == 0 {
			if strings.Contains(hdr.Get("Link"), "?page=") || strings.Contains(hdr.Get("Link"), "&page=") {
				t.Errorf("Link header uses page numbers: %s", hdr.Get("Link"))
			}
			if l := s205FindLink(hdr, "next"); l == "" || !strings.Contains(l, "after=") || !strings.Contains(l, "per_page=2") {
				t.Fatalf("first page Link missing after cursor: %s", hdr.Get("Link"))
			} else {
				next = l[strings.Index(l, "?")+1:]
			}
		} else if l := s205FindLink(hdr, "next"); l != "" {
			next = l[strings.Index(l, "?")+1:]
		} else {
			next = ""
		}
		if next == "" {
			break
		}
	}
	if len(walked) != 7 {
		t.Fatalf("cursor walk collected %d ids (%v), want 7", len(walked), walked)
	}
	for i, id := range walked {
		if id != asc[i].GetID() {
			t.Errorf("cursor walk[%d] = id %d, want %d", i, id, asc[i].GetID())
		}
	}

	// Newest-first (desc, the default) paging with after cursors.
	next = ""
	seen = map[int64]bool{}
	walked = nil
	for step := 0; step < 20; step++ {
		query := "per_page=2"
		if next != "" {
			query = next
		}
		raw, hdr, status := s205ActivityRaw(t, env, env.Token(t, "alice"), query)
		if status != http.StatusOK {
			t.Fatalf("desc page step %d status=%d", step, status)
		}
		for _, it := range raw {
			id := int64(it["id"].(float64))
			if seen[id] {
				t.Fatalf("desc cursor paging returned duplicate id %d", id)
			}
			seen[id] = true
			walked = append(walked, id)
		}
		if step == 0 {
			if l := s205FindLink(hdr, "next"); l == "" || !strings.Contains(l, "after=") || !strings.Contains(l, "per_page=2") {
				t.Fatalf("desc first page Link missing after cursor: %s", hdr.Get("Link"))
			} else {
				next = l[strings.Index(l, "?")+1:]
			}
		} else if l := s205FindLink(hdr, "next"); l != "" {
			next = l[strings.Index(l, "?")+1:]
		} else {
			next = ""
		}
		if next == "" {
			break
		}
	}
	if len(walked) != 7 {
		t.Fatalf("desc cursor walk collected %d ids (%v), want 7", len(walked), walked)
	}
	for i, id := range walked {
		if id != all[i].GetID() {
			t.Errorf("desc cursor walk[%d] = id %d, want %d", i, id, all[i].GetID())
		}
	}

	// A middle page carries a prev cursor back to the previous page.
	raw1, hdr1, _ := s205ActivityRaw(t, env, env.Token(t, "alice"), "per_page=2&direction=asc")
	_ = raw1
	nextLink := s205FindLink(hdr1, "next")
	res2 := doHTTP(t, "GET", nextLink, map[string]string{"Authorization": "Bearer " + env.Token(t, "alice")}, nil)
	if res2.Status != http.StatusOK {
		t.Fatalf("page 2 status = %d body=%s", res2.Status, res2.Body)
	}
	prevLink := s205FindLink(res2.Header, "prev")
	if prevLink == "" {
		t.Fatalf("page 2 missing prev link: %s", res2.Header.Get("Link"))
	}
	resPrev := doHTTP(t, "GET", prevLink, map[string]string{"Authorization": "Bearer " + env.Token(t, "alice")}, nil)
	if resPrev.Status != http.StatusOK {
		t.Fatalf("prev page status = %d", resPrev.Status)
	}
	var prevItems []map[string]any
	if err := json.Unmarshal(resPrev.Body, &prevItems); err != nil {
		t.Fatalf("decode prev page: %v", err)
	}
	if len(prevItems) != 2 || prevItems[0]["id"] != raw1[0]["id"] || prevItems[1]["id"] != raw1[1]["id"] {
		t.Errorf("prev page items = %+v, want page 1 (%+v)", prevItems, raw1)
	}
}

func TestS205_WebhookSenderFidelity(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	alice, _ := env.User(t, "alice")
	bob, _ := env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	aliceClient := env.Client(t, env.Token(t, "alice"))
	ctx := context.Background()

	env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	baseFeature := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "1\n"}, "f1")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-sender-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request", "pull_request_review"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	// alice opens the PR (sender is the PR author here).
	pr, _, err := aliceClient.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	flush(t, env)
	opened := s205DeliveriesFor(recv, "pull_request")
	if len(opened) != 1 {
		t.Fatalf("opened deliveries = %d, want 1", len(opened))
	}
	if !recv.Verify(secret, opened[0]) {
		t.Error("pull_request opened signature did not verify")
	}
	openedBody := s205DecodeDelivery(t, opened[0])
	if s := openedBody["sender"].(map[string]any); s["login"] != "alice" || int64(s["id"].(float64)) != alice.ID || s["type"] != "User" {
		t.Errorf("opened sender = %+v, want alice id=%d User", openedBody["sender"], alice.ID)
	}
	recv.Reset()

	// bob pushes a commit whose author AND committer are forged as alice.
	forgedSHA := env.PushAsAuthor(t, "bob", "alice", "alice@ghfake.local", "acme", "r1", "feature", map[string]any{"f.txt": "2\n"}, "forged as alice")
	if forgedSHA == baseFeature {
		t.Fatal("forged push did not create a new commit")
	}
	flush(t, env)
	pushRecs := s205DeliveriesFor(recv, "push")
	if len(pushRecs) != 1 {
		t.Fatalf("push deliveries = %d, want 1", len(pushRecs))
	}
	if !recv.Verify(secret, pushRecs[0]) {
		t.Error("push signature did not verify")
	}
	pushBody := s205DecodeDelivery(t, pushRecs[0])
	if pushBody["before"] != baseFeature || pushBody["after"] != forgedSHA || pushBody["ref"] != "refs/heads/feature" {
		t.Errorf("push payload = before:%v after:%v ref:%v", pushBody["before"], pushBody["after"], pushBody["ref"])
	}
	psender, _ := pushBody["sender"].(map[string]any)
	if psender["login"] != "bob" || int64(psender["id"].(float64)) != bob.ID || psender["type"] != "User" {
		t.Errorf("push sender = %+v, want bob id=%d User (not forged alice)", pushBody["sender"], bob.ID)
	}
	ppusher, _ := pushBody["pusher"].(map[string]any)
	if ppusher["name"] != "bob" || ppusher["email"] != "bob@ghfake.local" {
		t.Errorf("push pusher = %+v, want bob", pushBody["pusher"])
	}

	syncs := s205DeliveriesFor(recv, "pull_request")
	if len(syncs) != 1 {
		t.Fatalf("synchronize deliveries = %d, want 1", len(syncs))
	}
	if !recv.Verify(secret, syncs[0]) {
		t.Error("synchronize signature did not verify")
	}
	syncBody := s205DecodeDelivery(t, syncs[0])
	if syncBody["action"] != "synchronize" {
		t.Errorf("synchronize action = %v", syncBody["action"])
	}
	ssender, _ := syncBody["sender"].(map[string]any)
	if ssender["login"] != "bob" || int64(ssender["id"].(float64)) != bob.ID || ssender["type"] != "User" {
		t.Errorf("synchronize sender = %+v, want bob id=%d (not PR author alice)", syncBody["sender"], bob.ID)
	}
	spr, _ := syncBody["pull_request"].(map[string]any)
	if u, _ := spr["user"].(map[string]any); u["login"] != "alice" || int64(u["id"].(float64)) != alice.ID {
		t.Errorf("synchronize pull_request.user = %+v, want alice id=%d", spr["user"], alice.ID)
	}
	if head, _ := spr["head"].(map[string]any); head["sha"] != forgedSHA {
		t.Errorf("synchronize pull_request.head.sha = %v, want %s", head["sha"], forgedSHA)
	}

	// The commit really is authored and committed as alice in the git/API
	// record, so only the webhook sender tells the real pusher apart.
	commit, _, err := aliceClient.Repositories.GetCommit(ctx, "acme", "r1", forgedSHA, nil)
	if err != nil {
		t.Fatalf("get commit: %v", err)
	}
	if commit.GetAuthor().GetLogin() != "alice" || commit.GetCommitter().GetLogin() != "alice" {
		t.Errorf("forged commit API author/committer = %q/%q, want alice/alice", commit.GetAuthor().GetLogin(), commit.GetCommitter().GetLogin())
	}
	if commit.GetCommit().GetAuthor().GetName() != "alice" || commit.GetCommit().GetCommitter().GetName() != "alice" {
		t.Errorf("forged commit git author/committer = %q/%q, want alice/alice", commit.GetCommit().GetAuthor().GetName(), commit.GetCommit().GetCommitter().GetName())
	}
	recv.Reset()

	// bob reviews: sender and review user are bob.
	env.CreateReview(t, "bob", "acme", "r1", pr.GetNumber(), "APPROVE", "looks good")
	flush(t, env)
	reviewRecs := s205DeliveriesFor(recv, "pull_request_review")
	if len(reviewRecs) != 1 {
		t.Fatalf("review deliveries = %d, want 1", len(reviewRecs))
	}
	if !recv.Verify(secret, reviewRecs[0]) {
		t.Error("review signature did not verify")
	}
	reviewBody := s205DecodeDelivery(t, reviewRecs[0])
	rsender, _ := reviewBody["sender"].(map[string]any)
	if rsender["login"] != "bob" || int64(rsender["id"].(float64)) != bob.ID || rsender["type"] != "User" {
		t.Errorf("review sender = %+v, want bob id=%d", reviewBody["sender"], bob.ID)
	}
	recv.Reset()

	// bob closes alice's PR: sender is bob, PR user stays alice.
	res := doAPI(t, env, "PATCH", "/repos/acme/r1/pulls/1", env.Token(t, "bob"), nil, map[string]any{"state": "closed"})
	mustStatus(t, res, http.StatusOK)
	flush(t, env)
	closedRecs := s205DeliveriesFor(recv, "pull_request")
	if len(closedRecs) != 1 {
		t.Fatalf("closed deliveries = %d, want 1", len(closedRecs))
	}
	if !recv.Verify(secret, closedRecs[0]) {
		t.Error("closed signature did not verify")
	}
	closedBody := s205DecodeDelivery(t, closedRecs[0])
	csender, _ := closedBody["sender"].(map[string]any)
	if csender["login"] != "bob" || int64(csender["id"].(float64)) != bob.ID {
		t.Errorf("closed sender = %+v, want bob id=%d", closedBody["sender"], bob.ID)
	}
	cpr, _ := closedBody["pull_request"].(map[string]any)
	if u, _ := cpr["user"].(map[string]any); u["login"] != "alice" || int64(u["id"].(float64)) != alice.ID {
		t.Errorf("closed pull_request.user = %+v, want alice", cpr["user"])
	}
}

func TestS205_RESTRefChangesMovePRHeadsAndEmitPush(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	env.User(t, "alice")
	bob, _ := env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	aliceClient := env.Client(t, env.Token(t, "alice"))
	bobClient := env.Client(t, env.Token(t, "bob"))
	ctx := context.Background()

	c0 := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	c1 := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "1\n"}, "f1")
	pr, _, err := aliceClient.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	c2 := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "2\n"}, "f2")

	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-rest-ref-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()
	zeros := strings.Repeat("0", 40)

	expectPush := func(t *testing.T, before, after, ref string, created, deleted, forced bool, actor *ghfake.User) []ghfaketest.ReceivedDelivery {
		t.Helper()
		flush(t, env)
		recs := recv.Deliveries()
		pushes := s205DeliveriesFor(recv, "push")
		if len(pushes) != 1 {
			t.Fatalf("push deliveries = %d (%+v), want 1", len(pushes), pushes)
		}
		if !recv.Verify(secret, pushes[0]) {
			t.Error("push signature did not verify")
		}
		body := s205DecodeDelivery(t, pushes[0])
		if body["before"] != before || body["after"] != after || body["ref"] != ref ||
			body["created"] != created || body["deleted"] != deleted || body["forced"] != forced {
			t.Errorf("push payload = before:%v after:%v ref:%v created:%v deleted:%v forced:%v, want %s..%s %s %v/%v/%v",
				body["before"], body["after"], body["ref"], body["created"], body["deleted"], body["forced"],
				before, after, ref, created, deleted, forced)
		}
		sender, _ := body["sender"].(map[string]any)
		if sender["login"] != actor.Login || int64(sender["id"].(float64)) != actor.ID {
			t.Errorf("push sender = %+v, want %s id=%d", body["sender"], actor.Login, actor.ID)
		}
		return recs
	}

	// REST create ref: branch_creation + push webhook.
	if res, _, err := bobClient.Git.CreateRef(ctx, "acme", "r1", github.CreateRef{Ref: "refs/heads/api-branch", SHA: c0}); err != nil || res.GetRef() != "refs/heads/api-branch" {
		t.Fatalf("create ref: %v", err)
	}
	expectPush(t, zeros, c0, "refs/heads/api-branch", true, false, false, bob)
	recv.Reset()
	expectActivity := func(t *testing.T, typ, ref, before, after string, actor *ghfake.User) {
		t.Helper()
		items := s205ListActivities(t, aliceClient, "acme", "r1")
		if len(items) == 0 {
			t.Fatal("no activity recorded")
		}
		got := items[0]
		if got.GetActivityType() != typ || got.GetRef() != ref || got.GetBefore() != before || got.GetAfter() != after {
			t.Errorf("newest activity = %s %s %s..%s, want %s %s %s..%s",
				got.GetActivityType(), got.GetRef(), got.GetBefore(), got.GetAfter(), typ, ref, before, after)
		}
		if got.GetActor() == nil || got.GetActor().GetLogin() != actor.Login || got.GetActor().GetID() != actor.ID {
			t.Errorf("activity actor = %+v, want %s id=%d", got.GetActor(), actor.Login, actor.ID)
		}
	}
	expectActivity(t, "branch_creation", "refs/heads/api-branch", zeros, c0, bob)
	if prs := s205DeliveriesFor(recv, "pull_request"); len(prs) != 0 {
		t.Errorf("REST branch creation emitted %d pull_request events, want 0", len(prs))
	}

	// REST fast-forward update: push activity + push webhook, no PR sync.
	if _, _, err := bobClient.Git.UpdateRef(ctx, "acme", "r1", "heads/api-branch", github.UpdateRef{SHA: c1, Force: github.Bool(false)}); err != nil {
		t.Fatalf("update ref: %v", err)
	}
	expectPush(t, c0, c1, "refs/heads/api-branch", false, false, false, bob)
	expectActivity(t, "push", "refs/heads/api-branch", c0, c1, bob)
	recv.Reset()

	// REST force update of the PR's head branch moves PR head and emits
	// pull_request.synchronize with the API actor as sender.
	if _, _, err := bobClient.Git.UpdateRef(ctx, "acme", "r1", "heads/feature", github.UpdateRef{SHA: c1, Force: github.Bool(true)}); err != nil {
		t.Fatalf("force update feature: %v", err)
	}
	expectPush(t, c2, c1, "refs/heads/feature", false, false, true, bob)
	expectActivity(t, "force_push", "refs/heads/feature", c2, c1, bob)
	gotPR, _, err := aliceClient.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("get PR: %v", err)
	}
	if gotPR.GetHead().GetSHA() != c1 {
		t.Errorf("PR head after REST update = %s, want %s", gotPR.GetHead().GetSHA(), c1)
	}
	flush(t, env)
	syncs := s205DeliveriesFor(recv, "pull_request")
	if len(syncs) != 1 {
		t.Fatalf("synchronize deliveries = %d, want 1", len(syncs))
	}
	if !recv.Verify(secret, syncs[0]) {
		t.Error("synchronize signature did not verify")
	}
	syncBody := s205DecodeDelivery(t, syncs[0])
	if syncBody["action"] != "synchronize" {
		t.Errorf("sync action = %v", syncBody["action"])
	}
	ssender, _ := syncBody["sender"].(map[string]any)
	if ssender["login"] != "bob" || int64(ssender["id"].(float64)) != bob.ID {
		t.Errorf("sync sender = %+v, want bob id=%d", syncBody["sender"], bob.ID)
	}
	spr, _ := syncBody["pull_request"].(map[string]any)
	if head, _ := spr["head"].(map[string]any); head["sha"] != c1 {
		t.Errorf("sync head.sha = %v, want %s", head["sha"], c1)
	}
	if u, _ := spr["user"].(map[string]any); u["login"] != "alice" {
		t.Errorf("sync pull_request.user = %+v, want alice (PR author)", spr["user"])
	}
	recv.Reset()

	// REST delete ref: branch_deletion + push webhook.
	if _, err := bobClient.Git.DeleteRef(ctx, "acme", "r1", "heads/api-branch"); err != nil {
		t.Fatalf("delete ref: %v", err)
	}
	expectPush(t, c1, zeros, "refs/heads/api-branch", false, true, false, bob)
	expectActivity(t, "branch_deletion", "refs/heads/api-branch", c1, zeros, bob)
}

func TestS205_TestControls(t *testing.T) {
	env := startEnv(t)
	env.CreateOrg(t, "acme")
	alice, _ := env.User(t, "alice")
	env.User(t, "bob")
	env.SetOrgRole(t, "alice", "acme", "owner")
	env.CreateRepo(t, "acme", "r1", true)
	env.SetRepoRole(t, "bob", "acme", "r1", "write")
	aliceClient := env.Client(t, env.Token(t, "alice"))
	bobClient := env.Client(t, env.Token(t, "bob"))
	ctx := context.Background()

	c0 := env.Push(t, "alice", "acme", "r1", "main", map[string]any{"README.md": "base\n"}, "base")
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "1\n"}, "f1")
	pr, _, err := aliceClient.PullRequests.Create(ctx, "acme", "r1", github.CreatePullRequest{
		Title: github.String("feature"), Head: "feature", Base: "main",
	})
	if err != nil {
		t.Fatalf("create PR: %v", err)
	}
	recv := ghfaketest.NewReceiver(t)
	const secret = "s205-controls-secret"
	env.CreateRepoHook(t, "alice", "acme", "r1", []string{"push", "pull_request"}, recv.URL, secret)
	flush(t, env)
	recv.Reset()

	// ---- Bot control: activity actor, push sender and synchronize sender.
	env.SetNextRefActor(t, "github-actions[bot]", "Bot")
	c2 := env.Push(t, "bob", "acme", "r1", "feature", map[string]any{"f.txt": "2\n"}, "bot push")
	flush(t, env)
	items := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(items) == 0 || items[0].GetAfter() != c2 {
		t.Fatalf("newest activity after bot push missing: %v", s205ActivityTypes(items))
	}
	if act := items[0].GetActor(); act == nil || act.GetLogin() != "github-actions[bot]" || act.GetID() != 41898282 || act.GetType() != "Bot" {
		t.Errorf("bot activity actor = %+v, want github-actions[bot] id=41898282 Bot", act)
	}
	pushRecs := s205DeliveriesFor(recv, "push")
	if len(pushRecs) != 1 {
		t.Fatalf("bot push deliveries = %d, want 1", len(pushRecs))
	}
	if !recv.Verify(secret, pushRecs[0]) {
		t.Error("bot push signature did not verify")
	}
	botSender := s205DecodeDelivery(t, pushRecs[0])["sender"].(map[string]any)
	if botSender["login"] != "github-actions[bot]" || int64(botSender["id"].(float64)) != 41898282 || botSender["type"] != "Bot" {
		t.Errorf("bot push sender = %+v, want github-actions[bot] id=41898282 Bot", botSender)
	}
	syncs := s205DeliveriesFor(recv, "pull_request")
	if len(syncs) != 1 {
		t.Fatalf("bot synchronize deliveries = %d, want 1", len(syncs))
	}
	if s := s205DecodeDelivery(t, syncs[0])["sender"].(map[string]any); s["login"] != "github-actions[bot]" || s["type"] != "Bot" {
		t.Errorf("bot synchronize sender = %+v, want github-actions[bot] Bot", s)
	}
	recv.Reset()

	// A second bot type via REST ref creation, then the override is spent.
	env.SetNextRefActor(t, "dependabot[bot]", "Bot")
	if _, _, err := bobClient.Git.CreateRef(ctx, "acme", "r1", github.CreateRef{Ref: "refs/heads/bot-branch", SHA: c0}); err != nil {
		t.Fatalf("create bot-branch: %v", err)
	}
	items = s205ListActivities(t, aliceClient, "acme", "r1")
	if act := items[0].GetActor(); act == nil || act.GetLogin() != "dependabot[bot]" || act.GetType() != "Bot" || act.GetID() != 49699333 {
		t.Errorf("dependabot activity actor = %+v", act)
	}
	// Next ref change without an override uses the real authenticated user.
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "3\n"}, "alice push")
	items = s205ListActivities(t, aliceClient, "acme", "r1")
	if act := items[0].GetActor(); act == nil || act.GetLogin() != "alice" || act.GetID() != alice.ID {
		t.Errorf("post-override activity actor = %+v, want alice", act)
	}
	flush(t, env)
	recv.Reset()

	// ---- Missing actor control: activity actor null, sender/pusher null.
	env.SetNextRefActor(t, "", "")
	c4 := env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "4\n"}, "unsigned push")
	raw, _, _ := s205ActivityRaw(t, env, env.Token(t, "alice"), "per_page=1")
	if len(raw) != 1 || raw[0]["after"] != c4 {
		t.Fatalf("missing-actor activity not newest: %+v", raw)
	}
	if actor, ok := raw[0]["actor"]; !ok || actor != nil {
		t.Errorf("missing-actor activity actor = %v (present=%v), want null", actor, ok)
	}
	flush(t, env)
	pushRecs = s205DeliveriesFor(recv, "push")
	if len(pushRecs) != 1 {
		t.Fatalf("missing-actor push deliveries = %d, want 1", len(pushRecs))
	}
	if !recv.Verify(secret, pushRecs[0]) {
		t.Error("missing-actor push signature did not verify")
	}
	missingBody := s205DecodeDelivery(t, pushRecs[0])
	if sender, ok := missingBody["sender"]; !ok || sender != nil {
		t.Errorf("missing-actor push sender = %v (present=%v), want null", sender, ok)
	}
	if pusher, ok := missingBody["pusher"]; !ok || pusher != nil {
		t.Errorf("missing-actor push pusher = %v (present=%v), want null", pusher, ok)
	}
	syncs = s205DeliveriesFor(recv, "pull_request")
	if len(syncs) != 1 {
		t.Fatalf("missing-actor synchronize deliveries = %d, want 1", len(syncs))
	}
	if sender, ok := s205DecodeDelivery(t, syncs[0])["sender"]; !ok || sender != nil {
		t.Errorf("missing-actor sync sender = %v (present=%v), want null", sender, ok)
	}
	recv.Reset()
	// Next ref change is attributed normally again.
	env.Push(t, "alice", "acme", "r1", "feature", map[string]any{"f.txt": "5\n"}, "normal again")
	items = s205ListActivities(t, aliceClient, "acme", "r1")
	if act := items[0].GetActor(); act == nil || act.GetLogin() != "alice" {
		t.Errorf("post-missing-actor activity actor = %+v, want alice", act)
	}

	// ---- Record lag: newest entries hidden until cleared.
	beforeLag := len(s205ListActivities(t, aliceClient, "acme", "r1"))
	env.SetActivityLag(t, "acme", "r1", 1)
	lagged := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(lagged) != beforeLag-1 {
		t.Errorf("lagged activities = %d, want %d", len(lagged), beforeLag-1)
	}
	if lagged[0].GetAfter() == items[0].GetAfter() {
		t.Errorf("activity lag did not hide the newest entry %s", items[0].GetAfter())
	}
	env.SetActivityLag(t, "acme", "r1", 500)
	if none := s205ListActivities(t, aliceClient, "acme", "r1"); len(none) != 0 {
		t.Errorf("lag=500 returned %d entries, want 0", len(none))
	}
	env.SetActivityLag(t, "acme", "r1", 0)
	cleared := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(cleared) != beforeLag || cleared[0].GetAfter() != items[0].GetAfter() {
		t.Errorf("cleared lag = %d entries newest %s, want %d newest %s", len(cleared), cleared[0].GetAfter(), beforeLag, items[0].GetAfter())
	}

	// ---- History gap: delete one middle entry and break the chain.
	full := s205ListActivities(t, aliceClient, "acme", "r1")
	var featureItems []*github.RepositoryActivity
	for _, it := range full {
		if it.GetRef() == "refs/heads/feature" {
			featureItems = append(featureItems, it)
		}
	}
	if len(featureItems) < 4 {
		t.Fatalf("feature activities = %d, want at least 4", len(featureItems))
	}
	removed := featureItems[2]
	env.DeleteActivity(t, "acme", "r1", removed.GetID())
	afterDelete := s205ListActivities(t, aliceClient, "acme", "r1")
	if len(afterDelete) != len(full)-1 {
		t.Errorf("activities after delete = %d, want %d", len(afterDelete), len(full)-1)
	}
	for _, it := range afterDelete {
		if it.GetID() == removed.GetID() {
			t.Errorf("deleted activity %d still listed", removed.GetID())
		}
	}
	var remainingFeature []*github.RepositoryActivity
	for _, it := range afterDelete {
		if it.GetRef() == "refs/heads/feature" {
			remainingFeature = append(remainingFeature, it)
		}
	}
	var newer, older *github.RepositoryActivity
	for i, it := range remainingFeature {
		if i > 0 && remainingFeature[i-1].GetID() > removed.GetID() && it.GetID() < removed.GetID() {
			newer, older = remainingFeature[i-1], it
			break
		}
	}
	if newer == nil || older == nil {
		t.Fatalf("could not find gap neighbours for removed activity %d", removed.GetID())
	}
	if newer.GetBefore() == older.GetAfter() {
		t.Errorf("gap not visible: newer.before=%s older.after=%s", newer.GetBefore(), older.GetAfter())
	}
	if newer.GetBefore() != removed.GetAfter() || older.GetAfter() != removed.GetBefore() {
		t.Errorf("unexpected neighbours: newer.before=%s removed=%s..%s older.after=%s",
			newer.GetBefore(), removed.GetBefore(), removed.GetAfter(), older.GetAfter())
	}

	// ---- Head in another repo (fork).
	env.CreateRepo(t, "acme", "fork", true)
	env.SetPullHeadRepo(t, "acme", "r1", pr.GetNumber(), "acme", "fork")
	gotPR, _, err := aliceClient.PullRequests.Get(ctx, "acme", "r1", pr.GetNumber())
	if err != nil {
		t.Fatalf("get forked PR: %v", err)
	}
	if gotPR.GetHead().GetRepo().GetName() != "fork" || gotPR.GetHead().GetRepo().GetOwner().GetLogin() != "acme" {
		t.Errorf("fork PR head.repo = %s/%s, want acme/fork", gotPR.GetHead().GetRepo().GetOwner().GetLogin(), gotPR.GetHead().GetRepo().GetName())
	}
	if gotPR.GetBase().GetRepo().GetName() != "r1" {
		t.Errorf("fork PR base.repo = %s, want r1", gotPR.GetBase().GetRepo().GetName())
	}
	if gotPR.GetHead().GetLabel() != "acme:feature" {
		t.Errorf("fork PR head.label = %q, want acme:feature", gotPR.GetHead().GetLabel())
	}
	if gotPR.GetUser().GetLogin() != "alice" {
		t.Errorf("fork PR user = %q, want alice", gotPR.GetUser().GetLogin())
	}
	// The base repo still has its own record; the fork repo's branch has no
	// activity because nothing was pushed there.
	if baseActs := s205ListActivities(t, aliceClient, "acme", "r1"); len(baseActs) == 0 {
		t.Error("base repo activities disappeared after marking fork")
	}
	if forkActs := s205ListActivities(t, aliceClient, "acme", "fork"); len(forkActs) != 0 {
		t.Errorf("fork repo activities = %d, want 0", len(forkActs))
	}

	// Control errors are explicit.
	if err := env.Fake.SetActivityLag("acme", "r1", -1); err == nil {
		t.Error("negative activity lag accepted")
	}
	if err := env.Fake.DeleteActivity("acme", "r1", 99999999); err == nil {
		t.Error("deleting an unknown activity succeeded")
	}
	if err := env.Fake.SetPullHeadRepo("acme", "r1", pr.GetNumber(), "acme", "missing"); err == nil {
		t.Error("SetPullHeadRepo accepted an unknown fork repo")
	}
	if err := env.Fake.SetPullHeadRepo("acme", "r1", 999, "acme", "fork"); err == nil {
		t.Error("SetPullHeadRepo accepted an unknown PR")
	}
}
