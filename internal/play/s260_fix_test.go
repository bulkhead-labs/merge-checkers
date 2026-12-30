package play

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// runTestApp is a small fake app for Run() tests: it serves the JSON event
// page, an SSE stream that lags behind it or fails with a problem, and the
// proposal and PR content endpoints mc play uses. The stream sends only its
// first event until the JSON page was read, so a runner that skips loading the
// log never sees the rest.
type runTestApp struct {
	t           *testing.T
	srv         *httptest.Server
	mu          sync.Mutex
	events      []apigen.EventRecord
	changed     chan struct{} // closed when events or pageRead change
	pageRead    bool
	sseGap      time.Duration
	sseError    string
	postCode    int
	posted      []engine.Policy
	content     map[string]any
	openInvites map[string]time.Time
}

func newRunTestApp(t *testing.T, events []apigen.EventRecord) *runTestApp {
	t.Helper()
	a := &runTestApp{t: t, changed: make(chan struct{}), events: append([]apigen.EventRecord(nil), events...), content: stagePR3Content(t)}
	a.srv = httptest.NewServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.srv.Close)
	return a
}

// signal wakes the open streams; a.mu is held.
func (a *runTestApp) signal() {
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *runTestApp) add(ev apigen.EventRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
	a.signal()
}

func (a *runTestApp) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/v1/events" && strings.Contains(r.Header.Get("Accept"), "application/json") {
		a.mu.Lock()
		evs := append([]apigen.EventRecord(nil), a.events...)
		a.pageRead = true
		a.signal()
		a.mu.Unlock()
		serveEventsPage(w, evs)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/events" {
		a.mu.Lock()
		gap, sseErr := a.sseGap, a.sseError
		a.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		fmt.Fprint(w, "retry: 1000\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		if sseErr != "" {
			fmt.Fprintf(w, "event: error\ndata: %s\n\n", sseErr)
			if flusher != nil {
				flusher.Flush()
			}
			<-r.Context().Done()
			return
		}
		for sent := 0; ; {
			a.mu.Lock()
			evs, changed := append([]apigen.EventRecord(nil), a.events...), a.changed
			if !a.pageRead && len(evs) > 1 {
				evs = evs[:1]
			}
			a.mu.Unlock()
			for ; sent < len(evs); sent++ {
				if sent > 0 && gap > 0 {
					select {
					case <-time.After(gap):
					case <-r.Context().Done():
						return
					}
				}
				data, err := json.Marshal(evs[sent])
				if err != nil {
					return
				}
				fmt.Fprintf(w, "id: %d\ndata: %s\n\n", evs[sent].Seq, data)
				if flusher != nil {
					flusher.Flush()
				}
			}
			select {
			case <-changed:
			case <-r.Context().Done():
				return
			}
		}
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/proposals" {
		a.mu.Lock()
		code := a.postCode
		a.mu.Unlock()
		if code != 0 {
			w.WriteHeader(code)
			fmt.Fprint(w, `{"type":"about:blank","title":"Unauthorized","status":401,"code":"unauthenticated","detail":"token is no longer valid"}`)
			return
		}
		var body struct {
			Action struct {
				Type   string        `json:"type"`
				Policy engine.Policy `json:"policy"`
			} `json:"action"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Action.Type != "policy.change" {
			http.Error(w, "bad proposal", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		a.posted = append(a.posted, body.Action.Policy)
		n := len(a.posted)
		a.mu.Unlock()
		id := fmt.Sprintf("prp_%032x", n)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proposal_id": id,
			"approve_url": "/proposals/" + id,
			"expires_at":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/people" {
		a.mu.Lock()
		invites := make(map[string]time.Time, len(a.openInvites))
		for k, v := range a.openInvites {
			invites[k] = v
		}
		evs := append([]apigen.EventRecord(nil), a.events...)
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fakePeople(evs, invites))
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/keys" {
		a.mu.Lock()
		evs := append([]apigen.EventRecord(nil), a.events...)
		a.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fakeKeys(evs))
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/policy" {
		a.mu.Lock()
		evs := append([]apigen.EventRecord(nil), a.events...)
		a.mu.Unlock()
		view, ok := fakePolicyView(evs)
		if !ok {
			http.Error(w, `{"type":"about:blank","title":"Not Found","status":404,"code":"not_found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/prs/"+Org+"/"+Repo+"/3/content" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(a.content)
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/prs/"+Org+"/"+Repo+"/") {
		raw := strings.TrimPrefix(r.URL.Path, "/v1/prs/"+Org+"/"+Repo+"/")
		num, err := strconv.Atoi(raw)
		if err != nil || num < 1 {
			http.Error(w, "bad pr", http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		evs := append([]apigen.EventRecord(nil), a.events...)
		a.mu.Unlock()
		detail, ok := fakePRDetail(evs, num)
		if !ok {
			http.Error(w, `{"type":"about:blank","title":"Not Found","status":404,"code":"not_found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(detail)
		return
	}
	if a.serveGitHub(w, r) {
		return
	}
	http.NotFound(w, r)
}

// serveGitHub answers for a GitHub where every PR is merged: the calls that
// attach mc play to its ghfake world, the PR, and its head's check runs. Like
// the signer, it has one check run for each decision.recorded event.
func (a *runTestApp) serveGitHub(w http.ResponseWriter, r *http.Request) bool {
	const at = "2026-01-02T03:04:05Z"
	path, status, out := r.URL.Path, http.StatusOK, map[string]any{}
	repoPath := "/api/v3/repos/" + Org + "/" + Repo
	switch {
	case strings.HasPrefix(path, "/_ghfake/v1/"), strings.HasSuffix(path, "/access_tokens"):
		status = http.StatusCreated
		out["id"], out["token"] = 1, "test-github-token"
		out["permissions"] = map[string]string{"checks": "read"}
		out["repository_selection"], out["repositories"] = "selected", []map[string]any{{"id": 1, "name": Repo}}
		out["expires_at"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	case strings.HasPrefix(path, repoPath+"/pulls/"):
		out["merged"], out["merged_at"], out["state"] = true, at, "closed"
	case strings.HasPrefix(path, repoPath+"/commits/") && strings.HasSuffix(path, "/check-runs"):
		head := strings.TrimSuffix(strings.TrimPrefix(path, repoPath+"/commits/"), "/check-runs")
		a.mu.Lock()
		evs := append([]apigen.EventRecord(nil), a.events...)
		a.mu.Unlock()
		heads, runs := map[string]string{}, []map[string]any{}
		for _, ev := range evs {
			for _, field := range []string{"key", "action"} {
				if m, ok := ev.Payload[field].(map[string]any); ok && m["head"] != nil {
					heads[ev.Subject], _ = m["head"].(string)
				}
			}
			if ev.Type != "decision.recorded" || heads[ev.Subject] != head {
				continue
			}
			conclusion := "failure"
			if passes, _ := payloadBool(ev, "passes"); passes {
				conclusion = "success"
			}
			runs = append(runs, map[string]any{
				"id": ev.Seq, "name": checkname.ContextFor("main"), "head_sha": head, "status": "completed",
				"conclusion": conclusion, "external_id": ev.Subject, "completed_at": at,
			})
		}
		out["check_runs"] = runs
	default:
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(out)
	return true
}

func (a *runTestApp) postedPolicies() []engine.Policy {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]engine.Policy(nil), a.posted...)
}

func testRunOptions(dir, appURL string, out *syncBuffer) Options {
	return Options{
		Stack: Stack{
			Name:         "play",
			Dir:          dir,
			AppURL:       appURL,
			AppID:        "1",
			GhfakeAPIURL: appURL + "/api/v3/",
			ModelURL:     "http://127.0.0.1:24567",
		},
		ControlToken:    "test-control-token",
		ReadToken:       "test-read-token",
		ProposeToken:    "test-propose-token",
		Stdout:          out,
		Stderr:          out,
		DecisionTimeout: safetyNet,
	}
}

// runPlayUntil runs mc play on app until it has printed want, then stops it
// and returns its whole output.
func runPlayUntil(t *testing.T, app *runTestApp, dir, want string) string {
	t.Helper()
	var out syncBuffer
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, testRunOptions(dir, app.srv.URL, &out)) }()
	waitOutput(t, &out, done, want)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v\n%s", err, out.String())
	}
	return out.String()
}

// runPlayThroughTail runs mc play from a finished state until it has printed
// one new event, so anything it reprints from the old log is in the output.
func runPlayThroughTail(t *testing.T, app *runTestApp, dir string) string {
	t.Helper()
	var out syncBuffer
	ctx, cancel := context.WithCancel(testCtx(t))
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, testRunOptions(dir, app.srv.URL, &out)) }()
	waitOutput(t, &out, done, "Leave this running to click around")
	app.add(apigen.EventRecord{Seq: int64(len(app.events)) + 1, Type: "proposal.created", Subject: "prp_new"})
	waitOutput(t, &out, done, "event: proposal created")
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v\n%s", err, out.String())
	}
	return out.String()
}

func TestS_260_12_ResumeLoadsWholeEventLogBeforeStages(t *testing.T) {
	starter := starterUnitPolicy()
	bootstrap := starterPolicyWithRepos(nil)
	starterHash := engine.HashPolicy(starter)
	// Seq 1 is the bootstrap policy with no repos; seq 2 is the signed starter
	// policy. A half-loaded log (stopping after the first streamed event, which
	// sseGap leaves room for) would rebuild the AI proposal from seq 1.
	events := []apigen.EventRecord{testPolicyVersion(1, bootstrap), testPolicyVersion(2, starter)}

	t.Run("pr1_merged builds the proposal from the full log", func(t *testing.T) {
		app := newRunTestApp(t, events)
		app.sseGap = 150 * time.Millisecond
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR1Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: strings.Repeat("a", 40), RulesetID: 1,
			PolicyHash: starterHash, StarterHash: starterHash,
			PR1: 1, PR1MergeSHA: strings.Repeat("b", 40), PR1MergeReleased: new(bool),
		}); err != nil {
			t.Fatal(err)
		}
		// Printed after the proposal is saved.
		runPlayUntil(t, app, dir, "Step 8: proposed adding the AI review check")
		posted := app.postedPolicies()
		if len(posted) != 1 || !policyHasCheck(posted[0], firstcheck.CheckID) {
			t.Fatalf("posted policies = %+v, want one with first-check", posted)
		}
		if want := []string{Org + "/" + Repo}; !reflect.DeepEqual(posted[0].Repos, want) {
			t.Errorf("posted policy repos = %v, want %v (built from the starter policy, not bootstrap)", posted[0].Repos, want)
		}
		saved, err := LoadState(dir)
		if err != nil {
			t.Fatal(err)
		}
		if saved.Stage != StageAIProposed || saved.AIProposalID != "prp_00000000000000000000000000000001" {
			t.Errorf("saved state = %+v", saved)
		}
	})

	t.Run("ai_proposed with an expired proposal rebuilds from the full log", func(t *testing.T) {
		app := newRunTestApp(t, events)
		app.sseGap = 150 * time.Millisecond
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StageAIProposed, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: strings.Repeat("a", 40), RulesetID: 1,
			PolicyHash: starterHash, StarterHash: starterHash,
			AIProposalID:     "prp_00000000000000000000000000000000",
			AIProposalURL:    "http://localhost:20001/proposals/prp_00000000000000000000000000000000",
			AIProposalExpiry: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		}); err != nil {
			t.Fatal(err)
		}
		// Printed after the rebuilt proposal is saved.
		runPlayUntil(t, app, dir, "was expired; rebuilt it")
		posted := app.postedPolicies()
		if len(posted) != 1 || !reflect.DeepEqual(posted[0].Repos, []string{Org + "/" + Repo}) {
			t.Fatalf("posted policies = %+v, want one cloned from starter repos", posted)
		}
		saved, err := LoadState(dir)
		if err != nil {
			t.Fatal(err)
		}
		if saved.AIProposalID != "prp_00000000000000000000000000000001" {
			t.Errorf("saved AI proposal id = %q, want rebuilt proposal", saved.AIProposalID)
		}
	})
}

func TestS_260_13_OffScriptSettledDecisionsContinue(t *testing.T) {
	starter := starterUnitPolicy()
	starterHash := engine.HashPolicy(starter)
	aiPolicy, err := BuildAICheckPolicy(starter, unitModelBase)
	if err != nil {
		t.Fatal(err)
	}
	aiHash := engine.HashPolicy(aiPolicy)

	t.Run("PR #1 released before prs_settled is saved", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		head2 := w.pushPR(ctx, 2)
		id1 := strings.Repeat("1", 64)
		id2 := strings.Repeat("2", 64)
		evs1, next := releasedEvents(1, 1, head1, w.baseSHA, starterHash, id1, map[string]string{"ci-workflow-edits": "deny"})
		evs2, _ := testDecisionEvents(next, 2, head2, w.baseSHA, starterHash, id2, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		feed.add(append(evs1, evs2...)...)
		w.postCheckRun(ctx, head1, "success", id1)
		w.postCheckRun(ctx, head2, "success", id2)
		state := &State{
			V: StateVersion, Stage: StagePR2Opened, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash,
			PR1: 1, PR1Head: head1, PR2: 2, PR2Head: head2,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs1)+len(evs2))
		if err := r.runStage(ctx, StagePR2Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		if state.Stage != StagePRSSettled || state.PR1DecisionID != id1 || state.PR2DecisionID != id2 {
			t.Errorf("state = %+v", state)
		}
		for _, want := range []string{
			"settled differently from the demo script",
			"PR #1 held: ci-workflow-edits deny; decision",
			"passes=true; signer posted success",
			"PR #2 approved: ci-workflow-edits pass",
			"PR #1 already passed, so mc play will merge it next.",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
		if strings.Contains(out.String(), "watch the terminal for GitHub refusing to merge PR #1") {
			t.Errorf("step 5 predicted a refused merge for an already released PR #1:\n%s", out.String())
		}
	})

	t.Run("PR #1 approved under changed rules says mc play will merge it next", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		head2 := w.pushPR(ctx, 2)
		id1 := strings.Repeat("1", 64)
		id2 := strings.Repeat("2", 64)
		newHash := strings.Repeat("e", 64)
		evs1, next := testDecisionEvents(1, 1, head1, w.baseSHA, newHash, id1, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		evs2, _ := testDecisionEvents(next, 2, head2, w.baseSHA, starterHash, id2, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		feed.add(append(evs1, evs2...)...)
		w.postCheckRun(ctx, head1, "success", id1)
		w.postCheckRun(ctx, head2, "success", id2)
		state := &State{
			V: StateVersion, Stage: StagePR2Opened, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: newHash, StarterHash: starterHash,
			PR1: 1, PR1Head: head1, PR2: 2, PR2Head: head2,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs1)+len(evs2))
		if err := r.runStage(ctx, StagePR2Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		for _, want := range []string{
			"Step 5 complete",
			"PR #1 already passed, so mc play will merge it next.",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
		if strings.Contains(out.String(), "watch the terminal for GitHub refusing to merge PR #1") {
			t.Errorf("step 5 predicted a refused merge for an approved PR #1:\n%s", out.String())
		}
	})

	t.Run("PR #3 approved with no first-check finding continues", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		_ = w.pushPR(ctx, 2)
		head3 := w.pushPR(ctx, 3)
		id3 := strings.Repeat("3", 64)
		evs, _ := testDecisionEvents(1, 3, head3, w.baseSHA, aiHash, id3, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		feed.add(evs...)
		w.postCheckRun(ctx, head3, "success", id3)
		state := &State{
			V: StateVersion, Stage: StagePR3Opened, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: aiHash, PR1MergeSHA: w.baseSHA,
			PR1: 1, PR1Head: head1, PR3: 3, PR3Head: head3,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		if err := r.runStage(ctx, StagePR3Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		if state.Stage != StagePR3Settled || state.PR3DecisionID != id3 {
			t.Errorf("state = %+v", state)
		}
		for _, want := range []string{
			"PR #3 approved: ci-workflow-edits pass; decision",
			"passes=true; signer posted success; left open.",
			"Step 9 complete: PR #3 \"Speed up login\" settled approved; nobody releases this one.",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
		if strings.Contains(out.String(), "held by the AI check") {
			t.Errorf("output claimed PR #3 is held by the AI check:\n%s", out.String())
		}
		if posts, _ := app.snapshot(); len(posts) != 0 {
			t.Errorf("posts = %v, want none", posts)
		}
	})

	t.Run("PR #3 approved with a first-check deny still prints the finding", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		_ = w.pushPR(ctx, 2)
		head3 := w.pushPR(ctx, 3)
		id3 := strings.Repeat("3", 64)
		evs, _ := testDecisionEvents(1, 3, head3, w.baseSHA, aiHash, id3, "approved", true, "success",
			map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
		feed.add(evs...)
		w.postCheckRun(ctx, head3, "success", id3)
		state := &State{
			V: StateVersion, Stage: StagePR3Opened, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: aiHash, PR1MergeSHA: w.baseSHA,
			PR1: 1, PR1Head: head1, PR3: 3, PR3Head: head3,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		if err := r.runStage(ctx, StagePR3Opened); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		want := LoginFinding()
		for _, wantLine := range []string{
			fmt.Sprintf("AI check on PR #3: %s line %d: %s", want.Path, want.Line, want.Message),
			"PR #3 approved: ci-workflow-edits pass, first-check deny; decision",
			"Step 9 complete: PR #3 \"Speed up login\" settled approved; nobody releases this one.",
		} {
			if !strings.Contains(out.String(), wantLine) {
				t.Errorf("output missing %q:\n%s", wantLine, out.String())
			}
		}
		if strings.Contains(out.String(), "held by the AI check") {
			t.Errorf("output claimed PR #3 is held by the AI check:\n%s", out.String())
		}
	})
}

func TestS_260_14_OutcomeLinesFollowEvents(t *testing.T) {
	t.Run("refused-attempt stage accepts a PR that passed under changed rules without a release", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		id1 := strings.Repeat("1", 64)
		newHash := strings.Repeat("e", 64)
		evs, _ := testDecisionEvents(1, 1, head1, w.baseSHA, newHash, id1, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		feed.add(evs...)
		w.postCheckRun(ctx, head1, "success", id1)
		state := &State{
			V: StateVersion, Stage: StagePRSSettled, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: newHash, StarterHash: strings.Repeat("0", 64),
			PR1: 1, PR1Head: head1, PR1DecisionID: id1,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		if err := r.runStage(ctx, StagePRSSettled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		if state.Stage != StagePR1Merged || state.PR1MergeSHA == "" {
			t.Errorf("state = %+v", state)
		}
		for _, want := range []string{
			"PR #1 passed under the current policy; GitHub accepted the merge (HTTP 200) without a release.",
			"Step 7 complete: PR #1 is merged without a release; main is now ",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("output missing %q:\n%s", want, out.String())
			}
		}
		if strings.Contains(out.String(), "PR #1 was released") || strings.Contains(out.String(), "PR #1 is released") {
			t.Errorf("output claimed PR #1 was released:\n%s", out.String())
		}
	})

	t.Run("merge without a release is not called released", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		id1 := strings.Repeat("1", 64)
		newHash := strings.Repeat("e", 64)
		evs, _ := testDecisionEvents(1, 1, head1, w.baseSHA, newHash, id1, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		feed.add(evs...)
		w.postCheckRun(ctx, head1, "success", id1)
		state := &State{
			V: StateVersion, Stage: StageMergeRefused, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: newHash, StarterHash: strings.Repeat("0", 64),
			PR1: 1, PR1Head: head1, PR1DecisionID: id1,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		if err := r.runStage(ctx, StageMergeRefused); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		if state.Stage != StagePR1Merged || state.PR1MergeSHA == "" {
			t.Errorf("state = %+v", state)
		}
		if !strings.Contains(out.String(), "Step 7 complete: PR #1 is merged without a release; main is now ") {
			t.Errorf("output missing unreleased merge line:\n%s", out.String())
		}
		if strings.Contains(out.String(), "PR #1 was released") || strings.Contains(out.String(), "PR #1 is released") {
			t.Errorf("output claimed PR #1 was released:\n%s", out.String())
		}
	})

	t.Run("completion line uses recorded outcomes", func(t *testing.T) {
		id1 := strings.Repeat("1", 64)
		id2 := strings.Repeat("2", 64)
		id3 := strings.Repeat("3", 64)
		id4 := strings.Repeat("4", 64)
		head1 := strings.Repeat("a", 40)
		head3 := strings.Repeat("c", 40)
		head4 := strings.Repeat("4", 40)
		evs := []apigen.EventRecord{
			{Seq: 1, Type: "decision.opened", Subject: id1, Payload: map[string]any{"decision_id": id1, "pr": float64(1), "key": map[string]any{"org": Org, "repo": Repo, "head": head1, "base": strings.Repeat("b", 40), "policy_hash": strings.Repeat("d", 64)}}},
			{Seq: 2, Type: "decision.recorded", Subject: id1, Payload: map[string]any{"decision_id": id1, "outcome": "approved", "passes": true}},
			{Seq: 3, Type: "signer.settled", Subject: id1, Payload: map[string]any{"decision_id": id1, "conclusion": "success"}},
			{Seq: 4, Type: "decision.opened", Subject: id2, Payload: map[string]any{"decision_id": id2, "pr": float64(2), "key": map[string]any{"org": Org, "repo": Repo, "head": strings.Repeat("2", 40), "base": strings.Repeat("b", 40), "policy_hash": strings.Repeat("d", 64)}}},
			{Seq: 5, Type: "verdict.recorded", Subject: id2, Payload: map[string]any{"decision_id": id2, "check": "ci-workflow-edits", "kind": "pass"}},
			{Seq: 6, Type: "decision.recorded", Subject: id2, Payload: map[string]any{"decision_id": id2, "outcome": "approved", "passes": true}},
			{Seq: 7, Type: "signer.settled", Subject: id2, Payload: map[string]any{"decision_id": id2, "conclusion": "success"}},
			{Seq: 8, Type: "decision.opened", Subject: id3, Payload: map[string]any{"decision_id": id3, "pr": float64(3), "key": map[string]any{"org": Org, "repo": Repo, "head": head3, "base": strings.Repeat("b", 40), "policy_hash": strings.Repeat("d", 64)}}},
			{Seq: 9, Type: "verdict.recorded", Subject: id3, Payload: map[string]any{"decision_id": id3, "check": "ci-workflow-edits", "kind": "pass"}},
			{Seq: 10, Type: "verdict.recorded", Subject: id3, Payload: map[string]any{"decision_id": id3, "check": "first-check", "kind": "deny"}},
			{Seq: 11, Type: "decision.recorded", Subject: id3, Payload: map[string]any{"decision_id": id3, "outcome": "held", "passes": false}},
			{Seq: 12, Type: "signer.settled", Subject: id3, Payload: map[string]any{"decision_id": id3, "conclusion": "failure"}},
			{Seq: 13, Type: "release.recorded", Subject: id3, Payload: map[string]any{"action": map[string]any{"action": "release", "org": Org, "repo": Repo, "pr": float64(3), "head": head3, "base": strings.Repeat("b", 40), "decision": id3}}},
			{Seq: 14, Type: "decision.recorded", Subject: id3, Payload: map[string]any{"decision_id": id3, "outcome": "held", "passes": true}},
			{Seq: 15, Type: "signer.settled", Subject: id3, Payload: map[string]any{"decision_id": id3, "conclusion": "success"}},
			{Seq: 16, Type: "decision.opened", Subject: id4, Payload: map[string]any{"decision_id": id4, "pr": float64(4), "key": map[string]any{"org": Org, "repo": Repo, "head": head4, "base": strings.Repeat("b", 40), "policy_hash": strings.Repeat("d", 64)}}},
			{Seq: 17, Type: "decision.recorded", Subject: id4, Payload: map[string]any{"decision_id": id4, "outcome": "held", "passes": false}},
			{Seq: 18, Type: "signer.settled", Subject: id4, Payload: map[string]any{"decision_id": id4, "conclusion": "failure"}},
			{Seq: 19, Type: "release.recorded", Subject: id4, Payload: map[string]any{"action": map[string]any{"action": "release", "org": Org, "repo": Repo, "pr": float64(4), "head": head4, "base": strings.Repeat("b", 40), "decision": id4}}},
			{Seq: 20, Type: "decision.recorded", Subject: id4, Payload: map[string]any{"decision_id": id4, "outcome": "held", "passes": true}},
			{Seq: 21, Type: "signer.settled", Subject: id4, Payload: map[string]any{"decision_id": id4, "conclusion": "success"}},
		}
		app := newRunTestApp(t, evs)
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: strings.Repeat("b", 40), RulesetID: 1,
			PR1: 1, PR1Head: head1, PR1DecisionID: id1, PR1MergeSHA: strings.Repeat("e", 40),
			PR2: 2, PR2DecisionID: id2,
			PR3: 3, PR3Head: head3, PR3DecisionID: id3,
			PR4: 4, PR4Head: head4, PR4DecisionID: id4, PR4MergeSHA: strings.Repeat("f", 40),
		}); err != nil {
			t.Fatal(err)
		}
		out := runPlayThroughTail(t, app, dir)
		for _, want := range []string{
			"Demo steps 1 to 11 are complete:",
			"Step 12: open Activity log",
			"PR #1 was merged without a release",
			"PR #2 is approved",
			"PR #3 was released by a person",
			"PR #4 was released and merged",
			"PR #2 was approved",
			"PR #3 was released by a person",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output missing %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "held by first-check") {
			t.Errorf("output claimed PR #3 is held by first-check after it was released:\n%s", out)
		}
		if strings.Contains(out, "PR #1 was released") || strings.Contains(out, "PR #1 is released") {
			t.Errorf("output claimed PR #1 was released:\n%s", out)
		}
		if strings.Count(out, "event: ") != 1 {
			t.Errorf("resume at pr4_merged reprinted old events in the tail:\n%s", out)
		}
	})
}

func TestS_260_15_MergeRefusalBacksOffAndPrintsOnce(t *testing.T) {
	ctx := testCtx(t)
	f := newPR1Fixture(t, ctx, StageMergeRefused)
	f.pass(ctx, true)
	// Move PR #1's head after the check run so GitHub keeps refusing the merge
	// with 405 while the release event still points at the old head path.
	pr1 := storefrontPR(1)
	files := map[string]string{}
	for k, v := range pr1.Files {
		files[k] = v + "\n# moved\n"
	}
	if _, err := f.w.bobGit.Push(ctx, Org, Repo, pr1.Branch, files, "move head after check run"); err != nil {
		t.Fatalf("move PR #1 head: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := f.start(runCtx)
	attempts := func(n int) []time.Time {
		waitForCondition(t, fmt.Sprintf("merge attempt %d", n), func() bool {
			wantRunning(t, f.out, done)
			return len(f.w.github.mergeAttempts()) >= n
		})
		return f.w.github.mergeAttempts()
	}
	// Without a new event the second attempt comes only from the fallback. A
	// slow machine makes the gap longer, never shorter.
	tries := attempts(2)
	if gap := tries[1].Sub(tries[0]); gap < wakeFallback {
		t.Errorf("tried to merge again after %s without a new event, want at least %s", gap, wakeFallback)
	}
	// A new event brings the third attempt. By then the second refusal has been
	// handled, so a second line would be in the output.
	f.setPolicy(f.starter)
	attempts(3)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("runStage = %v, want canceled while waiting for a new release", err)
	}
	if got := strings.Count(f.out.String(), "GitHub refused to merge PR #1 again (HTTP 405)"); got != 1 {
		t.Errorf("405 refusal lines = %d, want 1\n%s", got, f.out.String())
	}
	if f.state.Stage != StageMergeRefused || f.state.PR1MergeSHA != "" {
		t.Errorf("state advanced on refused merge: %+v", f.state)
	}
}

func TestS_260_16_ReadTokenExpiryIsAccurate(t *testing.T) {
	t.Run("stream unauthenticated reports the read token expired", func(t *testing.T) {
		app := newRunTestApp(t, nil)
		app.sseError = `{"type":"about:blank","title":"Unauthorized","status":401,"code":"unauthenticated","detail":"token is no longer valid"}`
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StageWorld, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: strings.Repeat("a", 40), RulesetID: 1,
		}); err != nil {
			t.Fatal(err)
		}
		var out syncBuffer
		ctx := testCtx(t)
		if err := Run(ctx, testRunOptions(dir, app.srv.URL, &out)); err != nil {
			t.Fatalf("Run: %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "Read token expired (24 h). State is kept; run mc play --name play again to continue.") {
			t.Errorf("output missing read token expiry message:\n%s", out.String())
		}
	})

	t.Run("a rejected propose token is a failure not a read token expiry", func(t *testing.T) {
		starter := starterUnitPolicy()
		starterHash := engine.HashPolicy(starter)
		app := newRunTestApp(t, []apigen.EventRecord{testPolicyVersion(1, starter)})
		app.postCode = http.StatusUnauthorized
		dir := t.TempDir()
		if err := SaveState(dir, &State{
			V: StateVersion, Stage: StagePR1Merged, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: strings.Repeat("a", 40), RulesetID: 1,
			PolicyHash: starterHash, StarterHash: starterHash,
			PR1: 1, PR1MergeSHA: strings.Repeat("b", 40), PR1MergeReleased: new(bool),
		}); err != nil {
			t.Fatal(err)
		}
		var out syncBuffer
		ctx := testCtx(t)
		err := Run(ctx, testRunOptions(dir, app.srv.URL, &out))
		var failure *demo.Failure
		if !errors.As(err, &failure) {
			t.Fatalf("Run = %v, want a *demo.Failure on the rejected propose token\n%s", err, out.String())
		}
		if strings.Contains(out.String(), "Read token expired") {
			t.Errorf("propose token refusal printed the read token message:\n%s", out.String())
		}
		if !strings.Contains(failure.Err.Error(), "POST /v1/proposals: HTTP 401") {
			t.Errorf("failure error = %v, want the propose token HTTP 401", failure.Err)
		}
	})
}

func TestS_260_18_CompletionLinesUseTheCurrentDecision(t *testing.T) {
	starter := starterUnitPolicy()
	starterHash := engine.HashPolicy(starter)
	aiPolicy, err := BuildAICheckPolicy(starter, unitModelBase)
	if err != nil {
		t.Fatal(err)
	}
	aiHash := engine.HashPolicy(aiPolicy)
	id1 := strings.Repeat("1", 64)
	id2 := strings.Repeat("2", 64)
	id3 := strings.Repeat("3", 64)
	id4 := strings.Repeat("4", 64)
	id5 := strings.Repeat("5", 64)
	head1 := strings.Repeat("a", 40)
	head2 := strings.Repeat("b", 40)
	head3 := strings.Repeat("c", 40)
	head4 := strings.Repeat("4", 40)
	base := strings.Repeat("d", 40)
	seq := int64(1)
	evs := []apigen.EventRecord{testPolicyVersion(seq, starter)}
	seq++
	d1, next := testDecisionEvents(seq, 1, head1, base, starterHash, id1, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
	seq = next
	evs = append(evs, d1...)
	d2, next := testDecisionEvents(seq, 2, head2, base, starterHash, id2, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
	seq = next
	evs = append(evs, d2...)
	evs = append(evs, testPolicyVersion(seq, aiPolicy))
	seq++
	d3, next := testDecisionEvents(seq, 3, head3, base, aiHash, id3, "held", false, "failure", map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
	seq = next
	evs = append(evs, d3...)
	// Alice removes the AI review check and signs the starter rules again; the
	// gate re-judges PR #3 under the reinstated starter policy and approves it.
	evs = append(evs, testPolicyVersion(seq, starter))
	seq++
	d4, next := testDecisionEvents(seq, 3, head3, base, starterHash, id4, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
	seq = next
	evs = append(evs, d4...)
	d5, _ := testDecisionEvents(seq, 4, head4, base, starterHash, id5, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
	evs = append(evs, d5...)

	app := newRunTestApp(t, evs)
	dir := t.TempDir()
	if err := SaveState(dir, &State{
		V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: base, RulesetID: 1,
		PR1: 1, PR1Head: head1, PR1DecisionID: id1, PR1MergeSHA: strings.Repeat("e", 40),
		PR2: 2, PR2Head: head2, PR2DecisionID: id2,
		PR3: 3, PR3Head: head3, PR3DecisionID: id3,
		PR4: 4, PR4Head: head4, PR4DecisionID: id5, PR4MergeSHA: strings.Repeat("6", 40),
	}); err != nil {
		t.Fatal(err)
	}
	out := runPlayThroughTail(t, app, dir)
	for _, want := range []string{
		"Demo steps 1 to 11 are complete:",
		"Step 12: open Activity log",
		"PR #1 was merged without a release",
		"PR #2 is approved",
		"PR #2 was approved",
		"PR #3 is approved",
		"PR #3 was approved",
		"PR #4 was merged without a release",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PR #4 is approved") || strings.Contains(out, "PR #4 was approved") {
		t.Errorf("output described merged PR #4 by its decision:\n%s", out)
	}
	if strings.Contains(out, "held by first-check") {
		t.Errorf("output still described PR #3 with its superseded decision:\n%s", out)
	}
}
