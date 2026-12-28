package play

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	github "github.com/google/go-github/v93/github"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
)

func testDecisionEvents(seq int64, pr int, head, base, policyHash, id, outcome string, passes bool, conclusion string, checks map[string]string) ([]apigen.EventRecord, int64) {
	evs := []apigen.EventRecord{{
		Seq:     seq,
		Type:    "decision.opened",
		Subject: id,
		Payload: map[string]any{
			"decision_id": id,
			"pr":          float64(pr),
			"key": map[string]any{
				"org": Org, "repo": Repo, "head": head, "base": base,
				"base_ref": "main", "policy_hash": policyHash,
			},
		},
	}}
	seq++
	for check, kind := range checks {
		evs = append(evs,
			apigen.EventRecord{
				Seq: seq, Type: "verdict.recorded", Subject: id,
				Payload: map[string]any{"decision_id": id, "check": check, "kind": kind},
			},
			apigen.EventRecord{
				Seq: seq + 1, Type: "run.recorded", Subject: id,
				Payload: map[string]any{"decision": id, "check": check, "outcome": kind},
			},
		)
		seq += 2
	}
	evs = append(evs,
		apigen.EventRecord{
			Seq: seq, Type: "decision.recorded", Subject: id,
			Payload: map[string]any{"decision_id": id, "outcome": outcome, "passes": passes},
		},
		apigen.EventRecord{
			Seq: seq + 1, Type: "signer.settled", Subject: id,
			Payload: map[string]any{"decision_id": id, "conclusion": conclusion},
		},
	)
	return evs, seq + 2
}

type stageWorld struct {
	t           *testing.T
	env         *ghfaketest.Env
	app         *ghfaketest.App
	world       *demo.World
	bob         *demo.PersonClient
	bobGit      *demo.GitPusher
	alice       *demo.PersonClient
	baseSHA     string
	rulesetID   int64
	checkClient *github.Client
	github      *githubLog
	ahead       *atomic.Int64 // how far GitHub's clock is moved ahead
	installID   int64
	secrets     *demo.SecretSet
}

func newStageWorld(t *testing.T, ctx context.Context) *stageWorld {
	t.Helper()
	const controlToken = "s260-runner-control-token"
	log := &githubLog{}
	ahead := new(atomic.Int64)
	now := func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	secrets := demo.NewSecretSet()
	env := ghfaketest.StartWithHandler(t, ghfake.Config{ControlToken: controlToken, Now: now}, log.wrap)
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	world, err := demo.SetupWorld(ctx, demo.WorldConfig{
		GhfakeAPIURL: env.APIURL,
		GhfakeGitURL: env.GitURL,
		ControlToken: controlToken,
		AppID:        fmt.Sprintf("%d", app.ID),
		WorkRoot:     t.TempDir(),
		Secrets:      secrets,
		Now:          now,
		Org:          Org,
		Repo:         Repo,
		Users: []demo.WorldUser{
			{Login: OwnerLogin, Role: "owner"},
			{Login: AuthorLogin, Role: "write"},
			{Login: SecondReviewerLogin, Role: "write"},
		},
	})
	if err != nil {
		t.Fatalf("SetupWorld: %v", err)
	}
	bob := world.Persons[AuthorLogin]
	bobGit := world.Gits[AuthorLogin]
	alice := world.Persons[OwnerLogin]
	baseSHA, err := bobGit.Push(ctx, Org, Repo, "main", StorefrontBaseFiles(), "initial commit")
	if err != nil {
		t.Fatalf("push base: %v", err)
	}
	rulesetID, err := alice.CreateRuleset(ctx, Org, Repo, app.ID)
	if err != nil || rulesetID <= 0 {
		t.Fatalf("CreateRuleset = %d, %v", rulesetID, err)
	}
	inst, err := env.Fake.Install(app.ID, Org, []string{Org + "/" + Repo}, nil)
	if err != nil {
		t.Fatalf("install dev App: %v", err)
	}
	instTok := env.InstallationToken(t, app, inst.ID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Checks: github.String("write")},
	})
	return &stageWorld{
		t: t, env: env, app: app, world: world, bob: bob, bobGit: bobGit,
		alice: alice, baseSHA: baseSHA, rulesetID: rulesetID,
		checkClient: env.Client(t, instTok.GetToken()),
		github:      log,
		ahead:       ahead,
		installID:   inst.ID,
		secrets:     secrets,
	}
}

// expireTokens moves GitHub's clock past the one hour an installation token
// lasts, and gives the gate's side a new one, as the signer mints its own.
func (w *stageWorld) expireTokens(ctx context.Context) {
	w.t.Helper()
	w.ahead.Add(int64(61 * time.Minute))
	tok, _, err := w.env.Client(w.t, ghfaketest.AppJWT(w.app, w.env.Fake.Now())).Apps.CreateInstallationToken(ctx, w.installID, &github.InstallationTokenOptions{
		Permissions: &github.InstallationPermissions{Checks: github.String("write")},
	})
	if err != nil {
		w.t.Fatalf("new gate token: %v", err)
	}
	w.checkClient = w.env.Client(w.t, tok.GetToken())
}

// observerTokens counts the installation tokens mc play has registered for
// redaction, which is every one it was given.
func (w *stageWorld) observerTokens() int {
	n := 0
	for _, s := range w.secrets.Values() {
		if strings.HasPrefix(s, "ghs_") {
			n++
		}
	}
	return n
}

// later moves GitHub's clock on, as when the gate posts a check run on a head
// some time after its PR was merged.
func (w *stageWorld) later() { w.ahead.Add(int64(time.Minute)) }

func (w *stageWorld) merge(ctx context.Context, number int) string {
	w.t.Helper()
	status, sha, body, err := w.bob.MergePR(ctx, Org, Repo, number)
	if err != nil || status != http.StatusOK || sha == "" {
		w.t.Fatalf("merge PR #%d = %d %q %q, %v", number, status, sha, body, err)
	}
	return sha
}

func (w *stageWorld) pushPR(ctx context.Context, number int) string {
	w.t.Helper()
	pr := storefrontPR(number)
	head, err := w.bobGit.Push(ctx, Org, Repo, pr.Branch, pr.Files, pr.Commit)
	if err != nil {
		w.t.Fatalf("push PR #%d: %v", number, err)
	}
	num, err := w.bob.CreatePR(ctx, Org, Repo, pr.Title, pr.Branch, "main")
	if err != nil {
		w.t.Fatalf("create PR #%d: %v", number, err)
	}
	if num != number {
		w.t.Fatalf("PR number = %d, want %d", num, number)
	}
	return head
}

func (w *stageWorld) postCheckRun(ctx context.Context, head, conclusion, externalID string) {
	w.t.Helper()
	st, concl, ext := "completed", conclusion, externalID
	if _, _, err := w.checkClient.Checks.CreateCheckRun(ctx, Org, Repo, github.CreateCheckRunOptions{
		Name:       checkname.ContextFor("main"),
		HeadSHA:    head,
		Status:     &st,
		Conclusion: &concl,
		ExternalID: &ext,
		Output:     &github.CheckRunOutput{Title: github.String("check"), Summary: github.String("check")},
	}); err != nil {
		w.t.Fatalf("create %s check run on %s: %v", conclusion, head, err)
	}
}

func (w *stageWorld) assertPRCount(ctx context.Context, expected int) {
	w.t.Helper()
	for i := 1; i <= expected; i++ {
		if _, err := w.bob.GetPR(ctx, Org, Repo, i); err != nil {
			w.t.Errorf("PR #%d missing: %v", i, err)
		}
	}
	if _, err := w.bob.GetPR(ctx, Org, Repo, expected+1); err == nil {
		w.t.Errorf("unexpected PR #%d exists", expected+1)
	}
}

func (w *stageWorld) mainSHA(ctx context.Context) string {
	w.t.Helper()
	sha, err := w.bob.GetBranchSHA(ctx, Org, Repo, "main")
	if err != nil {
		w.t.Fatalf("get main sha: %v", err)
	}
	return sha
}

// fakeStageApp records POSTs and answers the API calls runner stages make.
type fakeStageApp struct {
	srv  *httptest.Server
	mu   sync.Mutex
	post []string
	pols []engine.Policy
	feed *testFeed
	// prReads is when each getPR call arrived.
	prReads []time.Time
	// openInvites maps a person id to an open enrollment invite expiry, which
	// the real /v1/people answers from the database rather than the log.
	openInvites map[string]time.Time
}

func (a *fakeStageApp) setOpenInvite(personID string, expires time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.openInvites == nil {
		a.openInvites = map[string]time.Time{}
	}
	a.openInvites[personID] = expires
}

func (a *fakeStageApp) clearOpenInvite(personID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.openInvites, personID)
}

func (a *fakeStageApp) invites() map[string]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]time.Time, len(a.openInvites))
	for k, v := range a.openInvites {
		out[k] = v
	}
	return out
}

func (a *fakeStageApp) prReadTimes() []time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Time(nil), a.prReads...)
}

// waitPRReads waits for the runner's nth getPR call. The runner has then acted
// on every earlier answer.
func (a *fakeStageApp) waitPRReads(t *testing.T, n int) {
	t.Helper()
	waitForCondition(t, fmt.Sprintf("getPR call %d", n), func() bool { return len(a.prReadTimes()) >= n })
}

// serveEventsPage answers the JSON form of GET /v1/events, which is never
// behind the log.
func serveEventsPage(w http.ResponseWriter, evs []apigen.EventRecord) {
	head := lastSeq(evs)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(apigen.EventsPage{Events: evs, Head: head, NextAfter: head})
}

func newFakeStageApp(t *testing.T, feed *testFeed) *fakeStageApp {
	t.Helper()
	a := &fakeStageApp{feed: feed}
	content := stagePR3Content(t)
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/events" {
			serveEventsPage(w, a.feed.snapshot())
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/people" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(fakePeople(a.feed.snapshot(), a.invites()))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/keys" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(fakeKeys(a.feed.snapshot()))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/v1/policy" {
			view, ok := fakePolicyView(a.feed.snapshot())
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
			_ = json.NewEncoder(w).Encode(content)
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
			a.prReads = append(a.prReads, time.Now())
			a.mu.Unlock()
			detail, ok := fakePRDetail(a.feed.snapshot(), num)
			if !ok {
				http.Error(w, `{"type":"about:blank","title":"Not Found","status":404,"code":"not_found"}`, http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(detail)
			return
		}
		if r.Method == http.MethodPost && r.URL.Path == "/v1/proposals" {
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
			a.post = append(a.post, r.Method+" "+r.URL.Path)
			a.pols = append(a.pols, body.Action.Policy)
			n := len(a.pols)
			a.mu.Unlock()
			id := fmt.Sprintf("prp_%032x", n)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proposal_id": id,
				"approve_url": "/proposals/" + id,
				"expires_at":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
			return
		}
		recordPosts(&a.post, &a.mu, r)
		http.Error(w, "unexpected request", http.StatusNotFound)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

// fakePRDetail builds the getPR response the real gate would return from a
// test event log, using the same effective-order rule as GetLatestDecisionForPR
// (a policy.version for a historical policy hash makes that decision current
// again).
func fakePRDetail(evs []apigen.EventRecord, pr int) (apigen.PRDetail, bool) {
	type row struct {
		id         string
		head       string
		base       string
		baseRef    string
		policyHash string
		openedSeq  int64
		recorded   int64
		outcome    string
		passes     bool
		hasPasses  bool
		settle     *apigen.Settlement
		verdicts   map[string]apigen.DecisionVerdict
		runs       map[string]*apigen.DecisionRun
	}
	policySeq := map[string]int64{}
	var latestPolicyHash string
	var latestPolicySeq int64
	for _, ev := range evs {
		if ev.Type == "policy.version" && ev.Subject != "" {
			if ev.Seq > policySeq[ev.Subject] {
				policySeq[ev.Subject] = ev.Seq
			}
			if ev.Seq >= latestPolicySeq {
				latestPolicySeq = ev.Seq
				latestPolicyHash = ev.Subject
			}
		}
	}
	rows := map[string]*row{}
	var ids []string
	for _, ev := range evs {
		payload := ev.Payload
		switch ev.Type {
		case "decision.opened":
			key, _ := payload["key"].(map[string]any)
			if key == nil {
				continue
			}
			evPr := int64(0)
			if v, ok := payload["pr"].(float64); ok {
				evPr = int64(v)
			}
			if int(evPr) != pr {
				continue
			}
			id := ev.Subject
			if id == "" {
				id, _ = payload["decision_id"].(string)
			}
			if id == "" {
				continue
			}
			h, _ := key["head"].(string)
			b, _ := key["base"].(string)
			br, _ := key["base_ref"].(string)
			ph, _ := key["policy_hash"].(string)
			if br == "" {
				br = "main"
			}
			rows[id] = &row{id: id, head: h, base: b, baseRef: br, policyHash: ph, openedSeq: ev.Seq, verdicts: map[string]apigen.DecisionVerdict{}, runs: map[string]*apigen.DecisionRun{}}
			ids = append(ids, id)
		case "verdict.recorded":
			id := ev.Subject
			if id == "" {
				id, _ = payload["decision_id"].(string)
			}
			d := rows[id]
			if d == nil {
				continue
			}
			check, _ := payload["check"].(string)
			kind, _ := payload["kind"].(string)
			d.verdicts[check] = apigen.DecisionVerdict{Check: check, Kind: apigen.DecisionVerdictKind(kind), Seq: ev.Seq, At: ev.Seq}
		case "run.recorded":
			id, _ := payload["decision"].(string)
			if id == "" {
				id = ev.Subject
			}
			d := rows[id]
			if d == nil {
				continue
			}
			check, _ := payload["check"].(string)
			outcome, _ := payload["outcome"].(string)
			errText, _ := payload["error"].(string)
			d.runs[check] = &apigen.DecisionRun{Outcome: apigen.DecisionRunOutcome(outcome), Error: errText}
		case "decision.recorded":
			id := ev.Subject
			if id == "" {
				id, _ = payload["decision_id"].(string)
			}
			d := rows[id]
			if d == nil {
				continue
			}
			if outcome, ok := payload["outcome"].(string); ok && outcome != "" {
				d.outcome = outcome
			}
			if p, ok := payload["passes"].(bool); ok {
				d.passes = p
				d.hasPasses = true
			}
			d.recorded = ev.Seq
		case "signer.settled":
			id := ev.Subject
			if id == "" {
				id, _ = payload["decision_id"].(string)
			}
			d := rows[id]
			if d == nil {
				continue
			}
			c, _ := payload["conclusion"].(string)
			d.settle = &apigen.Settlement{Conclusion: apigen.SettlementConclusion(c), Seq: ev.Seq}
		}
	}
	var best *row
	var bestOrder int64
	for _, id := range ids {
		d := rows[id]
		order := d.openedSeq
		if s := policySeq[d.policyHash]; s > order {
			order = s
		}
		if best == nil || order > bestOrder || (order == bestOrder && d.openedSeq > best.openedSeq) ||
			(order == bestOrder && d.openedSeq == best.openedSeq && d.id > best.id) {
			best = d
			bestOrder = order
		}
	}
	if best == nil {
		return apigen.PRDetail{}, false
	}
	status := apigen.DecisionStatusDeciding
	switch best.outcome {
	case "held":
		status = apigen.DecisionStatusHeld
	case "approved":
		status = apigen.DecisionStatusApproved
	case "pending":
		status = apigen.DecisionStatusPending
	}
	verdicts := make([]apigen.DecisionVerdict, 0, len(best.verdicts))
	for _, v := range best.verdicts {
		if run := best.runs[v.Check]; run != nil {
			r := *run
			v.Run = &r
		}
		verdicts = append(verdicts, v)
	}
	sort.Slice(verdicts, func(i, j int) bool { return verdicts[i].Check < verdicts[j].Check })
	dec := &apigen.Decision{
		DecisionId:  best.id,
		Repo:        Repo,
		Number:      int64(pr),
		HeadSha:     best.head,
		BaseSha:     best.base,
		BaseRef:     best.baseRef,
		PolicyHash:  best.policyHash,
		Status:      status,
		Complete:    true,
		Valid:       true,
		OpenedSeq:   best.openedSeq,
		SnapshotSeq: best.openedSeq,
		Reasons:     &[]apigen.Reason{},
		Verdicts:    verdicts,
		Settlement:  best.settle,
	}
	if best.recorded > 0 {
		seq := best.recorded
		dec.RecordedSeq = &seq
	}
	if best.hasPasses {
		p := best.passes
		dec.Passes = &p
	}
	detail := apigen.PRDetail{
		Owner:    Org,
		Repo:     Repo,
		Number:   int64(pr),
		Current:  latestPolicyHash == "" || best.policyHash == latestPolicyHash,
		Decision: dec,
		Snapshot: &apigen.PRSnapshotSummary{
			Seq: best.openedSeq, HeadSha: best.head, BaseSha: best.base, BaseRef: best.baseRef, Complete: true,
		},
		History: []apigen.DecisionSummary{},
	}
	return detail, true
}

func stagePR3Content(t *testing.T) map[string]any {
	t.Helper()
	finding := LoginFinding()
	output, err := json.Marshal(map[string]any{
		"verdict": map[string]any{
			"verdict": "deny",
			"findings": []map[string]any{{
				"path": finding.Path, "line": finding.Line, "message": finding.Message,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"runs": []map[string]any{{"check": "first-check", "output": string(output)}},
	}
}

func (a *fakeStageApp) snapshot() (posts []string, policies []engine.Policy) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.post...), append([]engine.Policy(nil), a.pols...)
}

func newStageRunner(t *testing.T, ctx context.Context, dir string, feed *testFeed, app *fakeStageApp, w *stageWorld, state *State) (*runner, *syncBuffer) {
	t.Helper()
	var out syncBuffer
	r := &runner{
		opts:    Options{Stack: Stack{Dir: dir}, DecisionTimeout: safetyNet},
		secrets: demo.NewSecretSet(),
		stdout:  &out, stderr: &out,
		n:         NewNarrator(&out),
		client:    app.srv.Client(),
		appURL:    app.srv.URL,
		appOrigin: "http://localhost:20001",
		modelBase: unitModelBase,
		stream:    feed.stream(t),
		state:     state,
		step:      "test",
	}
	if w != nil {
		r.world = w.world
	}
	return r, &out
}

// releasedEvents is a held decision that a person released, in the order the
// gate records it: release.recorded, then the passing decision.recorded, then
// signer.settled.
func releasedEvents(seq int64, pr int, head, base, policyHash, id string, checks map[string]string) ([]apigen.EventRecord, int64) {
	evs, next := testDecisionEvents(seq, pr, head, base, policyHash, id, "held", false, "failure", checks)
	evs = append(evs,
		apigen.EventRecord{
			Seq: next, Type: "release.recorded", Subject: id,
			Payload: map[string]any{"action": map[string]any{
				"action": "release", "org": Org, "repo": Repo, "pr": float64(pr),
				"head": head, "base": base, "decision": id,
			}},
		},
		apigen.EventRecord{
			Seq: next + 1, Type: "decision.recorded", Subject: id,
			Payload: map[string]any{"decision_id": id, "outcome": "held", "passes": true},
		},
		apigen.EventRecord{
			Seq: next + 2, Type: "signer.settled", Subject: id,
			Payload: map[string]any{"decision_id": id, "conclusion": "success"},
		},
	)
	return evs, next + 3
}

func TestS_260_2_RunnerPostsNothingEarlyAndNoReleaseRequest(t *testing.T) {
	ctx := testCtx(t)
	w := newStageWorld(t, ctx)
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	starter := starterUnitPolicy()
	bootstrap := starterPolicyWithRepos(nil)
	feed.add(testPolicyVersion(1, bootstrap), testPersonLinked(2, unitAlice, OwnerLogin))
	dir := t.TempDir()
	state := &State{V: StateVersion, Stage: StageWorld, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID}
	r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
	waitFeedEvents(t, feed, r.stream, 2)

	// Nothing is posted while the starter rules are not signed yet.
	done := make(chan error, 1)
	waiting := &waitCountCtx{Context: ctx}
	go func() { done <- r.runStage(waiting, StageWorld) }()
	waiting.waitForWaits(t, done, 3)
	if posts, _ := app.snapshot(); len(posts) != 0 {
		t.Fatalf("requests before starter rules signed: %v", posts)
	}
	feed.add(testPolicyVersion(3, starter))
	if err := <-done; err != nil {
		t.Fatalf("stageAwaitStarter: %v\n%s", err, out.String())
	}
	if state.Stage != StageStarterSigned || state.PolicyHash != engine.HashPolicy(starter) || state.PersonID != unitAlice {
		t.Fatalf("state after starter rules = %+v", state)
	}
	if len(r.stream.Snapshot()) < 3 {
		t.Fatalf("stream did not receive the starter policy event")
	}

	// Resume from starter_signed and pr1_opened: only bob's PRs are opened.
	if err := r.runStage(ctx, StageStarterSigned); err != nil {
		t.Fatalf("open PR #1: %v\n%s", err, out.String())
	}
	head1 := state.PR1Head
	if err := r.runStage(ctx, StagePR1Opened); err != nil {
		t.Fatalf("open PR #2: %v\n%s", err, out.String())
	}
	head2 := state.PR2Head
	if state.PR1Head != head1 || state.PR2 != 2 || state.PR2Head != head2 {
		t.Fatalf("PR state = %+v", state)
	}
	w.assertPRCount(ctx, 2)

	// Decisions already present: the stage passes at once.
	hash := engine.HashPolicy(starter)
	id1 := strings.Repeat("1", 64)
	id2 := strings.Repeat("2", 64)
	evs1, next := testDecisionEvents(4, 1, head1, w.baseSHA, hash, id1, "held", false, "failure", map[string]string{"ci-workflow-edits": "deny"})
	evs2, _ := testDecisionEvents(next, 2, head2, w.baseSHA, hash, id2, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
	feed.add(append(evs1, evs2...)...)
	w.postCheckRun(ctx, head1, "failure", id1)
	w.postCheckRun(ctx, head2, "success", id2)
	if err := r.runStage(ctx, StagePR2Opened); err != nil {
		t.Fatalf("await PRs: %v\n%s", err, out.String())
	}
	if state.Stage != StagePRSSettled {
		t.Fatalf("stage = %q, want %q", state.Stage, StagePRSSettled)
	}
	if err := r.runStage(ctx, StagePRSSettled); err != nil {
		t.Fatalf("refused merge: %v\n%s", err, out.String())
	}
	if state.Stage != StageMergeRefused {
		t.Fatalf("stage = %q, want %q", state.Stage, StageMergeRefused)
	}
	if posts, _ := app.snapshot(); len(posts) != 0 {
		t.Errorf("mc play posted requests before the release was started in the browser: %v", posts)
	}
	if !strings.Contains(out.String(), "GitHub refuses (HTTP 405)") {
		t.Errorf("output missing refused merge line:\n%s", out.String())
	}
}

func TestS_260_3_ResumeFromEveryStageRepeatsNothing(t *testing.T) {
	starter := starterUnitPolicy()
	starterHash := engine.HashPolicy(starter)
	aiPolicy, err := BuildAICheckPolicy(starter, unitModelBase)
	if err != nil {
		t.Fatal(err)
	}
	aiHash := engine.HashPolicy(aiPolicy)

	rows := []struct {
		name  string
		stage string
		run   func(t *testing.T, ctx context.Context)
	}{
		{
			name: "world passes already satisfied starter rules at once", stage: StageWorld,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				feed.add(testPolicyVersion(1, starter), testPersonLinked(2, unitAlice, OwnerLogin))
				state := &State{V: StateVersion, Stage: StageWorld, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				waitFeedEvents(t, feed, r.stream, 2)
				counted := &waitCountCtx{Context: ctx}
				if err := r.runStage(counted, StageWorld); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				if n := counted.waits.Load(); n != 0 {
					t.Errorf("already satisfied stage waited %d times", n)
				}
				if state.Stage != StageStarterSigned {
					t.Errorf("stage = %q, want %q", state.Stage, StageStarterSigned)
				}
				w.assertPRCount(ctx, 0)
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "starter_signed opens only PR #1", stage: StageStarterSigned,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				state := &State{V: StateVersion, Stage: StageStarterSigned, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PersonID: unitAlice, PolicyHash: starterHash, StarterHash: starterHash}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				if err := r.runStage(ctx, StageStarterSigned); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				w.assertPRCount(ctx, 1)
				if state.Stage != StagePR1Opened || state.PR1 != 1 || state.PR1Head == "" {
					t.Errorf("state = %+v", state)
				}
				if strings.Contains(out.String(), "opened PR #2") {
					t.Errorf("unexpected PR #2 line: %s", out.String())
				}
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "pr1_opened opens only PR #2 and keeps PR #1", stage: StagePR1Opened,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				head1 := w.pushPR(ctx, 1)
				state := &State{V: StateVersion, Stage: StagePR1Opened, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, PR1: 1, PR1Head: head1}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				if err := r.runStage(ctx, StagePR1Opened); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				w.assertPRCount(ctx, 2)
				if state.Stage != StagePR2Opened || state.PR2 != 2 || state.PR1Head != head1 {
					t.Errorf("state = %+v", state)
				}
				if strings.Contains(out.String(), "opened PR #1") || strings.Contains(out.String(), "bob/ci-cache") {
					t.Errorf("resumed run repeated PR #1:\n%s", out.String())
				}
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "pr2_opened passes on already settled decisions", stage: StagePR2Opened,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				head1 := w.pushPR(ctx, 1)
				head2 := w.pushPR(ctx, 2)
				id1 := strings.Repeat("1", 64)
				id2 := strings.Repeat("2", 64)
				evs1, next := testDecisionEvents(1, 1, head1, w.baseSHA, starterHash, id1, "held", false, "failure", map[string]string{"ci-workflow-edits": "deny"})
				evs2, _ := testDecisionEvents(next, 2, head2, w.baseSHA, starterHash, id2, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
				feed.add(append(evs1, evs2...)...)
				w.postCheckRun(ctx, head1, "failure", id1)
				w.postCheckRun(ctx, head2, "success", id2)
				state := &State{V: StateVersion, Stage: StagePR2Opened, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, PR1: 1, PR1Head: head1, PR2: 2, PR2Head: head2}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				waitFeedEvents(t, feed, r.stream, len(evs1)+len(evs2))
				if err := r.runStage(ctx, StagePR2Opened); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				if n := len(app.prReadTimes()); n != 2 {
					t.Errorf("getPR calls = %d, want one for each already settled decision", n)
				}
				if state.Stage != StagePRSSettled || state.PR1DecisionID != id1 || state.PR2DecisionID != id2 {
					t.Errorf("state = %+v", state)
				}
				if !strings.Contains(out.String(), "watch the terminal for GitHub refusing to merge PR #1.") {
					t.Errorf("output missing refused-merge next line:\n%s", out.String())
				}
				w.assertPRCount(ctx, 2)
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "prs_settled tries the refused merge only", stage: StagePRSSettled,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				head1 := w.pushPR(ctx, 1)
				state := &State{V: StateVersion, Stage: StagePRSSettled, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, PR1: 1, PR1Head: head1}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				if err := r.runStage(ctx, StagePRSSettled); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				if state.Stage != StageMergeRefused {
					t.Errorf("stage = %q, want %q", state.Stage, StageMergeRefused)
				}
				if got := w.mainSHA(ctx); got != w.baseSHA {
					t.Errorf("main moved to %s after refused merge", got)
				}
				pr, err := w.bob.GetPR(ctx, Org, Repo, 1)
				if err != nil || pr.Merged {
					t.Errorf("PR #1 merged=%v err=%v after refused merge", pr.Merged, err)
				}
				if !strings.Contains(out.String(), "GitHub refuses (HTTP 405)") {
					t.Errorf("output missing refusal:\n%s", out.String())
				}
				w.assertPRCount(ctx, 1)
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "merge_refused follows the release to the merge", stage: StageMergeRefused,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				head1 := w.pushPR(ctx, 1)
				id1 := strings.Repeat("1", 64)
				evs, _ := releasedEvents(1, 1, head1, w.baseSHA, starterHash, id1, map[string]string{"ci-workflow-edits": "deny"})
				feed.add(evs...)
				w.postCheckRun(ctx, head1, "success", id1)
				state := &State{V: StateVersion, Stage: StageMergeRefused, Org: Org, Repo: Repo, WorldReady: true, BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, PR1: 1, PR1Head: head1, PR1DecisionID: id1}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				waitFeedEvents(t, feed, r.stream, len(evs))
				if err := r.runStage(ctx, StageMergeRefused); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				if state.Stage != StagePR1Merged || state.PR1MergeSHA == "" {
					t.Errorf("state = %+v", state)
				}
				pr, err := w.bob.GetPR(ctx, Org, Repo, 1)
				if err != nil || !pr.Merged || pr.MergeCommitSHA != state.PR1MergeSHA {
					t.Errorf("PR #1 = %+v err=%v, want merged at %s", pr, err, state.PR1MergeSHA)
				}
				if got := w.mainSHA(ctx); got != state.PR1MergeSHA {
					t.Errorf("main = %s, want merge %s", got, state.PR1MergeSHA)
				}
				if !strings.Contains(out.String(), "Bob merges PR #1 again. GitHub accepts (HTTP 200)") {
					t.Errorf("output missing merge line:\n%s", out.String())
				}
				w.assertPRCount(ctx, 1)
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "pr1_merged posts one AI proposal", stage: StagePR1Merged,
			run: func(t *testing.T, ctx context.Context) {
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				feed.add(testPolicyVersion(1, starter))
				state := &State{V: StateVersion, Stage: StagePR1Merged, Org: Org, Repo: Repo, WorldReady: true, PolicyHash: starterHash, StarterHash: starterHash, PR1: 1, PR1MergeSHA: strings.Repeat("a", 40)}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, nil, state)
				waitFeedEvents(t, feed, r.stream, 1)
				if err := r.runStage(ctx, StagePR1Merged); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				posts, policies := app.snapshot()
				if len(posts) != 1 || posts[0] != "POST /v1/proposals" {
					t.Errorf("posts = %v, want one proposal", posts)
				}
				if len(policies) != 1 || !policyHasCheck(policies[0], "first-check") {
					t.Errorf("posted policy = %+v, want first-check", policies)
				}
				if state.Stage != StageAIProposed || state.AIProposalID == "" || state.AIProposalURL == "" || state.AIProposalExpiry == "" {
					t.Errorf("state = %+v", state)
				}
				if !strings.Contains(out.String(), "Step 8: proposed") {
					t.Errorf("output missing step 8 line:\n%s", out.String())
				}
			},
		},
		{
			name: "ai_proposed passes when first-check already applied", stage: StageAIProposed,
			run: func(t *testing.T, ctx context.Context) {
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				feed.add(testPolicyVersion(1, aiPolicy))
				state := &State{
					V: StateVersion, Stage: StageAIProposed, Org: Org, Repo: Repo, WorldReady: true,
					PolicyHash: starterHash, AIProposalID: strings.Repeat("0", 32), AIProposalURL: "http://localhost:20001/proposals/x",
					AIProposalExpiry: time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, nil, state)
				waitFeedEvents(t, feed, r.stream, 1)
				if err := r.runStage(ctx, StageAIProposed); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				if state.Stage != StageAIApplied || state.PolicyHash != aiHash {
					t.Errorf("state = %+v, want ai_applied %s", state, aiHash)
				}
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none (proposal not repeated)", posts)
				}
			},
		},
		{
			name: "ai_applied opens only PR #3", stage: StageAIApplied,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				head1 := w.pushPR(ctx, 1)
				head2 := w.pushPR(ctx, 2)
				state := &State{
					V: StateVersion, Stage: StageAIApplied, Org: Org, Repo: Repo, WorldReady: true,
					BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: aiHash,
					PR1: 1, PR1Head: head1, PR2: 2, PR2Head: head2,
				}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
				if err := r.runStage(ctx, StageAIApplied); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				w.assertPRCount(ctx, 3)
				if state.Stage != StagePR3Opened || state.PR3 != 3 || state.PR3Head == "" || state.PR1Head != head1 || state.PR2Head != head2 {
					t.Errorf("state = %+v", state)
				}
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "pr3_opened settles on the recorded finding", stage: StagePR3Opened,
			run: func(t *testing.T, ctx context.Context) {
				w := newStageWorld(t, ctx)
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				head1 := w.pushPR(ctx, 1)
				_ = w.pushPR(ctx, 2)
				head3 := w.pushPR(ctx, 3)
				id3 := strings.Repeat("3", 64)
				base := w.baseSHA
				evs, _ := testDecisionEvents(1, 3, head3, base, aiHash, id3, "held", false, "failure", map[string]string{"ci-workflow-edits": "pass", "first-check": "deny"})
				feed.add(evs...)
				w.postCheckRun(ctx, head3, "failure", id3)
				state := &State{
					V: StateVersion, Stage: StagePR3Opened, Org: Org, Repo: Repo, WorldReady: true,
					BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: aiHash, PR1MergeSHA: base,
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
				want := LoginFinding()
				for _, wantLine := range []string{
					fmt.Sprintf("AI check on PR #3: %s line %d: %s", want.Path, want.Line, want.Message),
					"Step 9 complete",
				} {
					if !strings.Contains(out.String(), wantLine) {
						t.Errorf("output missing %q:\n%s", wantLine, out.String())
					}
				}
				w.assertPRCount(ctx, 3)
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
		{
			name: "pr4_merged does nothing", stage: StagePR4Merged,
			run: func(t *testing.T, ctx context.Context) {
				feed := newTestFeed(t)
				app := newFakeStageApp(t, feed)
				state := &State{V: StateVersion, Stage: StagePR4Merged, Org: Org, Repo: Repo, WorldReady: true}
				dir := t.TempDir()
				r, out := newStageRunner(t, ctx, dir, feed, app, nil, state)
				if err := r.runStage(ctx, StagePR4Merged); err != nil {
					t.Fatalf("runStage: %v\n%s", err, out.String())
				}
				if state.Stage != StagePR4Merged {
					t.Errorf("stage = %q, want unchanged", state.Stage)
				}
				if posts, _ := app.snapshot(); len(posts) != 0 {
					t.Errorf("posts = %v, want none", posts)
				}
			},
		},
	}
	if len(rows) != 11 {
		t.Fatalf("table has %d rows, want one per part 1 stage (11)", len(rows))
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) { row.run(t, testCtx(t)) })
	}
}

func TestS_260_5_ReleaseBeforeRefusedAttemptAndNoReleaseFailure(t *testing.T) {
	starterHash := engine.HashPolicy(starterUnitPolicy())

	t.Run("releasing before the refused attempt skips the attempt", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		id1 := strings.Repeat("1", 64)
		evs, _ := releasedEvents(1, 1, head1, w.baseSHA, starterHash, id1, map[string]string{"ci-workflow-edits": "deny"})
		feed.add(evs...)
		state := &State{
			V: StateVersion, Stage: StagePRSSettled, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, StarterHash: starterHash,
			PR1: 1, PR1Head: head1, PR1DecisionID: id1,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, len(evs))
		if err := r.runStage(ctx, StagePRSSettled); err != nil {
			t.Fatalf("runStage: %v\n%s", err, out.String())
		}
		if state.Stage != StageMergeRefused {
			t.Errorf("stage = %q, want %q", state.Stage, StageMergeRefused)
		}
		if got := w.mainSHA(ctx); got != w.baseSHA {
			t.Errorf("main moved to %s; the refused attempt should have been skipped", got)
		}
		if !strings.Contains(out.String(), "already released before") {
			t.Errorf("output missing skip line:\n%s", out.String())
		}
	})

	t.Run("a 200 without a release fails loudly", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		id1 := strings.Repeat("1", 64)
		w.postCheckRun(ctx, head1, "success", id1)
		state := &State{
			V: StateVersion, Stage: StagePRSSettled, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash,
			PR1: 1, PR1Head: head1, PR1DecisionID: id1,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		err := r.runStage(ctx, StagePRSSettled)
		if err == nil || !strings.Contains(err.Error(), "no release.recorded event appeared") {
			t.Fatalf("runStage = %v, want a loud no-release failure\n%s", err, out.String())
		}
		if state.Stage != StagePRSSettled || state.PR1MergeSHA != "" {
			t.Errorf("state advanced on a merge without release: %+v", state)
		}
	})
}

func TestS_260_8_RunnerFollowsNewDecisionForSameHeadToMerge(t *testing.T) {
	ctx := testCtx(t)
	w := newStageWorld(t, ctx)
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	head1 := w.pushPR(ctx, 1)
	id1 := strings.Repeat("1", 64)
	id2 := strings.Repeat("2", 64)
	oldHash := engine.HashPolicy(starterUnitPolicy())
	newHash := strings.Repeat("e", 64)
	newBase := strings.Repeat("d", 40)

	evs1, next := releasedEvents(1, 1, head1, w.baseSHA, oldHash, id1, map[string]string{"ci-workflow-edits": "deny"})
	newOpen := apigen.EventRecord{
		Seq: next, Type: "decision.opened", Subject: id2,
		Payload: map[string]any{
			"decision_id": id2, "pr": float64(1),
			"key": map[string]any{"org": Org, "repo": Repo, "head": head1, "base": newBase, "policy_hash": newHash},
		},
	}
	feed.add(append(evs1, newOpen)...)
	state := &State{
		V: StateVersion, Stage: StageMergeRefused, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: newHash,
		PR1: 1, PR1Head: head1, PR1DecisionID: id1,
	}
	dir := t.TempDir()
	r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
	waitFeedEvents(t, feed, r.stream, len(evs1)+1)

	done := make(chan error, 1)
	go func() { done <- r.runStage(ctx, StageMergeRefused) }()
	// The old released decision is superseded by the new decision for the same
	// head, which is not released yet: mc play must wait, not merge. An event
	// that changes nothing makes it ask again, after it acted on that answer.
	app.waitPRReads(t, 1)
	feed.add(testPersonLinked(next+1, unitAlice, OwnerLogin))
	app.waitPRReads(t, 2)
	if n := len(w.github.mergeAttempts()); n != 0 {
		t.Fatalf("merge attempts before the new decision was released = %d, want 0", n)
	}
	if got := w.mainSHA(ctx); got != w.baseSHA {
		t.Fatalf("merged using the superseded decision: main moved to %s", got)
	}
	wantRunning(t, out, done)

	// Release the new decision and post its success check run.
	w.postCheckRun(ctx, head1, "success", id2)
	seq := next + 2
	feed.add(
		apigen.EventRecord{Seq: seq, Type: "verdict.recorded", Subject: id2, Payload: map[string]any{"decision_id": id2, "check": "ci-workflow-edits", "kind": "deny"}},
		apigen.EventRecord{Seq: seq + 2, Type: "decision.recorded", Subject: id2, Payload: map[string]any{"decision_id": id2, "outcome": "held", "passes": true}},
		apigen.EventRecord{Seq: seq + 3, Type: "signer.settled", Subject: id2, Payload: map[string]any{"decision_id": id2, "conclusion": "success"}},
		apigen.EventRecord{Seq: seq + 1, Type: "release.recorded", Subject: id2, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(1),
			"head": head1, "base": newBase, "decision": id2,
		}}},
	)
	if err := <-done; err != nil {
		t.Fatalf("runStage after new release: %v\n%s", err, out.String())
	}
	if state.Stage != StagePR1Merged || state.PR1MergeSHA == "" {
		t.Errorf("state = %+v, want pr1_merged with merge sha", state)
	}
	if got := w.mainSHA(ctx); got != state.PR1MergeSHA {
		t.Errorf("main = %s, want merge %s", got, state.PR1MergeSHA)
	}
	if !strings.Contains(out.String(), "Bob merges PR #1 again. GitHub accepts (HTTP 200)") {
		t.Errorf("output missing merge line:\n%s", out.String())
	}
}

func TestS_260_17_PolicyRollbackReleaseOfEarlierDecisionMerges(t *testing.T) {
	ctx := testCtx(t)
	w := newStageWorld(t, ctx)
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	head1 := w.pushPR(ctx, 1)
	policyA := starterUnitPolicy()
	hashA := engine.HashPolicy(policyA)
	policyB := starterUnitPolicy()
	policyB.Release.RequestTTLSeconds = 7200
	hashB := engine.HashPolicy(policyB)
	if hashA == hashB {
		t.Fatal("policy A and B hashes are equal")
	}
	idA := strings.Repeat("a", 64)
	idB := strings.Repeat("b", 64)
	seq := int64(1)
	feed.add(testPolicyVersion(seq, policyA))
	seq++
	evsA, next := testDecisionEvents(seq, 1, head1, w.baseSHA, hashA, idA, "held", false, "failure", map[string]string{"ci-workflow-edits": "deny"})
	seq = next
	feed.add(evsA...)
	feed.add(testPolicyVersion(seq, policyB))
	seq++
	evsB, next := testDecisionEvents(seq, 1, head1, w.baseSHA, hashB, idB, "held", false, "failure", map[string]string{"ci-workflow-edits": "deny"})
	seq = next
	feed.add(evsB...)
	// Roll the rules back to A, then release the existing decision A.
	feed.add(testPolicyVersion(seq, policyA))
	seq++
	feed.add(
		apigen.EventRecord{Seq: seq + 1, Type: "decision.recorded", Subject: idA, Payload: map[string]any{"decision_id": idA, "outcome": "held", "passes": true}},
		apigen.EventRecord{Seq: seq + 2, Type: "signer.settled", Subject: idA, Payload: map[string]any{"decision_id": idA, "conclusion": "success"}},
		apigen.EventRecord{Seq: seq, Type: "release.recorded", Subject: idA, Payload: map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(1),
			"head": head1, "base": w.baseSHA, "decision": idA,
		}}},
	)
	w.postCheckRun(ctx, head1, "success", idA)
	state := &State{
		V: StateVersion, Stage: StageMergeRefused, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: hashA, StarterHash: hashA,
		PR1: 1, PR1Head: head1, PR1DecisionID: idA,
	}
	dir := t.TempDir()
	r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
	waitFeedEvents(t, feed, r.stream, int(seq)+2)
	if err := r.runStage(ctx, StageMergeRefused); err != nil {
		t.Fatalf("runStage: %v\n%s", err, out.String())
	}
	if state.Stage != StagePR1Merged || state.PR1MergeSHA == "" {
		t.Errorf("state = %+v, want pr1_merged after the rollback release", state)
	}
	pr, err := w.bob.GetPR(ctx, Org, Repo, 1)
	if err != nil || !pr.Merged || pr.MergeCommitSHA != state.PR1MergeSHA {
		t.Errorf("PR #1 = %+v err=%v, want merged at %s", pr, err, state.PR1MergeSHA)
	}
	if got := w.mainSHA(ctx); got != state.PR1MergeSHA {
		t.Errorf("main = %s, want merge commit %s", got, state.PR1MergeSHA)
	}
	for _, want := range []string{
		"Bob merges PR #1 again. GitHub accepts (HTTP 200). main is now ",
		"Step 7 complete: PR #1 is released and merged; main is now ",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, out.String())
		}
	}
	if posts, _ := app.snapshot(); len(posts) != 0 {
		t.Errorf("posts = %v, want none", posts)
	}
}

func TestS_260_19_MergeWithoutReleaseRequiresChangedRules(t *testing.T) {
	starterHash := engine.HashPolicy(starterUnitPolicy())

	t.Run("refused-attempt stage fails loudly under the unchanged starter policy", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		id1 := strings.Repeat("1", 64)
		feed.add(testPolicyVersion(1, starterUnitPolicy()))
		evs, _ := testDecisionEvents(2, 1, head1, w.baseSHA, starterHash, id1, "held", true, "success", map[string]string{"ci-workflow-edits": "deny"})
		feed.add(evs...)
		w.postCheckRun(ctx, head1, "success", id1)
		state := &State{
			V: StateVersion, Stage: StagePRSSettled, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, StarterHash: starterHash,
			PR1: 1, PR1Head: head1, PR1DecisionID: id1,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, 1+len(evs))
		err := r.runStage(ctx, StagePRSSettled)
		if err == nil || !strings.Contains(err.Error(), "no release.recorded event appeared") || !strings.Contains(err.Error(), "rules never changed from the starter policy") {
			t.Fatalf("runStage = %v, want a loud unchanged-rules no-release failure\n%s", err, out.String())
		}
		if state.Stage != StagePRSSettled || state.PR1MergeSHA != "" {
			t.Errorf("state advanced on a merge without release: %+v", state)
		}
	})

	t.Run("later merge stage fails loudly under the unchanged starter policy", func(t *testing.T) {
		ctx := testCtx(t)
		w := newStageWorld(t, ctx)
		feed := newTestFeed(t)
		app := newFakeStageApp(t, feed)
		head1 := w.pushPR(ctx, 1)
		id1 := strings.Repeat("1", 64)
		feed.add(testPolicyVersion(1, starterUnitPolicy()))
		evs, _ := testDecisionEvents(2, 1, head1, w.baseSHA, starterHash, id1, "approved", true, "success", map[string]string{"ci-workflow-edits": "pass"})
		feed.add(evs...)
		w.postCheckRun(ctx, head1, "success", id1)
		state := &State{
			V: StateVersion, Stage: StageMergeRefused, Org: Org, Repo: Repo, WorldReady: true,
			BaseSHA: w.baseSHA, RulesetID: w.rulesetID, PolicyHash: starterHash, StarterHash: starterHash,
			PR1: 1, PR1Head: head1, PR1DecisionID: id1,
		}
		dir := t.TempDir()
		r, out := newStageRunner(t, ctx, dir, feed, app, w, state)
		waitFeedEvents(t, feed, r.stream, 1+len(evs))
		err := r.runStage(ctx, StageMergeRefused)
		if err == nil || !strings.Contains(err.Error(), "no release.recorded event appeared") || !strings.Contains(err.Error(), "rules never changed from the starter policy") {
			t.Fatalf("runStage = %v, want a loud unchanged-rules no-release failure\n%s", err, out.String())
		}
		if state.Stage != StageMergeRefused || state.PR1MergeSHA != "" {
			t.Errorf("state advanced on a merge without release: %+v", state)
		}
	})
}

func TestS_260_20_RepoRemovedMessageOnDecisionTimeout(t *testing.T) {
	ctx := testCtx(t)
	feed := newTestFeed(t)
	app := newFakeStageApp(t, feed)
	feed.add(testPolicyVersion(1, starterPolicyWithRepos(nil)))
	state := &State{
		V: StateVersion, Stage: StagePR3Opened, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: strings.Repeat("a", 40), RulesetID: 1, PolicyHash: strings.Repeat("b", 64),
		PR1: 1, PR1Head: strings.Repeat("c", 40), PR1MergeSHA: strings.Repeat("a", 40),
		PR3: 3, PR3Head: strings.Repeat("d", 40),
	}
	dir := t.TempDir()
	r, out := newStageRunner(t, ctx, dir, feed, app, nil, state)
	r.opts.DecisionTimeout = 150 * time.Millisecond
	waitFeedEvents(t, feed, r.stream, 1)
	err := r.runStage(ctx, StagePR3Opened)
	if err == nil || !strings.Contains(err.Error(), "no longer lists acme/storefront in repos") || !strings.Contains(err.Error(), "add acme/storefront back to the rules") {
		t.Fatalf("runStage = %v, want a clear message to add acme/storefront back\n%s", err, out.String())
	}
}
