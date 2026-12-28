package play

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/firstcheck"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

const unitAlice = "per_0102030405060708090a0b0c0d0e0f10"

const unitModelBase = "http://127.0.0.1:24567/v1"

func starterPolicyWithRepos(repos []string) engine.Policy {
	quorum := 1
	enrollDelay := 0
	return engine.Policy{
		Checks: []engine.Check{{ID: "ci-workflow-edits", Mode: engine.ModeRequired, Weight: 1}},
		Thresholds: map[engine.ChangeClass]engine.Thresholds{
			engine.ClassOrdinary:   {Hold: 1, Pass: 1},
			engine.ClassSensitive:  {Hold: 1, Pass: 1},
			engine.ClassPrivileged: {Hold: 1, Pass: 1},
		},
		ClassPaths: map[engine.ChangeClass][]string{
			engine.ClassPrivileged: {".github/workflows"},
		},
		Repos: append([]string(nil), repos...),
		Release: engine.ReleaseRule{
			Required:            1,
			Approvers:           []string{unitAlice},
			AllowInitiators:     false,
			AllowSyncedPasskeys: true,
			AAGUIDs:             []string{},
		},
		Governance: &engine.Governance{
			Admins:                 []string{unitAlice},
			AdminQuorum:            &quorum,
			EnrollmentDelaySeconds: &enrollDelay,
		},
	}
}

func starterUnitPolicy() engine.Policy {
	return starterPolicyWithRepos([]string{Org + "/" + Repo})
}

func testPolicyVersion(seq int64, p engine.Policy) apigen.EventRecord {
	return apigen.EventRecord{
		Seq:     seq,
		Type:    "policy.version",
		Subject: engine.HashPolicy(p),
		Payload: map[string]any{"policy": p},
	}
}

func testPersonLinked(seq int64, personID, login string) apigen.EventRecord {
	return apigen.EventRecord{
		Seq:     seq,
		Type:    "person.github_linked",
		Subject: personID,
		Payload: map[string]any{"person_id": personID, "github_login": login, "github_id": float64(1)},
	}
}

// testFeed is a mutable SSE event feed for stage tests: tests append events
// and every open stream receives them in sequence.
type testFeed struct {
	mu     sync.Mutex
	events []apigen.EventRecord
	notify chan struct{}
	// lag holds each new batch of events back from the stream, as the real
	// server does by refreshing it once a second; snapshot is never behind.
	lag time.Duration
	srv *httptest.Server
}

func newTestFeed(t *testing.T) *testFeed {
	t.Helper()
	f := &testFeed{notify: make(chan struct{}, 1)}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *testFeed) add(events ...apigen.EventRecord) {
	f.mu.Lock()
	f.events = append(f.events, events...)
	sort.SliceStable(f.events, func(i, j int) bool { return f.events[i].Seq < f.events[j].Seq })
	f.mu.Unlock()
	select {
	case f.notify <- struct{}{}:
	default:
	}
}

func (f *testFeed) snapshot() []apigen.EventRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]apigen.EventRecord(nil), f.events...)
}

func (f *testFeed) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/events" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	sent := 0
	for {
		f.mu.Lock()
		evs := append([]apigen.EventRecord(nil), f.events...)
		lag := f.lag
		f.mu.Unlock()
		if lag > 0 && sent < len(evs) {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(lag):
			}
		}
		for sent < len(evs) {
			data, err := json.Marshal(evs[sent])
			if err != nil {
				return
			}
			fmt.Fprintf(w, "id: %d\ndata: %s\n\n", evs[sent].Seq, data)
			sent++
		}
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
			return
		case <-f.notify:
		}
	}
}

func (f *testFeed) stream(t *testing.T) *demo.EventStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s, err := demo.StartEventStream(ctx, f.srv.URL, "test-read-token")
	if err != nil {
		t.Fatalf("StartEventStream: %v", err)
	}
	t.Cleanup(s.Close)
	return s
}

func waitFeedEvents(t *testing.T, feed *testFeed, stream *demo.EventStream, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if len(stream.Snapshot()) >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream saw %d events, want %d", len(stream.Snapshot()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestS_260_7_BuildAICheckPolicyChangesOnlyChecksModelsAndPass(t *testing.T) {
	current := starterUnitPolicy()
	current.Models = map[string]engine.ModelEndpoint{
		"keep-model": {
			Provider: engine.ProviderOpenAICompatible,
			Model:    "keep",
			BaseURL:  "http://127.0.0.1:1234/v1",
			KeyName:  "model_api_key",
			Limits:   engine.ModelLimits{ContextTokens: 1000, MaxOutputTokens: 100},
			Capability: engine.CapabilityProfile{
				V: 1, StructuredOutputTier: 1, Refusals: "error",
			},
		},
	}
	if err := engine.ValidatePolicy(current); err != nil {
		t.Fatalf("current starter policy invalid: %v", err)
	}
	before, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	next, err := BuildAICheckPolicy(current, unitModelBase)
	if err != nil {
		t.Fatalf("BuildAICheckPolicy: %v", err)
	}
	after, err := json.Marshal(current)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("BuildAICheckPolicy mutated the current policy")
	}
	if err := engine.ValidatePolicy(next); err != nil {
		t.Fatalf("AI check policy invalid: %v", err)
	}
	if got := engine.HashPolicy(next); got == "" || got == engine.HashPolicy(current) {
		t.Errorf("policy hash = %q, want changed non-empty hash", got)
	}
	if len(next.Checks) != len(current.Checks)+1 {
		t.Fatalf("checks = %d, want %d", len(next.Checks), len(current.Checks)+1)
	}
	for i, check := range current.Checks {
		if !reflect.DeepEqual(next.Checks[i], check) {
			t.Errorf("existing check %d changed: %+v, want %+v", i, next.Checks[i], check)
		}
	}
	first := next.Checks[len(next.Checks)-1]
	if first.ID != firstcheck.CheckID || first.Mode != engine.ModeRequired || first.Weight != 1 || first.Kind != engine.CheckKindLLM {
		t.Errorf("first-check = %+v, want required weight-1 llm first-check", first)
	}
	if first.LLM == nil || first.LLM.Prompt != firstcheck.PromptText() || first.LLM.Model != ModelRef {
		t.Errorf("first-check llm = %+v, want production prompt on %s", first.LLM, ModelRef)
	}
	for _, class := range []engine.ChangeClass{engine.ClassOrdinary, engine.ClassSensitive, engine.ClassPrivileged} {
		got, want := next.Thresholds[class], current.Thresholds[class]
		if got.Pass != 2 {
			t.Errorf("%s pass threshold = %d, want 2", class, got.Pass)
		}
		if got.Hold != want.Hold {
			t.Errorf("%s hold threshold = %d, want unchanged %d", class, got.Hold, want.Hold)
		}
	}
	ep, ok := next.Models[ModelRef]
	if !ok {
		t.Fatalf("models missing %q", ModelRef)
	}
	if ep.Provider != engine.ProviderOpenAICompatible || ep.Model != ModelName || ep.BaseURL != unitModelBase ||
		ep.KeyName != ModelKeyName || ep.Price.InputMicrosPerMTok != 0 || ep.Price.OutputMicrosPerMTok != 0 ||
		ep.Limits.ContextTokens != 128000 || ep.Limits.MaxOutputTokens != 4096 ||
		ep.Capability.V != 1 || ep.Capability.StructuredOutputTier != 1 || ep.Capability.Refusals != "error" {
		t.Errorf("model endpoint = %+v, want the loopback fake model config", ep)
	}
	if keep, ok := next.Models["keep-model"]; !ok || !reflect.DeepEqual(keep, current.Models["keep-model"]) {
		t.Errorf("existing model entry changed: %+v", next.Models)
	}

	// Everything outside checks, models and the pass threshold is identical.
	normalize := func(p engine.Policy) map[string]any {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "checks")
		delete(m, "models")
		thresholds, _ := m["thresholds"].(map[string]any)
		for _, v := range thresholds {
			if th, ok := v.(map[string]any); ok {
				th["pass"] = float64(2)
			}
		}
		return m
	}
	if w, g := normalize(current), normalize(next); !reflect.DeepEqual(w, g) {
		t.Errorf("fields outside checks/models/pass changed:\n got %#v\nwant %#v", g, w)
	}

	if _, err := BuildAICheckPolicy(current, ""); err == nil {
		t.Error("BuildAICheckPolicy accepted an empty model URL")
	}
	applied := next
	if _, err := BuildAICheckPolicy(applied, unitModelBase); err == nil {
		t.Error("BuildAICheckPolicy accepted a policy that already has first-check")
	}
}

func TestS_260_2_NoPostBeforeStarterSigned(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		http.Error(w, "unexpected request", http.StatusInternalServerError)
	}))
	defer srv.Close()

	feed := newTestFeed(t)
	stream := feed.stream(t)
	bootstrap := starterPolicyWithRepos(nil)
	feed.add(testPolicyVersion(1, bootstrap), testPersonLinked(2, unitAlice, OwnerLogin))
	waitFeedEvents(t, feed, stream, 2)

	dir := t.TempDir()
	var out bytes.Buffer
	r := &runner{
		opts:    Options{Stack: Stack{Dir: dir}},
		secrets: demo.NewSecretSet(),
		stdout:  &out, stderr: &out,
		n:         NewNarrator(&out),
		client:    srv.Client(),
		appURL:    srv.URL,
		appOrigin: "http://localhost:20001",
		stream:    stream,
		state:     &State{V: StateVersion, Org: Org, Repo: Repo, WorldReady: true, Stage: StageWorld},
		step:      "test",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err := r.stageAwaitStarter(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("stageAwaitStarter = %v, want deadline exceeded while waiting", err)
	}
	mu.Lock()
	got := append([]string(nil), requests...)
	mu.Unlock()
	if len(got) != 0 {
		t.Errorf("mc play made requests before starter rules were signed: %v", got)
	}
	if r.state.Stage != StageWorld {
		t.Errorf("stage = %q, want unchanged %q", r.state.Stage, StageWorld)
	}
	if _, err := os.Stat(StatePath(dir)); !os.IsNotExist(err) {
		t.Errorf("stageAwaitStarter wrote state before the starter rules were signed: %v", err)
	}
}

func TestS_260_6_AICheckProposalRebuildAndNoRepeat(t *testing.T) {
	starter := starterUnitPolicy()
	modelBase := unitModelBase
	aiPolicy, err := BuildAICheckPolicy(starter, modelBase)
	if err != nil {
		t.Fatalf("BuildAICheckPolicy: %v", err)
	}
	aiHash := engine.HashPolicy(aiPolicy)

	type proposalServer struct {
		srv    *httptest.Server
		count  atomic.Int32
		mu     sync.Mutex
		posted []engine.Policy
	}
	posts := func(p *proposalServer) int { return int(p.count.Load()) }
	lastPosted := func(p *proposalServer) []engine.Policy {
		p.mu.Lock()
		defer p.mu.Unlock()
		return append([]engine.Policy(nil), p.posted...)
	}
	newServer := func(t *testing.T, feed *testFeed) *proposalServer {
		t.Helper()
		p := &proposalServer{}
		p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/events" {
				serveEventsPage(w, feed.snapshot())
				return
			}
			if r.Method != http.MethodPost || r.URL.Path != "/v1/proposals" {
				http.Error(w, "unexpected", http.StatusNotFound)
				return
			}
			var body struct {
				Action struct {
					Type   string        `json:"type"`
					Policy engine.Policy `json:"policy"`
				} `json:"action"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			if body.Action.Type != "policy.change" {
				http.Error(w, "bad action", http.StatusBadRequest)
				return
			}
			n := p.count.Add(1)
			p.mu.Lock()
			p.posted = append(p.posted, body.Action.Policy)
			p.mu.Unlock()
			id := fmt.Sprintf("prp_%032x", n)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"proposal_id": id,
				"approve_url": "/proposals/" + id,
				"expires_at":  time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		}))
		t.Cleanup(p.srv.Close)
		return p
	}

	t.Run("expired proposal is rebuilt from the new current policy", func(t *testing.T) {
		feed := newTestFeed(t)
		srvp := newServer(t, feed)
		stream := feed.stream(t)
		changed := starterPolicyWithRepos([]string{Org + "/" + Repo, "acme/other"})
		feed.add(testPolicyVersion(1, changed))
		waitFeedEvents(t, feed, stream, 1)

		dir := t.TempDir()
		var out bytes.Buffer
		state := &State{
			V: StateVersion, Org: Org, Repo: Repo, WorldReady: true,
			Stage: StageAIProposed, PolicyHash: engine.HashPolicy(starter),
			AIProposalID:     "prp_00000000000000000000000000000000",
			AIProposalURL:    "http://localhost:20001/proposals/prp_00000000000000000000000000000000",
			AIProposalExpiry: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339),
		}
		r := &runner{
			opts:    Options{Stack: Stack{Dir: dir}, DecisionTimeout: 3 * time.Second},
			secrets: demo.NewSecretSet(),
			stdout:  &out, stderr: &out,
			n:         NewNarrator(&out),
			client:    srvp.srv.Client(),
			appURL:    srvp.srv.URL,
			appOrigin: "http://localhost:20001",
			modelBase: modelBase,
			stream:    stream,
			state:     state,
			step:      "test",
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- r.stageAwaitAICheck(ctx) }()
		// Wait for the rebuilt proposal to be posted, then apply a policy with first-check.
		deadline := time.Now().Add(2 * time.Second)
		for posts(srvp) != 1 {
			if time.Now().After(deadline) {
				t.Fatal("expired proposal was not rebuilt")
			}
			time.Sleep(10 * time.Millisecond)
		}
		feed.add(testPolicyVersion(2, aiPolicy))
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitAICheck: %v\n%s", err, out.String())
		}
		if posts(srvp) != 1 {
			t.Errorf("proposals posted = %d, want 1", posts(srvp))
		}
		posted := lastPosted(srvp)
		if len(posted) != 1 || !reflect.DeepEqual(posted[0].Repos, changed.Repos) {
			t.Errorf("posted policy did not clone the new current policy repos: %+v", posted)
		}
		if len(posted) != 1 || !policyHasCheck(posted[0], firstcheck.CheckID) {
			t.Error("posted policy is missing first-check")
		}
		if state.Stage != StageAIApplied || state.PolicyHash != aiHash {
			t.Errorf("state stage/hash = %q/%q, want %q/%q", state.Stage, state.PolicyHash, StageAIApplied, aiHash)
		}
		if !strings.Contains(out.String(), "was expired; rebuilt it") {
			t.Errorf("output missing expired rebuild line: %s", out.String())
		}
		saved, err := LoadState(dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if saved.Stage != StageAIApplied || saved.PolicyHash != aiHash || saved.AIProposalID != "prp_00000000000000000000000000000001" {
			t.Errorf("saved state = %+v", saved)
		}
	})

	t.Run("superseded proposal is rebuilt", func(t *testing.T) {
		feed := newTestFeed(t)
		srvp := newServer(t, feed)
		stream := feed.stream(t)
		feed.add(testPolicyVersion(1, starter))
		waitFeedEvents(t, feed, stream, 1)
		dir := t.TempDir()
		var out bytes.Buffer
		r := &runner{
			opts: Options{Stack: Stack{Dir: dir}, DecisionTimeout: 3 * time.Second}, secrets: demo.NewSecretSet(),
			stdout: &out, stderr: &out, n: NewNarrator(&out), client: srvp.srv.Client(),
			appURL: srvp.srv.URL, appOrigin: "http://localhost:20001", modelBase: modelBase,
			stream: stream, step: "test",
			state: &State{
				V: StateVersion, Org: Org, Repo: Repo, WorldReady: true,
				Stage: StageAIProposed, PolicyHash: engine.HashPolicy(starter),
				AIProposalID:  "prp_00000000000000000000000000000000",
				AIProposalURL: "http://localhost:20001/proposals/prp_00000000000000000000000000000000",
			},
		}
		feed.add(apigen.EventRecord{
			Seq: 2, Type: "proposal.superseded", Subject: "prp_00000000000000000000000000000000",
			Payload: map[string]any{"proposal_id": "prp_00000000000000000000000000000000", "reason": "stale_base"},
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- r.stageAwaitAICheck(ctx) }()
		deadline := time.Now().Add(2 * time.Second)
		for posts(srvp) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("superseded proposal was not rebuilt")
			}
			time.Sleep(10 * time.Millisecond)
		}
		feed.add(testPolicyVersion(3, aiPolicy))
		if err := <-done; err != nil {
			t.Fatalf("stageAwaitAICheck: %v\n%s", err, out.String())
		}
		if posts(srvp) != 1 {
			t.Errorf("proposals posted = %d, want 1", posts(srvp))
		}
		if !strings.Contains(out.String(), "was superseded; rebuilt it") {
			t.Errorf("output missing superseded rebuild line: %s", out.String())
		}
	})

	t.Run("already applied policy is not posted again", func(t *testing.T) {
		feed := newTestFeed(t)
		srvp := newServer(t, feed)
		stream := feed.stream(t)
		feed.add(testPolicyVersion(1, aiPolicy))
		waitFeedEvents(t, feed, stream, 1)
		dir := t.TempDir()
		var out bytes.Buffer
		r := &runner{
			opts: Options{Stack: Stack{Dir: dir}, DecisionTimeout: 3 * time.Second}, secrets: demo.NewSecretSet(),
			stdout: &out, stderr: &out, n: NewNarrator(&out), client: srvp.srv.Client(),
			appURL: srvp.srv.URL, appOrigin: "http://localhost:20001", modelBase: modelBase,
			stream: stream, step: "test",
			state: &State{V: StateVersion, Org: Org, Repo: Repo, WorldReady: true, Stage: StagePR1Merged},
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := r.stageProposeAICheck(ctx); err != nil {
			t.Fatalf("stageProposeAICheck: %v\n%s", err, out.String())
		}
		if posts(srvp) != 0 {
			t.Errorf("proposals posted = %d, want 0", posts(srvp))
		}
		if r.state.Stage != StageAIApplied || r.state.PolicyHash != aiHash {
			t.Errorf("state stage/hash = %q/%q, want %q/%q", r.state.Stage, r.state.PolicyHash, StageAIApplied, aiHash)
		}
	})
}

func TestS_260_8_NewDecisionForSameHeadIsFollowed(t *testing.T) {
	head := strings.Repeat("a", 40)
	base := strings.Repeat("b", 40)
	policyHash := strings.Repeat("c", 64)
	oldID := strings.Repeat("1", 64)
	newID := strings.Repeat("2", 64)

	oldEvs, seq := testDecisionEvents(1, 1, head, base, policyHash, oldID, "held", false, "failure", map[string]string{"ci-workflow-edits": "deny"})
	// Release the old decision: passes=true, signer success and release.recorded.
	oldEvs = append(oldEvs,
		apigen.EventRecord{Seq: seq, Type: "decision.recorded", Subject: oldID, Payload: map[string]any{"decision_id": oldID, "outcome": "held", "passes": true}},
		apigen.EventRecord{Seq: seq + 1, Type: "signer.settled", Subject: oldID, Payload: map[string]any{"decision_id": oldID, "conclusion": "success"}},
		apigen.EventRecord{Seq: seq + 2, Type: "release.recorded", Subject: oldID, Payload: map[string]any{"action": map[string]any{"action": "release", "org": Org, "repo": Repo, "pr": float64(1), "head": head, "base": base, "decision": oldID}}},
	)
	seq += 3
	detail, ok := fakePRDetail(oldEvs, 1)
	if !ok || detail.Decision == nil || detail.Decision.DecisionId != oldID || releaseRecordedForDecision(oldEvs, detail.Decision.DecisionId) == nil {
		t.Fatalf("released old decision = %+v, want %s released", detail.Decision, oldID)
	}
	// A policy or base move opens a new decision for the same head; until it
	// is released it is the one to follow, not the old released decision.
	newOpen := apigen.EventRecord{
		Seq: seq, Type: "decision.opened", Subject: newID,
		Payload: map[string]any{
			"decision_id": newID, "pr": float64(1),
			"key": map[string]any{"org": Org, "repo": Repo, "head": head, "base": strings.Repeat("d", 40), "policy_hash": strings.Repeat("e", 64)},
		},
	}
	evs := append(append([]apigen.EventRecord(nil), oldEvs...), newOpen)
	detail, ok = fakePRDetail(evs, 1)
	if !ok || detail.Decision == nil || detail.Decision.DecisionId != newID {
		t.Fatalf("latest decision = %+v, want new decision %s", detail.Decision, newID)
	}
	if releaseRecordedForDecision(evs, detail.Decision.DecisionId) != nil {
		t.Fatalf("followed superseded decision %s before the new one was released", detail.Decision.DecisionId)
	}
	// Once the new decision is released, it is followed.
	evs = append(evs,
		apigen.EventRecord{Seq: seq + 10, Type: "verdict.recorded", Subject: newID, Payload: map[string]any{"decision_id": newID, "check": "ci-workflow-edits", "kind": "deny"}},
		apigen.EventRecord{Seq: seq + 11, Type: "decision.recorded", Subject: newID, Payload: map[string]any{"decision_id": newID, "outcome": "held", "passes": true}},
		apigen.EventRecord{Seq: seq + 12, Type: "signer.settled", Subject: newID, Payload: map[string]any{"decision_id": newID, "conclusion": "success"}},
		apigen.EventRecord{Seq: seq + 13, Type: "release.recorded", Subject: newID, Payload: map[string]any{"action": map[string]any{"action": "release", "org": Org, "repo": Repo, "pr": float64(1), "head": head, "base": strings.Repeat("d", 40), "decision": newID}}},
	)
	detail, ok = fakePRDetail(evs, 1)
	if !ok || detail.Decision == nil || detail.Decision.DecisionId != newID || releaseRecordedForDecision(evs, detail.Decision.DecisionId) == nil {
		t.Fatalf("released new decision = %+v, want new decision %s released", detail.Decision, newID)
	}
}

func TestS_260_9_V2StateRefusedAndKept(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(`{"v":2,"stage":"ready","org":"acme","repo":"storefront","world_ready":true}` + "\n")
	path := StatePath(dir)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadState(dir)
	if !errors.Is(err, ErrOldState) {
		t.Fatalf("LoadState v2 = %v, want ErrOldState", err)
	}
	var old *OldStateError
	if !errors.As(err, &old) || old.Version != 2 || old.Org != Org || old.Repo != Repo {
		t.Errorf("OldStateError = %+v, want version 2 %s/%s", old, Org, Repo)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("v2 state removed or unreadable: %v", err)
	}
	if !bytes.Equal(got, raw) {
		t.Errorf("v2 state was modified: %q", got)
	}
}

func TestS_260_10_ResumedBeforeEnrollmentPrintsOneNewLink(t *testing.T) {
	inviteURL := "http://localhost:21001/create-organization#code=ABCD-EFGH-JKMN-PQRS-TVWX"
	out := Render(Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    "http://localhost:21001",
		AppURL:       "http://127.0.0.1:21001",
		GhfakeAPIURL: "http://127.0.0.1:21002/api/v3/",
		GhfakeGitURL: "http://127.0.0.1:21002/",
		InviteURL:    inviteURL,
		Resumed:      true,
		Stage:        StageWorld,
	})
	if count := strings.Count(out, inviteURL); count != 1 {
		t.Errorf("new setup link appears %d times, want 1\n%s", count, out)
	}
	for _, banned := range []string{
		"no new invite URL was issued", "No new setup code", "stack already seeded",
	} {
		if strings.Contains(out, banned) {
			t.Errorf("resumed pre-enrollment output contradicts the new link with %q\n%s", banned, out)
		}
	}
	for _, want := range []string{
		"setup link above", "waiting for alice to finish setup",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("resumed pre-enrollment output missing %q\n%s", want, out)
		}
	}

	// A resumed stack with a key and no new invite keeps the concise status.
	withKey := Render(Output{
		Name:         "play",
		StackDir:     "/work/.mc/play",
		AppOrigin:    "http://localhost:21001",
		AppURL:       "http://127.0.0.1:21001",
		GhfakeAPIURL: "http://127.0.0.1:21002/api/v3/",
		GhfakeGitURL: "http://127.0.0.1:21002/",
		Resumed:      true,
		Stage:        StagePR3Settled,
	})
	for _, want := range []string{"No new setup code", "Playground status: stack already seeded", "PR #1 was released and merged", "PR #2 was approved", "PR #3 was held by first-check"} {
		if !strings.Contains(withKey, want) {
			t.Errorf("resumed output missing %q\n%s", want, withKey)
		}
	}
}

// recordPosts appends a non-GET request to the recorder used by stage tests.
func recordPosts(requests *[]string, mu *sync.Mutex, r *http.Request) {
	if r.Method == http.MethodGet {
		return
	}
	mu.Lock()
	*requests = append(*requests, r.Method+" "+r.URL.Path)
	mu.Unlock()
}
