package play

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// streamLag is longer than the real server's one-second stream refresh.
const streamLag = 1200 * time.Millisecond

// pr1Fixture is a runner at one stage with PR #1 open on ghfake and held by
// decision id under the starter policy, which the stream has delivered.
type pr1Fixture struct {
	w       *stageWorld
	feed    *testFeed
	app     *fakeStageApp
	r       *runner
	out     *syncBuffer
	state   *State
	starter engine.Policy
	changed engine.Policy
	id      string
	next    int64
}

func newPR1Fixture(t *testing.T, ctx context.Context, stage string) *pr1Fixture {
	t.Helper()
	f := &pr1Fixture{w: newStageWorld(t, ctx), feed: newTestFeed(t), starter: starterUnitPolicy(), changed: starterUnitPolicy(), id: strings.Repeat("a", 64)}
	f.changed.Release.RequestTTLSeconds = 7200
	f.app = newFakeStageApp(t, f.feed)
	head := f.w.pushPR(ctx, 1)
	hash := engine.HashPolicy(f.starter)
	f.state = &State{
		V: StateVersion, Stage: stage, Org: Org, Repo: Repo, WorldReady: true,
		BaseSHA: f.w.baseSHA, RulesetID: f.w.rulesetID, PolicyHash: hash, StarterHash: hash,
		PR1: 1, PR1Head: head,
	}
	f.r, f.out = newStageRunner(t, ctx, t.TempDir(), f.feed, f.app, f.w, f.state)
	f.feed.add(testPolicyVersion(1, f.starter))
	f.next = 2
	f.judge(ctx, f.starter, f.id, "held", false)
	waitFeedEvents(t, f.feed, f.r.stream, int(f.next-1))
	return f
}

// judge records a decision for PR #1 under policy and posts its check run.
func (f *pr1Fixture) judge(ctx context.Context, policy engine.Policy, id, outcome string, passes bool) {
	conclusion, verdict := "failure", "deny"
	if passes {
		conclusion = "success"
	}
	if outcome == "approved" {
		verdict = "pass"
	}
	evs, next := testDecisionEvents(f.next, 1, f.state.PR1Head, f.w.baseSHA, engine.HashPolicy(policy), id, outcome, passes, conclusion, map[string]string{"ci-workflow-edits": verdict})
	f.next = next
	f.w.postCheckRun(ctx, f.state.PR1Head, conclusion, id)
	f.feed.add(evs...)
}

func (f *pr1Fixture) setPolicy(p engine.Policy) {
	f.feed.add(testPolicyVersion(f.next, p))
	f.next++
}

// pass records the held decision passing, with release.recorded first unless
// released is false, and posts the success check run.
func (f *pr1Fixture) pass(ctx context.Context, released bool) {
	var evs []apigen.EventRecord
	add := func(typ string, payload map[string]any) {
		evs = append(evs, apigen.EventRecord{Seq: f.next, Type: typ, Subject: f.id, Payload: payload})
		f.next++
	}
	if released {
		add("release.recorded", map[string]any{"action": map[string]any{
			"action": "release", "org": Org, "repo": Repo, "pr": float64(1),
			"head": f.state.PR1Head, "base": f.w.baseSHA, "decision": f.id,
		}})
	}
	add("decision.recorded", map[string]any{"decision_id": f.id, "outcome": "held", "passes": true})
	add("signer.settled", map[string]any{"decision_id": f.id, "conclusion": "success"})
	f.w.postCheckRun(ctx, f.state.PR1Head, "success", f.id)
	f.feed.add(evs...)
}

func (f *pr1Fixture) lagStream() {
	f.feed.mu.Lock()
	defer f.feed.mu.Unlock()
	f.feed.lag = streamLag
}

func (f *pr1Fixture) start(ctx context.Context) <-chan error {
	done := make(chan error, 1)
	stage := f.state.Stage
	go func() { done <- f.r.runStage(ctx, stage) }()
	return done
}

func (f *pr1Fixture) wantMerged(t *testing.T, err error, lines ...string) {
	t.Helper()
	if err != nil {
		t.Fatalf("runStage: %v\n%s", err, f.out.String())
	}
	if f.state.Stage != StagePR1Merged || f.state.PR1MergeSHA == "" {
		t.Errorf("state = %+v, want pr1_merged", f.state)
	}
	for _, want := range lines {
		if !strings.Contains(f.out.String(), want) {
			t.Errorf("output missing %q:\n%s", want, f.out.String())
		}
	}
}

func TestS_260_21_StreamBehindAPINeverHidesARelease(t *testing.T) {
	t.Run("released while waiting is merged as released", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StageMergeRefused)
		f.lagStream()
		done := f.start(ctx)
		f.app.waitPRReads(t, 1)
		f.pass(ctx, true)
		f.wantMerged(t, <-done, "Bob merges PR #1 again. GitHub accepts (HTTP 200)", "Step 7 complete: PR #1 is released and merged")
	})
	t.Run("released before the refused attempt is not a bypass", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StagePRSSettled)
		f.lagStream()
		f.pass(ctx, true)
		if err := <-f.start(ctx); err != nil {
			t.Fatalf("runStage: %v\n%s", err, f.out.String())
		}
		if f.state.Stage != StageMergeRefused || !strings.Contains(f.out.String(), "already released before") {
			t.Errorf("stage = %q, want the attempt skipped\n%s", f.state.Stage, f.out.String())
		}
	})
	t.Run("a missing release still stops", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StageMergeRefused)
		f.lagStream()
		f.pass(ctx, false)
		err := <-f.start(ctx)
		if err == nil || !strings.Contains(err.Error(), "no release.recorded event appeared") {
			t.Fatalf("runStage = %v, want a loud no-release failure\n%s", err, f.out.String())
		}
		if f.state.Stage != StageMergeRefused {
			t.Errorf("stage = %q, want unchanged", f.state.Stage)
		}
	})
	t.Run("the AI proposal keeps a rule the stream has not shown", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StagePR1Merged)
		f.lagStream()
		f.setPolicy(f.changed)
		if err := <-f.start(ctx); err != nil {
			t.Fatalf("runStage: %v\n%s", err, f.out.String())
		}
		_, posted := f.app.snapshot()
		if len(posted) != 1 || posted[0].Release.RequestTTLSeconds != 7200 {
			t.Errorf("posted policies = %+v, want one built from the changed rules", posted)
		}
	})
}

func TestS_260_22_HeldPassWithoutReleaseIsNeverAccepted(t *testing.T) {
	for _, stage := range []string{StagePRSSettled, StageMergeRefused} {
		t.Run(stage, func(t *testing.T) {
			ctx := testCtx(t)
			f := newPR1Fixture(t, ctx, stage)
			f.setPolicy(f.changed)
			f.judge(ctx, f.changed, strings.Repeat("b", 64), "held", true)
			err := <-f.start(ctx)
			if err == nil || !strings.Contains(err.Error(), "the gate did not approve it") {
				t.Fatalf("runStage = %v, want a loud failure for a held decision\n%s", err, f.out.String())
			}
			if f.state.Stage != stage || f.state.PR1MergeSHA != "" {
				t.Errorf("state advanced: %+v", f.state)
			}
		})
	}
}

func TestS_260_23_MergeBeforeStateSaveIsFoundAfterRuleChange(t *testing.T) {
	merge := func(t *testing.T, ctx context.Context, f *pr1Fixture) {
		t.Helper()
		if status, _, body, err := f.w.bob.MergePR(ctx, Org, Repo, 1); err != nil || status != 200 {
			t.Fatalf("merge = %d %s, %v", status, body, err)
		}
	}
	for _, stage := range []string{StagePRSSettled, StageMergeRefused} {
		t.Run("released then rules changed at "+stage, func(t *testing.T) {
			ctx := testCtx(t)
			f := newPR1Fixture(t, ctx, stage)
			f.pass(ctx, true)
			merge(t, ctx, f)
			f.setPolicy(f.changed)
			f.wantMerged(t, <-f.start(ctx), "PR #1 was already merged", "Step 7 complete: PR #1 is released and merged")
		})
	}
	t.Run("approved under changed rules then rolled back", func(t *testing.T) {
		ctx := testCtx(t)
		f := newPR1Fixture(t, ctx, StageMergeRefused)
		f.setPolicy(f.changed)
		f.judge(ctx, f.changed, strings.Repeat("b", 64), "approved", true)
		merge(t, ctx, f)
		f.setPolicy(f.starter)
		f.w.postCheckRun(ctx, f.state.PR1Head, "failure", f.id)
		f.wantMerged(t, <-f.start(ctx), "Step 7 complete: PR #1 is merged without a release")
	})
}

func TestS_260_24_PhraseWhileJudgedAgain(t *testing.T) {
	ctx := testCtx(t)
	f := newPR1Fixture(t, ctx, StagePR3Settled)
	phrase := func() string {
		t.Helper()
		got, err := f.r.prPhrase(ctx, 1, true)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := phrase(); got != "PR #1 is held" {
		t.Errorf("current decision = %q", got)
	}
	f.setPolicy(f.changed)
	if got := phrase(); got != "PR #1 was held and is waiting for a new decision" {
		t.Errorf("superseded decision = %q", got)
	}
	evs, _ := testDecisionEvents(f.next, 1, f.state.PR1Head, f.w.baseSHA, engine.HashPolicy(f.changed), strings.Repeat("b", 64), "held", false, "failure", nil)
	f.feed.add(evs[0])
	if got := phrase(); got != "PR #1 is waiting for a new decision" {
		t.Errorf("unrecorded decision = %q", got)
	}
}

func TestS_260_25_WaitingForAPersonDoesNotPoll(t *testing.T) {
	ctx := testCtx(t)
	f := newPR1Fixture(t, ctx, StageMergeRefused)
	// Without a new event the second call comes only from the fallback. A slow
	// machine makes the gap longer, never shorter.
	started := time.Now()
	done := f.start(ctx)
	f.app.waitPRReads(t, 2)
	if gap := f.app.prReadTimes()[1].Sub(started); gap < wakeFallback {
		t.Errorf("getPR was called again after %s without a new event, want at least %s", gap, wakeFallback)
	}
	f.pass(ctx, true)
	f.wantMerged(t, <-done)
}

func TestS_260_26_ReleaseDuringCheckRunLookupIsFollowed(t *testing.T) {
	ctx := testCtx(t)
	f := newPR1Fixture(t, ctx, StagePR2Opened)
	// GitHub already shows the released check run while the stream and the
	// gate's first answer still say held.
	f.w.postCheckRun(ctx, f.state.PR1Head, "success", f.id)
	type result struct {
		d   *apigen.Decision
		err error
	}
	done := make(chan result, 1)
	go func() {
		d, err := f.r.awaitDecision(ctx, 1, f.state.PR1Head, "held", false, "failure", nil, "waiting")
		done <- result{d, err}
	}()
	f.app.waitPRReads(t, 1)
	f.pass(ctx, true)
	got := <-done
	if got.err != nil || !decisionPasses(got.d) {
		t.Fatalf("awaitDecision = %+v, %v, want the released decision", got.d, got.err)
	}
}

func TestS_260_27_RollbackWaitsForTheRepostedCheckRun(t *testing.T) {
	ctx := testCtx(t)
	f := newPR1Fixture(t, ctx, StageMergeRefused)
	f.pass(ctx, true)
	f.setPolicy(f.changed)
	f.judge(ctx, f.changed, strings.Repeat("b", 64), "held", false)
	f.setPolicy(f.starter)
	done := f.start(ctx)
	// The released decision is current again, but GitHub's newest check run is
	// still the other decision's until the signer posts again. The second read
	// of the check runs shows that the first one did not end the wait.
	waitForCondition(t, "a second check run read", func() bool { return f.w.github.checkRunReads() >= 2 })
	wantRunning(t, f.out, done)
	if n := len(f.w.github.mergeAttempts()); n != 0 {
		t.Errorf("merge attempts before the check run was posted again = %d, want 0", n)
	}
	f.w.postCheckRun(ctx, f.state.PR1Head, "success", f.id)
	f.wantMerged(t, <-done, "Step 7 complete: PR #1 is released and merged")
	if strings.Contains(f.out.String(), "refused to merge") {
		t.Errorf("tried to merge on an old check run:\n%s", f.out.String())
	}
}

func TestS_260_28_OpenPRStoppedBeforeSaveIsNotRepeated(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opened bool
	}{{"after the push", false}, {"after opening the PR", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := testCtx(t)
			w := newStageWorld(t, ctx)
			feed := newTestFeed(t)
			pr := storefrontPR(1)
			head := ""
			if tc.opened {
				head = w.pushPR(ctx, 1)
			} else {
				var err error
				if head, err = w.bobGit.Push(ctx, Org, Repo, pr.Branch, pr.Files, pr.Commit); err != nil {
					t.Fatal(err)
				}
			}
			state := &State{V: StateVersion, Stage: StageStarterSigned, Org: Org, Repo: Repo, WorldReady: true}
			r, out := newStageRunner(t, ctx, t.TempDir(), feed, newFakeStageApp(t, feed), w, state)
			if err := r.runStage(ctx, StageStarterSigned); err != nil {
				t.Fatalf("runStage: %v\n%s", err, out.String())
			}
			if state.Stage != StagePR1Opened || state.PR1 != 1 || state.PR1Head != head {
				t.Errorf("state = %+v, want PR #1 at %s", state, head)
			}
			w.assertPRCount(ctx, 1)
		})
	}
}
