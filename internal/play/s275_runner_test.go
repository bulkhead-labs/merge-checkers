package play

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/demo"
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

// openPlayStream serves the given events on GET /v1/events and keeps the SSE
// connection open until the test ends, mirroring the app's event stream.
func openPlayStream(t *testing.T, events []apigen.EventRecord) *demo.EventStream {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/events" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for _, ev := range events {
			data, err := json.Marshal(ev)
			if err != nil {
				return
			}
			fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, data)
		}
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	stream, err := demo.StartEventStream(ctx, srv.URL, "test-read-token")
	if err != nil {
		t.Fatalf("StartEventStream: %v", err)
	}
	t.Cleanup(stream.Close)
	return stream
}

func TestS_275_3_RunnerMergeResumeAndPolicyChange(t *testing.T) {
	const controlToken = "s275-runner-control-token"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env := ghfaketest.StartWithConfig(t, ghfake.Config{ControlToken: controlToken})
	app := env.NewApp(t, ghfaketest.DesignPermissions())
	world, err := demo.SetupWorld(ctx, demo.WorldConfig{
		GhfakeAPIURL: env.APIURL,
		GhfakeGitURL: env.GitURL,
		ControlToken: controlToken,
		AppID:        strconv.FormatInt(app.ID, 10),
		WorkRoot:     filepath.Join(t.TempDir(), "play-work"),
		Secrets:      demo.NewSecretSet(),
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
	baseSHA, err := bobGit.Push(ctx, Org, Repo, "main", StorefrontBaseFiles(), "initial commit")
	if err != nil {
		t.Fatalf("push base: %v", err)
	}
	prs := StorefrontPRs()
	head1, err := bobGit.Push(ctx, Org, Repo, prs[0].Branch, prs[0].Files, prs[0].Commit)
	if err != nil {
		t.Fatalf("push PR #1 branch: %v", err)
	}
	if _, err := bob.CreatePR(ctx, Org, Repo, prs[0].Title, prs[0].Branch, "main"); err != nil {
		t.Fatalf("create PR #1: %v", err)
	}
	status, mergeSHA, body, err := bob.MergePR(ctx, Org, Repo, 1)
	if err != nil || status != http.StatusOK || mergeSHA == "" {
		t.Fatalf("merge PR #1 = %d sha=%q body=%s err=%v, want 200", status, mergeSHA, body, err)
	}

	const policyHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	head2 := strings.Repeat("2", 40)
	head3 := strings.Repeat("3", 40)
	recheck2 := strings.Repeat("4", 64)
	recheck3 := strings.Repeat("5", 64)
	var evs []apigen.EventRecord
	seq := int64(1)
	pr2Events, seq := testDecisionEvents(seq, 2, head2, mergeSHA, policyHash, recheck2, "approved", true, "success", map[string]string{
		"ci-workflow-edits": "pass", "first-check": "pass",
	})
	pr3Events, _ := testDecisionEvents(seq, 3, head3, mergeSHA, policyHash, recheck3, "held", false, "failure", map[string]string{
		"ci-workflow-edits": "pass", "first-check": "deny",
	})
	evs = append(evs, pr2Events...)
	evs = append(evs, pr3Events...)

	t.Run("already merged resume in stageMerge", func(t *testing.T) {
		dir := t.TempDir()
		var out bytes.Buffer
		r := &runner{
			opts:    Options{Stack: Stack{Dir: dir}, DecisionTimeout: 5 * time.Second},
			secrets: demo.NewSecretSet(),
			stdout:  &out, stderr: &out,
			n:      NewNarrator(&out),
			client: &http.Client{Timeout: 5 * time.Second},
			world:  world,
			stream: openPlayStream(t, evs),
			state: &State{
				V: StateVersion, Org: Org, Repo: Repo, WorldReady: true,
				BaseSHA: baseSHA, Stage: StageReleased,
				PR1: 1, PR1Head: head1, PR1DecisionID: strings.Repeat("1", 64),
				PR2: 2, PR2Head: head2, PR2DecisionID: strings.Repeat("6", 64),
				PR3: 3, PR3Head: head3, PR3DecisionID: strings.Repeat("7", 64),
				PolicyHash: policyHash,
			},
			step: "test",
		}
		// PR1MergeSHA is empty although PR #1 is already merged upstream:
		// stageMerge must read the PR instead of trying a second merge.
		if err := r.stageMerge(ctx); err != nil {
			t.Fatalf("stageMerge: %v\n%s", err, out.String())
		}
		if r.state.PR1MergeSHA != mergeSHA {
			t.Errorf("PR1MergeSHA = %q, want merge commit %s", r.state.PR1MergeSHA, mergeSHA)
		}
		if r.state.PR2DecisionID != recheck2 || r.state.PR3DecisionID != recheck3 {
			t.Errorf("recheck decision ids = %q/%q, want %q/%q", r.state.PR2DecisionID, r.state.PR3DecisionID, recheck2, recheck3)
		}
		if r.state.Stage != StageMerged {
			t.Errorf("stage = %q, want %q", r.state.Stage, StageMerged)
		}
		if got := out.String(); !strings.Contains(got, "was already merged") || strings.Contains(got, "GitHub accepts") {
			t.Errorf("stageMerge output = %q, want the already-merged resume line and no new merge", got)
		}
		saved, err := LoadState(dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if saved.PR1MergeSHA != mergeSHA || saved.Stage != StageMerged {
			t.Errorf("saved state merge/ stage = %q/%q, want %s/%s", saved.PR1MergeSHA, saved.Stage, mergeSHA, StageMerged)
		}
	})

	t.Run("changed policy in recheckPR", func(t *testing.T) {
		const otherPolicy = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
		const recheckID = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
		changed, _ := testDecisionEvents(1, 2, head2, mergeSHA, otherPolicy, recheckID, "held", false, "failure", map[string]string{
			"ci-workflow-edits": "pass", "first-check": "deny",
		})
		dir := t.TempDir()
		var out bytes.Buffer
		r := &runner{
			opts:    Options{Stack: Stack{Dir: dir}, DecisionTimeout: 5 * time.Second},
			secrets: demo.NewSecretSet(),
			stdout:  &out, stderr: &out,
			n:      NewNarrator(&out),
			client: &http.Client{Timeout: 5 * time.Second},
			stream: openPlayStream(t, changed),
			state: &State{
				V: StateVersion, Org: Org, Repo: Repo, WorldReady: true,
				BaseSHA: baseSHA, Stage: StageReleased,
				PR2: 2, PR2Head: head2,
				PolicyHash: policyHash,
			},
			step: "test",
		}
		// The recheck under a changed policy records a different outcome than
		// the setup policy would have; recheckPR must accept it and only record
		// the new decision id.
		if err := r.recheckPR(ctx, 2, head2, &r.state.PR2DecisionID, mergeSHA, "approved", true, "success", map[string]string{
			"ci-workflow-edits": "pass", "first-check": "pass",
		}); err != nil {
			t.Fatalf("recheckPR under changed policy: %v\n%s", err, out.String())
		}
		if r.state.PR2DecisionID != recheckID {
			t.Errorf("state PR2DecisionID = %q, want %q", r.state.PR2DecisionID, recheckID)
		}
		if got := out.String(); !strings.Contains(got, "not the setup policy") || !strings.Contains(got, "outcome held; not failing") {
			t.Errorf("recheckPR output = %q, want the changed-policy line", got)
		}
		if prs := r.changedPolicyRecheckPRs(); len(prs) != 1 || prs[0] != "PR #2" {
			t.Errorf("changedPolicyRecheckPRs = %v, want [PR #2]", prs)
		}
		saved, err := LoadState(dir)
		if err != nil {
			t.Fatalf("LoadState: %v", err)
		}
		if saved.PR2DecisionID != recheckID {
			t.Errorf("saved PR2DecisionID = %q, want %q", saved.PR2DecisionID, recheckID)
		}

		// The same events under the setup policy must fail the outcome check,
		// proving the changed-policy branch is what accepted them above.
		r2 := &runner{
			opts:    Options{Stack: Stack{Dir: t.TempDir()}, DecisionTimeout: 5 * time.Second},
			secrets: demo.NewSecretSet(),
			stdout:  &out, stderr: &out,
			n:      NewNarrator(&out),
			client: &http.Client{Timeout: 5 * time.Second},
			stream: openPlayStream(t, changed),
			state: &State{
				V: StateVersion, Org: Org, Repo: Repo, WorldReady: true,
				BaseSHA: baseSHA, Stage: StageReleased,
				PR2: 2, PR2Head: head2,
				PolicyHash: otherPolicy,
			},
			step: "test",
		}
		id2 := ""
		if err := r2.recheckPR(ctx, 2, head2, &id2, mergeSHA, "approved", true, "success", map[string]string{
			"ci-workflow-edits": "pass", "first-check": "pass",
		}); err == nil || !strings.Contains(err.Error(), "want outcome") {
			t.Errorf("recheckPR under setup policy = %v, want an outcome mismatch error", err)
		}
	})
}
