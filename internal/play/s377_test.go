package play

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/demo"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
)

// An approved change that waits longer than a proposal's 24 hours comes back
// from the API as the same open proposal. mc play keeps waiting for it instead
// of suggesting it over and over.
func TestS377_PlayKeepsWaitingForAnApprovedChange(t *testing.T) {
	const id = "prp_00000000000000000000000000000000"
	starter := starterUnitPolicy()
	aiPolicy, err := BuildAICheckPolicy(starter, unitModelBase)
	if err != nil {
		t.Fatal(err)
	}
	feed := newTestFeed(t)
	stream := feed.stream(t)
	feed.add(testPolicyVersion(1, starter))
	waitFeedEvents(t, feed, stream, 1)

	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	var posts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/v1/events" {
			serveEventsPage(w, feed.snapshot())
			return
		}
		posts.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"proposal_id": id, "approve_url": "/proposals/" + id, "expires_at": past, "status": "approved",
		})
	}))
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	r := &runner{
		opts: Options{Stack: Stack{Dir: t.TempDir()}, DecisionTimeout: safetyNet}, secrets: demo.NewSecretSet(),
		stdout: &out, stderr: &out, n: NewNarrator(&out), client: srv.Client(),
		appURL: srv.URL, appOrigin: "http://localhost:20001", modelBase: unitModelBase,
		stream: stream, step: "test",
		state: &State{
			V: StateVersion, Org: Org, Repo: Repo, WorldReady: true, Stage: StageAIProposed,
			PolicyHash: engine.HashPolicy(starter), AIProposalID: id, AIProposalURL: "http://localhost:20001/proposals/" + id,
			AIProposalExpiry: past,
		},
	}
	ctx := &waitCountCtx{Context: testCtx(t)}
	done := make(chan error, 1)
	go func() { done <- r.stageAwaitAICheck(ctx) }()
	ctx.waitForWaits(t, done, 3)
	feed.add(testPolicyVersion(2, aiPolicy))
	if err := <-done; err != nil {
		t.Fatalf("stageAwaitAICheck: %v\n%s", err, out.String())
	}
	if n := posts.Load(); n != 1 {
		t.Errorf("suggested the change %d times, want once", n)
	}
	if !strings.Contains(out.String(), id+" is still open; continuing with it.") || strings.Contains(out.String(), "rebuilt it") {
		t.Errorf("output = %s", out.String())
	}
}
