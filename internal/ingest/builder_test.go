package ingest_test

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

func TestS204_BuilderBuildsMergedPRWithoutWrites(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	policy := env.basePolicy()
	policyHash := env.appendPolicy(policy)
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{
		"README.md": "feature\n", "feature.txt": "feature\n",
	}, "feature")
	pr := env.createPR("alice", "feature", "body", "feature", "main")
	env.createReview("bob", pr.GetNumber(), "APPROVE")

	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("live IngestPR: %v", err)
	}
	liveSnap := env.latestSnapshot(int64(pr.GetNumber()))
	liveInput := env.latestInput(int64(pr.GetNumber()))
	if !liveInput.Readable || !liveInput.Complete {
		t.Fatalf("live input = %+v, want readable and complete", liveInput)
	}

	if _, _, err := env.fake.Merge(t, "alice", "acme", "app", pr.GetNumber()); err != nil {
		t.Fatalf("merge PR: %v", err)
	}

	tok, _ := env.mintIngestToken()
	ic, err := env.ghClient.InstallationClient(tok)
	if err != nil {
		t.Fatalf("InstallationClient: %v", err)
	}
	defer ic.Clear()

	eventsBefore := env.eventCount()
	blobsBefore := env.blobCount()
	res, err := (&ingest.Builder{
		Limits: ingest.NormalizeLimits(ingest.Limits{}),
		Policy: func(context.Context) (string, engine.Policy, error) {
			return policyHash, policy, nil
		},
		AllowClosed: true,
	}).Build(ctx, ic, "acme", "app", int64(pr.GetNumber()))
	if err != nil {
		t.Fatalf("Builder.Build: %v", err)
	}
	if res == nil {
		t.Fatal("Builder.Build returned nil for a merged PR with AllowClosed")
	}
	if env.eventCount() != eventsBefore {
		t.Errorf("Builder.Build appended events: %d -> %d", eventsBefore, env.eventCount())
	}
	if env.blobCount() != blobsBefore {
		t.Errorf("Builder.Build stored blobs: %d -> %d", blobsBefore, env.blobCount())
	}
	if !reflect.DeepEqual(res.Snapshot, liveSnap) {
		t.Errorf("built snapshot = %+v, want live snapshot %+v", res.Snapshot, liveSnap)
	}
	if !reflect.DeepEqual(res.Input, liveInput) || res.Input.InputHash != liveInput.InputHash {
		t.Errorf("built input = %+v, want live input %+v", res.Input, liveInput)
	}
	if res.Head != liveSnap.Head || res.Base != liveSnap.Base || res.Owner != "acme" || res.Name != "app" || res.PR != int64(pr.GetNumber()) {
		t.Errorf("built identity = owner %q name %q pr %d head %s base %s", res.Owner, res.Name, res.PR, res.Head, res.Base)
	}
	if !res.Manifest.Readable || res.Manifest.Diff.State != ingest.DiffStateOK || res.Manifest.Diff.Blob == nil {
		t.Errorf("built manifest = %+v, want readable ok diff", res.Manifest)
	}
	if len(res.Pending) == 0 {
		t.Error("built pending blobs are empty")
	}
	if len(res.ManifestJS) == 0 || res.Manifest.Diff.Bytes == 0 {
		t.Errorf("built manifest = js %d bytes diff %+v, want non-empty manifest and diff", len(res.ManifestJS), res.Manifest.Diff)
	}

	// Live ingest leaves AllowClosed false: a merged PR is still a no-op.
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("live IngestPR after merge: %v", err)
	}
	if env.eventCount() != eventsBefore {
		t.Errorf("live IngestPR on merged PR appended events: %d -> %d", eventsBefore, env.eventCount())
	}
}

func TestS204_EmptyDiffWithChangedFilesIsUnreadable(t *testing.T) {
	env := newEnv(t, envOptions{wrap: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/compare/") && strings.Contains(r.Header.Get("Accept"), "diff") {
				w.Header().Set("Content-Type", "application/vnd.github.diff; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				return
			}
			next.ServeHTTP(w, r)
		})
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{
		"README.md": "feature\n", "feature.txt": "feature\n",
	}, "feature")
	pr := env.createPR("alice", "feature", "body", "feature", "main")

	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatalf("IngestPR: %v", err)
	}
	in := env.latestInput(int64(pr.GetNumber()))
	if in.Readable {
		t.Fatalf("pr.input = %+v, want readable=false for empty diff with changed files", in)
	}
	if !in.Complete {
		t.Errorf("pr.input complete = false, want true (only the diff is unreadable): %+v", in)
	}
	found := false
	for _, r := range in.Reasons {
		if r == facts.ReasonDiffUnavailable {
			found = true
		}
	}
	if !found {
		t.Errorf("reasons = %v, want %s", in.Reasons, facts.ReasonDiffUnavailable)
	}
	m := env.manifest(in)
	if m.Readable || m.Diff.State != ingest.DiffStateUnavailable || m.Diff.Blob != nil || m.Diff.Bytes != 0 {
		t.Errorf("manifest = readable %v diff %+v, want unreadable unavailable with no blob", m.Readable, m.Diff)
	}
	if len(m.Files) == 0 || m.Files[0].Path != "README.md" {
		t.Errorf("manifest files = %+v, want base file still recorded", m.Files)
	}
}

func TestS204_ReusedEmptyDiffWithChangedFilesIsUnreadable(t *testing.T) {
	var diffRequests atomic.Int32
	env := newEnv(t, envOptions{wrap: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/compare/") && strings.Contains(r.Header.Get("Accept"), "diff") {
				diffRequests.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	policy := env.basePolicy()
	policyHash := env.appendPolicy(policy)
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{
		"README.md": "feature\n", "feature.txt": "feature\n",
	}, "feature")
	pr := env.createPR("alice", "feature", "body", "feature", "main")
	policyFn := func(context.Context) (string, engine.Policy, error) {
		return policyHash, policy, nil
	}
	tok, _ := env.mintIngestToken()
	ic, err := env.ghClient.InstallationClient(tok)
	if err != nil {
		t.Fatalf("InstallationClient: %v", err)
	}
	defer ic.Clear()
	limits := ingest.NormalizeLimits(ingest.Limits{})

	first, err := (&ingest.Builder{Limits: limits, Policy: policyFn}).Build(ctx, ic, "acme", "app", int64(pr.GetNumber()))
	if err != nil {
		t.Fatalf("first Builder.Build: %v", err)
	}
	if first.Manifest.Diff.State != ingest.DiffStateOK || first.Manifest.Diff.Bytes == 0 || diffRequests.Load() == 0 {
		t.Fatalf("first build diff = %+v requests=%d, want fetched non-empty ok diff", first.Manifest.Diff, diffRequests.Load())
	}

	// Simulate an input stored before the empty-diff rule: state ok with zero
	// bytes and the empty blob digest, reused without refetching.
	emptyHex := blob.DigestOf([]byte{}).Hex()
	oldFiles := append([]ingest.FileRef(nil), first.Manifest.Files...)
	before := diffRequests.Load()
	res, err := (&ingest.Builder{
		Limits: limits,
		Policy: policyFn,
		Reuse: func(context.Context, string, int64, string, string, string, []facts.SnapshotEntry) (ingest.DiffRef, []ingest.FileRef, bool, error) {
			return ingest.DiffRef{State: ingest.DiffStateOK, Bytes: 0, Blob: &emptyHex}, oldFiles, true, nil
		},
	}).Build(ctx, ic, "acme", "app", int64(pr.GetNumber()))
	if err != nil {
		t.Fatalf("reused Builder.Build: %v", err)
	}
	if got := diffRequests.Load(); got != before {
		t.Errorf("reused build fetched the diff (%d -> %d requests)", before, got)
	}
	if res.Input.Readable {
		t.Errorf("reused input = %+v, want readable=false for reused empty diff with changed files", res.Input)
	}
	if !res.Input.Complete {
		t.Errorf("reused input complete = false, want true: %+v", res.Input)
	}
	found := false
	for _, r := range res.Input.Reasons {
		if r == facts.ReasonDiffUnavailable {
			found = true
		}
	}
	if !found {
		t.Errorf("reasons = %v, want %s", res.Input.Reasons, facts.ReasonDiffUnavailable)
	}
	if res.Manifest.Readable || res.Manifest.Diff.State != ingest.DiffStateUnavailable ||
		res.Manifest.Diff.Blob != nil || res.Manifest.Diff.Bytes != 0 {
		t.Errorf("reused manifest = readable %v diff %+v, want unreadable unavailable with no blob", res.Manifest.Readable, res.Manifest.Diff)
	}
	if _, ok := res.Pending[emptyHex]; ok {
		t.Error("reused build kept the old empty diff blob pending")
	}
}
