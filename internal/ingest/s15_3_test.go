package ingest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake"
	"github.com/bulkhead-labs/merge-checkers/internal/ghfake/ghfaketest"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

type listRecord struct {
	status    int
	ifNone    string
	etag      string
	remaining string
}

func TestS_15_3_LostDeliveryReconciled(t *testing.T) {
	var mu sync.Mutex
	var lists []listRecord
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rec := httptest.NewRecorder()
			next.ServeHTTP(rec, r)
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/app/pulls") {
				mu.Lock()
				lists = append(lists, listRecord{
					status:    rec.Code,
					ifNone:    r.Header.Get("If-None-Match"),
					etag:      rec.Header().Get("ETag"),
					remaining: rec.Header().Get("X-RateLimit-Remaining"),
				})
				mu.Unlock()
			}
			for k, vals := range rec.Header() {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		})
	}
	env := newEnv(t, envOptions{wrap: wrap})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	head1 := env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"one.txt": "one\n"}, "feature")

	// A repository hook with a dummy receiver, so DropDeliveries actually
	// loses PR deliveries.
	dummy := ghfaketest.NewReceiver(t)
	env.fake.CreateRepoHook(t, "alice", "acme", "app", []string{"pull_request"}, dummy.URL, "hook-secret")
	if err := env.fake.Fake.FlushWebhooks(ctx); err != nil {
		t.Fatal(err)
	}
	dummy.Reset()

	env.fake.Fake.DropDeliveries(ghfake.DeliveryFilter{Event: "pull_request"}, 1)
	pr := env.createPR("alice", "lost delivery", "body", "feature", "main")
	if err := env.fake.Fake.FlushWebhooks(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(dummy.Deliveries()); got != 0 {
		t.Fatalf("dropped webhook was delivered %d times", got)
	}
	sawLost := false
	for _, d := range env.fake.Fake.Deliveries() {
		if d.Event == "pull_request" && d.Status == "lost" {
			sawLost = true
		}
	}
	if !sawLost {
		t.Fatal("opening delivery was not recorded as lost")
	}
	if _, ok := env.latestSnapshotOK(int64(pr.GetNumber())); ok {
		t.Fatal("PR was ingested without a trigger")
	}

	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: env.svc,
		Repos:   []string{"acme/app"},
	})
	if err != nil {
		t.Fatalf("NewReconciler: %v", err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick 1: %v", err)
	}
	snap := env.latestSnapshot(int64(pr.GetNumber()))
	if snap.Head != head1 {
		t.Fatalf("reconciled snapshot head = %s, want %s", snap.Head, head1)
	}

	// Lose the synchronize delivery for a new head.
	env.fake.Fake.DropDeliveries(ghfake.DeliveryFilter{Event: "pull_request"}, 1)
	head2 := env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"two.txt": "two\n"}, "move")
	if err := env.fake.Fake.FlushWebhooks(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(dummy.Deliveries()); got != 0 {
		t.Fatalf("dropped synchronize delivered %d times", got)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick 2: %v", err)
	}
	snap = env.latestSnapshot(int64(pr.GetNumber()))
	if snap.Head != head2 {
		t.Fatalf("reconciled moved snapshot head = %s, want %s", snap.Head, head2)
	}

	// A second tick sends If-None-Match, gets 304, and rate remaining is
	// unchanged across the 304 tick.
	mu.Lock()
	before := len(lists)
	mu.Unlock()
	if before == 0 {
		t.Fatal("no list responses recorded")
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick 3: %v", err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick 4: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lists) != before+2 {
		t.Fatalf("list requests = %d, want %d", len(lists), before+2)
	}
	secondLast := lists[len(lists)-2]
	last := lists[len(lists)-1]
	prevList := lists[len(lists)-3]
	if secondLast.status != http.StatusNotModified || last.status != http.StatusNotModified {
		t.Errorf("conditional tick statuses = %d, %d, want 304, 304", secondLast.status, last.status)
	}
	if secondLast.ifNone == "" || secondLast.ifNone != prevList.etag {
		t.Errorf("If-None-Match = %q, want previous ETag %q", secondLast.ifNone, prevList.etag)
	}
	if last.ifNone == "" || last.ifNone != prevList.etag {
		t.Errorf("second If-None-Match = %q, want ETag %q", last.ifNone, prevList.etag)
	}
	if last.remaining != secondLast.remaining {
		t.Errorf("X-RateLimit-Remaining changed on 304: %s -> %s", secondLast.remaining, last.remaining)
	}
}

type setTokenSource struct {
	mu  sync.Mutex
	tok string
	exp time.Time
}

func (s *setTokenSource) set(tok string, exp time.Time) {
	s.mu.Lock()
	s.tok = tok
	s.exp = exp
	s.mu.Unlock()
}

func (s *setTokenSource) Mint(_ context.Context, _ string) (ingest.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ingest.Token{Token: s.tok, ExpiresAt: s.exp}, nil
}

func TestS_15_3_RateLimitBackoff(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Now().UTC().Truncate(time.Second)
	clock := now
	setClock := func(tm time.Time) {
		clockMu.Lock()
		clock = tm
		clockMu.Unlock()
	}
	clockFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	var listCalls atomic.Int64
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/app/pulls") {
				listCalls.Add(1)
			}
			next.ServeHTTP(w, r)
		})
	}
	src := &setTokenSource{}
	env := newEnv(t, envOptions{
		wrap:        wrap,
		clock:       &clock,
		clockMu:     &clockMu,
		tokenSource: src,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	head := env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "one\n"}, "feature")
	pr := env.createPR("alice", "rate", "body", "feature", "main")

	tok, exp := env.mintIngestToken()
	src.set(tok, exp)
	reset := now.Add(2 * time.Minute)
	env.fake.Fake.SetRateLimit(tok, 100, 0, reset)

	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: env.svc,
		Repos:   []string{"acme/app"},
		Clock:   clockFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick rate-limited: %v", err)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("list calls = %d, want 1", listCalls.Load())
	}
	if _, ok := env.latestSnapshotOK(int64(pr.GetNumber())); ok {
		t.Fatal("rate-limited tick ingested PR")
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick paused: %v", err)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("paused tick made a request (%d calls)", listCalls.Load())
	}
	setClock(reset.Add(time.Second))
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick after reset: %v", err)
	}
	if listCalls.Load() != 2 {
		t.Fatalf("list calls after reset = %d, want 2", listCalls.Load())
	}
	snap := env.latestSnapshot(int64(pr.GetNumber()))
	if snap.Head != head {
		t.Errorf("snapshot head = %s, want %s", snap.Head, head)
	}
}

func TestS_15_3_ServerErrorBackoff(t *testing.T) {
	var fail atomic.Bool
	var listCalls atomic.Int64
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/repos/acme/app/pulls") {
				listCalls.Add(1)
				if fail.Load() {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"message":"boom","documentation_url":"https://docs.github.com/rest","status":500}`))
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	var clockMu sync.Mutex
	now := time.Now().UTC().Truncate(time.Second)
	clock := now
	clockFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	env := newEnv(t, envOptions{wrap: wrap, clock: &clock, clockMu: &clockMu})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "one\n"}, "feature")
	pr := env.createPR("alice", "backoff", "body", "feature", "main")

	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: env.svc,
		Repos:   []string{"acme/app"},
		Clock:   clockFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := rec.Tick(ctx); err == nil {
		t.Fatal("Tick with 500 returned nil error")
	}
	if listCalls.Load() != 1 {
		t.Fatalf("list calls = %d, want 1", listCalls.Load())
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("backoff Tick: %v", err)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("backoff tick made a request (%d calls)", listCalls.Load())
	}
	clockMu.Lock()
	clock = clock.Add(10 * time.Minute)
	clockMu.Unlock()
	fail.Store(false)
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick after backoff: %v", err)
	}
	if listCalls.Load() != 2 {
		t.Fatalf("list calls after backoff = %d, want 2", listCalls.Load())
	}
	if _, ok := env.latestSnapshotOK(int64(pr.GetNumber())); !ok {
		t.Fatal("PR not ingested after backoff")
	}
}

func TestS_15_3_PolicyChangeReingests(t *testing.T) {
	env := newEnv(t, envOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p1 := env.basePolicy()
	env.appendPolicy(p1)
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"docs/a.txt": "one\n"}, "feature")
	pr := env.createPR("alice", "policy", "body", "feature", "main")
	if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
		t.Fatal(err)
	}
	in1 := env.latestInput(int64(pr.GetNumber()))
	events1 := env.eventCount()

	p2 := env.basePolicy()
	p2.ClassPaths = map[engine.ChangeClass][]string{
		engine.ClassSensitive:  {".github", "scripts"},
		engine.ClassPrivileged: {".github/workflows"},
	}
	hash2 := env.appendPolicy(p2)

	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{
		Service: env.svc,
		Repos:   []string{"acme/app"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick after policy change: %v", err)
	}
	in2 := env.latestInput(int64(pr.GetNumber()))
	if in2.InputHash == in1.InputHash {
		t.Fatal("policy change did not re-ingest PR")
	}
	if got := env.eventCount(); got <= events1 {
		t.Errorf("events = %d, want more than %d", got, events1)
	}
	m := env.manifest(in2)
	if m.PolicyHash != hash2 {
		t.Errorf("manifest policy_hash = %s, want %s", m.PolicyHash, hash2)
	}
}

func TestS_15_3_OneFailingPRDoesNotBlockAnother(t *testing.T) {
	var failPR1 atomic.Bool
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if failPR1.Load() && r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/1") {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom","documentation_url":"https://docs.github.com/rest","status":500}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	env := newEnv(t, envOptions{wrap: wrap})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	env.appendPolicy(env.basePolicy())
	env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
	env.fake.Push(t, "alice", "acme", "app", "f1", map[string]any{"one.txt": "1\n"}, "f1")
	env.fake.Push(t, "alice", "acme", "app", "f2", map[string]any{"two.txt": "2\n"}, "f2")
	pr1 := env.createPR("alice", "pr1", "b", "f1", "main")
	pr2 := env.createPR("alice", "pr2", "b", "f2", "main")
	rec, err := ingest.NewReconciler(ingest.ReconcilerOptions{Service: env.svc, Repos: []string{"acme/app"}})
	if err != nil {
		t.Fatal(err)
	}
	failPR1.Store(true)
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if _, ok := env.latestSnapshotOK(int64(pr1.GetNumber())); ok {
		t.Error("PR1 ingested despite failure")
	}
	if _, ok := env.latestSnapshotOK(int64(pr2.GetNumber())); !ok {
		t.Error("PR2 was blocked by PR1 failure")
	}
	failPR1.Store(false)
	if err := rec.Tick(ctx); err != nil {
		t.Fatalf("second Tick: %v", err)
	}
	if _, ok := env.latestSnapshotOK(int64(pr1.GetNumber())); !ok {
		t.Error("failed PR1 was not retried on next tick")
	}
}
