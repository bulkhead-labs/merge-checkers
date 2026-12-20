package ingest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func assertInitiatorsState(t *testing.T, env *testEnv, pr int64, wantComplete bool) {
	t.Helper()
	snap := env.latestSnapshot(pr)
	in := env.latestInput(pr)
	m := env.manifest(in)
	hasReason := slices.Contains(in.Reasons, facts.ReasonInitiatorsTruncated)
	if snap.InitiatorsComplete != wantComplete {
		t.Errorf("snapshot initiators_complete = %v, want %v (reasons %v)", snap.InitiatorsComplete, wantComplete, in.Reasons)
	}
	if hasReason != !wantComplete {
		t.Errorf("pr.input initiators_truncated = %v, want %v (reasons %v)", hasReason, !wantComplete, in.Reasons)
	}
	if snap.InitiatorsComplete != !hasReason {
		t.Errorf("initiators_complete (%v) disagrees with initiators_truncated (%v)", snap.InitiatorsComplete, hasReason)
	}
	if slices.Contains(m.Reasons, facts.ReasonInitiatorsTruncated) != hasReason {
		t.Errorf("manifest reasons %v disagree with pr.input reasons %v", m.Reasons, in.Reasons)
	}
}

func TestS_49_1_InitiatorsCompleteSnapshot(t *testing.T) {
	ctxFor := func(t *testing.T) context.Context {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		t.Cleanup(cancel)
		return ctx
	}

	setup := func(t *testing.T, opts envOptions) (*testEnv, context.Context) {
		t.Helper()
		env := newEnv(t, opts)
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		return env, ctxFor(t)
	}

	t.Run("at cap is complete", func(t *testing.T) {
		env, ctx := setup(t, envOptions{maxCommits: 3})
		for i := 0; i < 3; i++ {
			env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{
				"file" + string(rune('a'+i)) + ".txt": "x\n",
			}, "commit")
		}
		pr := env.createPR("alice", "at cap", "body", "feature", "main")
		if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
			t.Fatalf("IngestPR: %v", err)
		}
		assertInitiatorsState(t, env, int64(pr.GetNumber()), true)
	})

	t.Run("past cap is incomplete", func(t *testing.T) {
		env, ctx := setup(t, envOptions{maxCommits: 3})
		for i := 0; i < 4; i++ {
			env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{
				"file" + string(rune('a'+i)) + ".txt": "x\n",
			}, "commit")
		}
		pr := env.createPR("alice", "past cap", "body", "feature", "main")
		if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
			t.Fatalf("IngestPR: %v", err)
		}
		assertInitiatorsState(t, env, int64(pr.GetNumber()), false)
	})

	t.Run("review page bound is incomplete", func(t *testing.T) {
		wrap := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || !hasPathSuffix(r.URL.Path, "/reviews") {
					next.ServeHTTP(w, r)
					return
				}
				rec := httptest.NewRecorder()
				next.ServeHTTP(rec, r)
				for k, vals := range rec.Header() {
					w.Header()[k] = append([]string(nil), vals...)
				}
				nextURL := "http://" + r.Host + r.URL.Path + "?per_page=100&page=2"
				w.Header().Set("Link", "<"+nextURL+">; rel=\"next\"")
				w.WriteHeader(rec.Code)
				_, _ = w.Write(rec.Body.Bytes())
			})
		}
		env, ctx := setup(t, envOptions{wrap: wrap})
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"feature.txt": "x\n"}, "feature")
		pr := env.createPR("alice", "review bound", "body", "feature", "main")
		env.createReview("alice", pr.GetNumber(), "APPROVE")
		if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
			t.Fatalf("IngestPR: %v", err)
		}
		assertInitiatorsState(t, env, int64(pr.GetNumber()), false)
	})
}

func hasPathSuffix(path, suffix string) bool {
	return len(path) >= len(suffix) && path[len(path)-len(suffix):] == suffix
}
