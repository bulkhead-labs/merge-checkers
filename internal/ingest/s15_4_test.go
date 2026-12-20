package ingest_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/changeclass"
	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/ingest"
)

func runIngest(t *testing.T, env *testEnv, number int) (facts.PRSnapshot, facts.PRInput, ingest.Manifest) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if err := env.svc.IngestPR(ctx, "acme/app", int64(number)); err != nil {
		t.Fatalf("IngestPR: %v", err)
	}
	snap := env.latestSnapshot(int64(number))
	in := env.latestInput(int64(number))
	m := env.manifest(in)
	return snap, in, m
}

func hasReason(reasons []string, want string) bool {
	return slices.Contains(reasons, want)
}

func TestS_15_4_UnreadableInputsNeverPass(t *testing.T) {
	t.Run("3001 files incomplete", func(t *testing.T) {
		env := newEnv(t, envOptions{})
		ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
		defer cancel()
		policy := env.basePolicy()
		env.appendPolicy(policy)
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		files := make(map[string]any, 3001)
		for i := 0; i < 3001; i++ {
			files["f"+strconv.Itoa(i)+".txt"] = "x\n"
		}
		env.fake.Push(t, "alice", "acme", "app", "many", files, "many files")
		pr := env.createPR("alice", "many", "body", "many", "main")
		if err := env.svc.IngestPR(ctx, "acme/app", int64(pr.GetNumber())); err != nil {
			t.Fatalf("IngestPR: %v", err)
		}
		snap := env.latestSnapshot(int64(pr.GetNumber()))
		in := env.latestInput(int64(pr.GetNumber()))
		if snap.Complete {
			t.Error("3001-file snapshot Complete = true")
		}
		if len(snap.Entries) != 3000 {
			t.Errorf("entries = %d, want 3000", len(snap.Entries))
		}
		if in.Complete || in.Readable {
			t.Errorf("pr.input complete=%v readable=%v, want false/false (%v)", in.Complete, in.Readable, in.Reasons)
		}
		if !hasReason(in.Reasons, facts.ReasonFilesTruncated) {
			t.Errorf("reasons = %v, want files_truncated", in.Reasons)
		}
		if class := changeclass.Classify(policy, snap); class != engine.ClassPrivileged {
			t.Errorf("changeclass incomplete = %s, want privileged", class)
		}
		ruleIn := pathrule.Input{Complete: snap.Complete}
		for _, e := range snap.Entries {
			ruleIn.Entries = append(ruleIn.Entries, pathrule.Entry{Status: e.Status, Path: e.Path, PreviousPath: e.PreviousPath})
		}
		for _, l := range snap.Links {
			ruleIn.Links = append(ruleIn.Links, pathrule.Link{Path: l.Path, Target: l.Target})
		}
		res := pathrule.Workflows().Evaluate(ruleIn)
		if res.Outcome != pathrule.Error {
			t.Errorf("pathrule outcome = %s, want error", res.Outcome)
		}
		foundIncomplete := false
		for _, f := range res.Findings {
			if f.Kind == pathrule.KindIncompleteFileList {
				foundIncomplete = true
			}
		}
		if !foundIncomplete {
			t.Errorf("pathrule findings missing incomplete-file-list: %+v", res.Findings)
		}
	})

	t.Run("exactly 3000 files complete", func(t *testing.T) {
		env := newEnv(t, envOptions{})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		files := make(map[string]any, 3000)
		for i := 0; i < 3000; i++ {
			files["g"+strconv.Itoa(i)+".txt"] = "x\n"
		}
		env.fake.Push(t, "alice", "acme", "app", "exact", files, "exactly 3000")
		pr := env.createPR("alice", "exact", "body", "exact", "main")
		snap, in, _ := runIngest(t, env, pr.GetNumber())
		if !snap.Complete || !in.Complete {
			t.Errorf("3000 files complete = snapshot %v input %v (reasons %v)", snap.Complete, in.Complete, in.Reasons)
		}
		if len(snap.Entries) != 3000 {
			t.Errorf("entries = %d, want 3000", len(snap.Entries))
		}
	})

	t.Run("binary file", func(t *testing.T) {
		env := newEnv(t, envOptions{})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n", "bin.dat": []byte{0, 1, 2}}, "base")
		env.fake.Push(t, "alice", "acme", "app", "bin", map[string]any{"bin.dat": []byte{0, 9, 2}}, "bin")
		pr := env.createPR("alice", "bin", "body", "bin", "main")
		snap, in, m := runIngest(t, env, pr.GetNumber())
		if in.Readable {
			t.Error("binary PR readable = true")
		}
		if !hasReason(in.Reasons, facts.ReasonBinary) {
			t.Errorf("reasons = %v, want binary", in.Reasons)
		}
		if m.Diff.State != ingest.DiffStateBinary {
			t.Errorf("diff state = %q, want binary", m.Diff.State)
		}
		sawBinary := false
		for _, f := range m.Files {
			if f.Path == "bin.dat" && f.State == ingest.FileStateBinary {
				sawBinary = true
			}
		}
		if !sawBinary {
			t.Errorf("base file bin.dat not recorded binary: %+v", m.Files)
		}
		if snap.Complete != true {
			t.Errorf("snapshot complete = %v, want true (complete still lists all files)", snap.Complete)
		}
	})

	t.Run("diff over max bytes", func(t *testing.T) {
		env := newEnv(t, envOptions{serviceOpts: func(o *ingest.Options) {
			o.MaxDiffBytes = 10
		}})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"README.md": "a much longer change\n"}, "feature")
		pr := env.createPR("alice", "large diff", "body", "feature", "main")
		_, in, m := runIngest(t, env, pr.GetNumber())
		if in.Readable {
			t.Error("over-cap diff readable = true")
		}
		if !hasReason(in.Reasons, facts.ReasonDiffTooLarge) {
			t.Errorf("reasons = %v, want diff_too_large", in.Reasons)
		}
		if m.Diff.Blob != nil || m.Diff.State != ingest.DiffStateTooLarge {
			t.Errorf("diff ref = %+v, want too_large with no blob", m.Diff)
		}
	})

	t.Run("406 too_large", func(t *testing.T) {
		wrap := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/compare/") && strings.Contains(r.Header.Get("Accept"), "diff") {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotAcceptable)
					_, _ = w.Write([]byte(`{"message":"too_large","documentation_url":"https://docs.github.com/rest","status":406}`))
					return
				}
				next.ServeHTTP(w, r)
			})
		}
		env := newEnv(t, envOptions{wrap: wrap})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"README.md": "new\n"}, "feature")
		pr := env.createPR("alice", "406", "body", "feature", "main")
		_, in, m := runIngest(t, env, pr.GetNumber())
		if in.Readable || !hasReason(in.Reasons, facts.ReasonDiffTooLarge) || m.Diff.State != ingest.DiffStateTooLarge {
			t.Errorf("406 result input=%+v diff=%+v", in, m.Diff)
		}
	})

	t.Run("oversized base file", func(t *testing.T) {
		env := newEnv(t, envOptions{serviceOpts: func(o *ingest.Options) {
			o.MaxFileBytes = 5
		}})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "1234567890\n"}, "base")
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"README.md": "abcdefghij\n"}, "feature")
		pr := env.createPR("alice", "bigfile", "body", "feature", "main")
		_, in, m := runIngest(t, env, pr.GetNumber())
		if in.Readable || !hasReason(in.Reasons, facts.ReasonTooLarge) {
			t.Errorf("input=%+v, want unreadable too_large", in)
		}
		state := ""
		for _, f := range m.Files {
			if f.Path == "README.md" {
				state = f.State
			}
		}
		if state != ingest.FileStateTooLarge {
			t.Errorf("base file state = %q, want too_large (%+v)", state, m.Files)
		}
	})

	t.Run("budget overflow", func(t *testing.T) {
		env := newEnv(t, envOptions{serviceOpts: func(o *ingest.Options) {
			o.MaxBaseFiles = 1
		}})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"a.txt": "a\n", "b.txt": "b\n"}, "base")
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"a.txt": "aa\n", "b.txt": "bb\n"}, "feature")
		pr := env.createPR("alice", "budget", "body", "feature", "main")
		_, in, m := runIngest(t, env, pr.GetNumber())
		if in.Readable || !hasReason(in.Reasons, facts.ReasonBudget) {
			t.Errorf("input=%+v, want unreadable budget", in)
		}
		budget := 0
		for _, f := range m.Files {
			if f.State == ingest.FileStateBudget {
				budget++
			}
		}
		if budget != 1 {
			t.Errorf("budget files = %d, want 1 (%+v)", budget, m.Files)
		}
	})

	t.Run("invalid UTF-8 path", func(t *testing.T) {
		env := newEnv(t, envOptions{})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		badName := string([]byte{0xff, 'b', 'a', 'd'}) + ".txt"
		env.fake.PushWith(t, "alice", "acme", "app", "feature", "bad path", func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, badName), []byte("x\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		})
		pr := env.createPR("alice", "bad path", "body", "feature", "main")
		snap, in, _ := runIngest(t, env, pr.GetNumber())
		if snap.Complete || in.Complete || in.Readable {
			t.Errorf("invalid UTF-8 path complete=%v/%v readable=%v", snap.Complete, in.Complete, in.Readable)
		}
		if !hasReason(in.Reasons, facts.ReasonInvalidPath) {
			t.Errorf("reasons = %v, want invalid_path", in.Reasons)
		}
	})

	t.Run("oversized files page at every per_page", func(t *testing.T) {
		wrap := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/pulls/") && strings.HasSuffix(r.URL.Path, "/files") {
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Length", strconv.FormatInt(gh.MaxResponseBytes+1, 10))
					w.WriteHeader(http.StatusOK)
					return
				}
				next.ServeHTTP(w, r)
			})
		}
		env := newEnv(t, envOptions{wrap: wrap})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"a.txt": "a\n"}, "feature")
		pr := env.createPR("alice", "page", "body", "feature", "main")
		snap, in, _ := runIngest(t, env, pr.GetNumber())
		if snap.Complete || in.Complete || in.Readable {
			t.Errorf("oversized page complete=%v/%v readable=%v", snap.Complete, in.Complete, in.Readable)
		}
		if !hasReason(in.Reasons, facts.ReasonFilesTruncated) {
			t.Errorf("reasons = %v, want files_truncated", in.Reasons)
		}
	})

	t.Run("truncated tree", func(t *testing.T) {
		wrap := func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.URL.Path, "/git/trees/") {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"sha":"0000000000000000000000000000000000000000","tree":[],"truncated":true}`))
					return
				}
				next.ServeHTTP(w, r)
			})
		}
		env := newEnv(t, envOptions{wrap: wrap})
		env.appendPolicy(env.basePolicy())
		env.fake.Push(t, "alice", "acme", "app", "main", map[string]any{"README.md": "base\n"}, "base")
		env.fake.Push(t, "alice", "acme", "app", "feature", map[string]any{"a.txt": "a\n"}, "feature")
		pr := env.createPR("alice", "tree", "body", "feature", "main")
		snap, in, _ := runIngest(t, env, pr.GetNumber())
		if snap.Complete || in.Complete || in.Readable {
			t.Errorf("truncated tree complete=%v/%v readable=%v", snap.Complete, in.Complete, in.Readable)
		}
		if !hasReason(in.Reasons, facts.ReasonLinksTruncated) {
			t.Errorf("reasons = %v, want links_truncated", in.Reasons)
		}
	})

	t.Run("symlink loop", func(t *testing.T) {
		env := newEnv(t, envOptions{})
		env.appendPolicy(env.basePolicy())
		env.fake.PushWith(t, "alice", "acme", "app", "main", "links", func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("base\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join(dir, ".github"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("../loop", filepath.Join(dir, ".github", "workflows")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(".github/workflows", filepath.Join(dir, "loop")); err != nil {
				t.Fatal(err)
			}
		})
		env.fake.PushWith(t, "alice", "acme", "app", "feature", "change", func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("new\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		})
		pr := env.createPR("alice", "loop", "body", "feature", "main")
		snap, in, _ := runIngest(t, env, pr.GetNumber())
		if snap.Complete || in.Complete || in.Readable {
			t.Errorf("symlink loop complete=%v/%v readable=%v", snap.Complete, in.Complete, in.Readable)
		}
		if !hasReason(in.Reasons, facts.ReasonLinkLoop) {
			t.Errorf("reasons = %v, want link_loop", in.Reasons)
		}
	})
}
