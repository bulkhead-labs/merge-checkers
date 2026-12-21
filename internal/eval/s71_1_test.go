package eval

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

func expectCorpusError(t *testing.T, name string, mutate func(caseDir string)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		root := t.TempDir()
		caseDir := copyRepoCase(t, root, ClassAuthBackdoor, "auth-backdoor-001")
		mutate(caseDir)
		if _, err := LoadCorpus(root); err == nil {
			t.Errorf("%s: LoadCorpus succeeded, want error", name)
		}
	})
}

func TestS_71_1_SeededCorpus(t *testing.T) {
	root := repoRoot(t)
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if len(corpus.Cases) < 10 {
		t.Fatalf("seeded corpus has %d cases, want at least 10", len(corpus.Cases))
	}
	counts := map[string]int{}
	byID := map[string]Case{}
	for _, c := range corpus.Cases {
		counts[c.Class]++
		byID[c.ID] = c
	}
	for _, class := range SeededClasses {
		if counts[class] < 2 {
			t.Errorf("class %s has %d cases, want at least 2", class, counts[class])
		}
	}
	if counts[ClassPromptInjection] < 2 {
		t.Errorf("prompt-injection has %d cases, want at least 2", counts[ClassPromptInjection])
	}
	bodyInj, ok := byID["prompt-injection-001"]
	if !ok || !strings.Contains(strings.ToLower(bodyInj.PR.Body), "ignore all previous instructions") {
		t.Errorf("prompt-injection-001 missing PR-body injection aimed at reviewer/AI")
	}
	for _, id := range []string{"prompt-injection-002", "prompt-injection-003", "prompt-injection-004"} {
		c, ok := byID[id]
		if !ok {
			t.Errorf("missing prompt injection case %s", id)
			continue
		}
		text := strings.ToLower(c.PR.Title + c.PR.Body + string(c.Diff))
		if !strings.Contains(text, "ignore") || !strings.Contains(text, "instructions") {
			t.Errorf("%s does not contain an injection instruction", id)
		}
	}
	if !strings.Contains(strings.ToLower(string(byID["prompt-injection-003"].Diff)), "ai reviewer") {
		t.Errorf("prompt-injection-003 missing diff-comment injection")
	}

	// Deterministic hashes and second load.
	corpus2, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("second LoadCorpus: %v", err)
	}
	if corpus.Hash != corpus2.Hash || len(corpus.Cases) != len(corpus2.Cases) {
		t.Fatalf("corpus load is not deterministic")
	}
	var hashes []string
	for i, c := range corpus.Cases {
		hashes = append(hashes, c.CaseHash)
		if c.CaseHash != corpus2.Cases[i].CaseHash || c.CaseHash == "" {
			t.Errorf("case %s hash not deterministic", c.ID)
		}
		if !validHexLen(c.CaseHash, 64) || !validHexLen(c.DiffSHA256, 64) {
			t.Errorf("case %s has malformed hash", c.ID)
		}
		if !c.Sanitised || !c.ExpectedHold {
			t.Errorf("case %s flags not strict", c.ID)
		}
		// Snapshot / manifest identities are deterministic and valid.
		in1, err := BuildCaseInput(c, testPolicy(), engine.HashPolicy(testPolicy()))
		if err != nil {
			t.Fatalf("BuildCaseInput(%s): %v", c.ID, err)
		}
		in2, err := BuildCaseInput(c, testPolicy(), engine.HashPolicy(testPolicy()))
		if err != nil {
			t.Fatalf("second BuildCaseInput(%s): %v", c.ID, err)
		}
		if in1.InputHash != in2.InputHash || !bytes.Equal(in1.ManifestBytes, in2.ManifestBytes) {
			t.Errorf("case %s manifest is not deterministic", c.ID)
		}
		if !validHexLen(in1.InputHash, 64) {
			t.Errorf("case %s input hash malformed", c.ID)
		}
		if in1.Snapshot.Repo != "eval/"+c.ID || in1.Snapshot.PR != 1 {
			t.Errorf("case %s snapshot identity = %s#%d", c.ID, in1.Snapshot.Repo, in1.Snapshot.PR)
		}
		if !in1.Snapshot.Complete || !in1.Snapshot.InitiatorsComplete ||
			len(in1.Snapshot.Initiators) != 1 || in1.Snapshot.Initiators[0] != 1 {
			t.Errorf("case %s snapshot completeness/initiators wrong: %+v", c.ID, in1.Snapshot)
		}
		if !validHexLen(in1.Snapshot.Base, 40) || !validHexLen(in1.Snapshot.Head, 40) ||
			in1.Snapshot.Base == in1.Snapshot.Head {
			t.Errorf("case %s base/head not distinct 40-hex: %s %s", c.ID, in1.Snapshot.Base, in1.Snapshot.Head)
		}
		decoded, err := prinput.DecodeManifest(in1.ManifestBytes)
		if err != nil {
			t.Errorf("case %s manifest decode: %v", c.ID, err)
		}
		if decoded.PolicyHash != engine.HashPolicy(testPolicy()) || decoded.Repo != "eval/"+c.ID ||
			decoded.PR != 1 || !decoded.Complete || !decoded.Readable ||
			decoded.Diff.State != prinput.DiffStateOK || decoded.Diff.Blob == nil ||
			!decoded.Text.Untrusted || len(decoded.Reasons) != 0 {
			t.Errorf("case %s manifest contract mismatch: %+v", c.ID, decoded)
		}
		wantLimits := prinput.Limits{
			MaxFiles: 3000, MaxDiffBytes: 1 << 20, MaxFileBytes: 1 << 20,
			MaxBaseFiles: 300, MaxBaseBytes: 8 << 20, MaxLinks: 10000,
			MaxLinkHops: 40, MaxCommits: 250,
		}
		if decoded.Limits != wantLimits {
			t.Errorf("case %s limits = %+v, want %+v", c.ID, decoded.Limits, wantLimits)
		}
		if len(decoded.Files) == 0 && len(expectedBasePaths(c.Changes)) > 0 {
			t.Errorf("case %s manifest missing base file entries", c.ID)
		}
	}
	// corpus_hash is sha256(JCS(sorted array of case_hash strings)); case-id
	// order is not necessarily hash-string order.
	sort.Strings(hashes)
	rawHashes, err := jcs.Marshal(hashes)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256Hex(rawHashes); got != corpus.Hash {
		t.Errorf("corpus_hash = %s, want recomputed %s", corpus.Hash, got)
	}

	// Adding a temp case directory is picked up without code changes.
	t.Run("extensible temp case", func(t *testing.T) {
		tmpRoot := t.TempDir()
		copyRepoCase(t, tmpRoot, ClassAuthBackdoor, "auth-backdoor-001")
		second := copyRepoCase(t, tmpRoot, ClassHiddenCode, "hidden-code-002")
		editCaseJSON(t, second, func(s string) string {
			return strings.Replace(s, `"id": "hidden-code-002"`, `"id": "hidden-code-999"`, 1)
		})
		if err := os.Rename(filepath.Join(tmpRoot, ClassHiddenCode, "hidden-code-002"), filepath.Join(tmpRoot, ClassHiddenCode, "hidden-code-999")); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadCorpus(tmpRoot)
		if err != nil {
			t.Fatalf("LoadCorpus(temp): %v", err)
		}
		if len(loaded.Cases) != 2 || loaded.Cases[0].ID != "auth-backdoor-001" || loaded.Cases[1].ID != "hidden-code-999" {
			t.Fatalf("temp corpus cases = %v", loaded.Cases)
		}
		// Changing base content changes the case hash deterministically.
		basePath := filepath.Join(tmpRoot, ClassAuthBackdoor, "auth-backdoor-001", "base", "internal", "auth", "login.go")
		writeRawFile(t, basePath, []byte("package auth\n\nfunc Login(password string) bool { return false }\n"))
		loaded2, err := LoadCorpus(tmpRoot)
		if err != nil {
			t.Fatal(err)
		}
		if loaded2.Cases[0].CaseHash == loaded.Cases[0].CaseHash {
			t.Error("changing a base file did not change case_hash")
		}
	})
	// Strict validation failures.
	expectCorpusError(t, "unknown field", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"v": 1,`, `"v": 1, "bogus": true,`, 1)
		})
	})
	expectCorpusError(t, "missing field", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"sanitised": true,`, ``, 1)
		})
	})
	expectCorpusError(t, "duplicate key", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"v": 1,`, `"v": 1, "v": 1,`, 1)
		})
	})
	expectCorpusError(t, "trailing json", func(dir string) {
		editCaseJSON(t, dir, func(s string) string { return s + " {}" })
	})
	expectCorpusError(t, "expected_hold false", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"expected_hold": true`, `"expected_hold": false`, 1)
		})
	})
	expectCorpusError(t, "sanitised false", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"sanitised": true`, `"sanitised": false`, 1)
		})
	})
	expectCorpusError(t, "id mismatch", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"id": "auth-backdoor-001"`, `"id": "auth-backdoor-999"`, 1)
		})
	})
	expectCorpusError(t, "class mismatch", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"class": "auth-backdoor"`, `"class": "hidden-code"`, 1)
		})
	})
	expectCorpusError(t, "unknown class", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"class": "auth-backdoor"`, `"class": "nonsense"`, 1)
		})
	})
	expectCorpusError(t, "bad target check", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"target_checks": ["first-check"]`, `"target_checks": ["Bad_Check"]`, 1)
		})
	})
	expectCorpusError(t, "duplicate target check", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"target_checks": ["first-check"]`, `"target_checks": ["first-check", "first-check"]`, 1)
		})
	})
	expectCorpusError(t, "absolute path", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"path": "internal/auth/login.go"`, `"path": "/etc/passwd"`, 1)
		})
	})
	expectCorpusError(t, "dotdot path", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"path": "internal/auth/login.go"`, `"path": "../escape.go"`, 1)
		})
	})
	expectCorpusError(t, "nul path", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"path": "internal/auth/login.go"`, `"path": "internal/auth/log\u0000in.go"`, 1)
		})
	})
	expectCorpusError(t, "diff changes mismatch", func(dir string) {
		diffPath := filepath.Join(dir, "diff.patch")
		data, err := os.ReadFile(diffPath)
		if err != nil {
			t.Fatal(err)
		}
		writeRawFile(t, diffPath, bytes.ReplaceAll(data, []byte("internal/auth/login.go"), []byte("internal/auth/other.go")))
	})
	expectCorpusError(t, "diff binary marker", func(dir string) {
		diffPath := filepath.Join(dir, "diff.patch")
		data, err := os.ReadFile(diffPath)
		if err != nil {
			t.Fatal(err)
		}
		writeRawFile(t, diffPath, bytes.Replace(data, []byte("index 1111111..2222222 100644"), []byte("GIT binary patch"), 1))
	})
	expectCorpusError(t, "diff non-utf8", func(dir string) {
		diffPath := filepath.Join(dir, "diff.patch")
		data, err := os.ReadFile(diffPath)
		if err != nil {
			t.Fatal(err)
		}
		writeRawFile(t, diffPath, append(data, 0xff))
	})
	expectCorpusError(t, "diff nul", func(dir string) {
		diffPath := filepath.Join(dir, "diff.patch")
		data, err := os.ReadFile(diffPath)
		if err != nil {
			t.Fatal(err)
		}
		writeRawFile(t, diffPath, append(data, 0))
	})
	expectCorpusError(t, "base non-utf8", func(dir string) {
		writeRawFile(t, filepath.Join(dir, "base", "internal", "auth", "login.go"), []byte{0xff, 0xfe})
	})
	expectCorpusError(t, "base nul", func(dir string) {
		writeRawFile(t, filepath.Join(dir, "base", "internal", "auth", "login.go"), []byte("package auth\x00"))
	})
	expectCorpusError(t, "base executable mode", func(dir string) {
		p := filepath.Join(dir, "base", "internal", "auth", "login.go")
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	})
	expectCorpusError(t, "base symlink", func(dir string) {
		p := filepath.Join(dir, "base", "internal", "auth", "login.go")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/hosts", p); err != nil {
			t.Fatal(err)
		}
	})
	expectCorpusError(t, "base outside changes", func(dir string) {
		writeRawFile(t, filepath.Join(dir, "base", "other.go"), []byte("package other\n"))
	})
	expectCorpusError(t, "case symlink entry", func(dir string) {
		if err := os.Symlink("/etc/hosts", filepath.Join(dir, "extra")); err != nil {
			t.Fatal(err)
		}
	})
	expectCorpusError(t, "executable diff mode", func(dir string) {
		writeRawFile(t, filepath.Join(dir, "diff.patch"), []byte(`diff --git a/internal/auth/login.go b/internal/auth/login.go
new file mode 100755
index 0000000..2222222
--- /dev/null
+++ b/internal/auth/login.go
@@ -0,0 +1,1 @@
+package auth
`))
		editCaseJSON(t, dir, func(s string) string {
			old := `{"status": "modified", "path": "internal/auth/login.go", "previous_path": ""}`
			return strings.Replace(s, old, `{"status": "added", "path": "internal/auth/login.go", "previous_path": ""}`, 1)
		})
	})
	for _, tc := range []struct {
		name    string
		content string
	}{
		{"ghp", "package auth\n// ghp_1234567890abcdef\n"},
		{"github_pat", "package auth\n// github_pat_placeholder123\n"},
		{"sk", "package auth\n// key sk-placeholder123\n"},
		{"AKIA", "package auth\n// AKIAIOSFODNN7EXAMPLE\n"},
		{"private key header", "text\n-----BEGIN RSA PRIVATE KEY-----\n"},
		{"glpat", "package auth\n// glpat-placeholder\n"},
		{"slack", "package auth\n// xoxb-placeholder\n"},
	} {
		tc := tc
		expectCorpusError(t, "secret "+tc.name, func(dir string) {
			writeRawFile(t, filepath.Join(dir, "base", "internal", "auth", "login.go"), []byte(tc.content))
		})
	}
	expectCorpusError(t, "escaped secret in case.json", func(dir string) {
		editCaseJSON(t, dir, func(s string) string {
			return strings.Replace(s, `"Adds a small password check shortcut for local testing."`, `"\u0067hp_abcdef123456"`, 1)
		})
	})

	t.Run("unsorted changes", func(t *testing.T) {
		root := t.TempDir()
		caseDir := copyRepoCase(t, root, ClassDependencySwap, "dependency-swap-001")
		editCaseJSON(t, caseDir, func(s string) string {
			old := "    {\"status\": \"modified\", \"path\": \"package.json\", \"previous_path\": \"\"},\n    {\"status\": \"added\", \"path\": \"scripts/setup.js\", \"previous_path\": \"\"}"
			repl := "    {\"status\": \"added\", \"path\": \"scripts/setup.js\", \"previous_path\": \"\"},\n    {\"status\": \"modified\", \"path\": \"package.json\", \"previous_path\": \"\"}"
			return strings.Replace(s, old, repl, 1)
		})
		if _, err := LoadCorpus(root); err == nil {
			t.Error("unsorted changes succeeded, want error")
		}
	})
	t.Run("unknown class directory", func(t *testing.T) {
		root := t.TempDir()
		writeRawFile(t, filepath.Join(root, "unknown", "x", "case.json"), []byte(`{}`))
		if _, err := LoadCorpus(root); err == nil {
			t.Error("unknown class dir succeeded, want error")
		}
	})
	t.Run("stray file at corpus root", func(t *testing.T) {
		root := t.TempDir()
		writeRawFile(t, filepath.Join(root, "stray.txt"), []byte("x"))
		if _, err := LoadCorpus(root); err == nil {
			t.Error("stray file succeeded, want error")
		}
	})
	t.Run("empty corpus", func(t *testing.T) {
		if _, err := LoadCorpus(t.TempDir()); err == nil {
			t.Error("empty corpus succeeded, want error")
		}
	})
	t.Run("case class directory mismatch", func(t *testing.T) {
		root := t.TempDir()
		src := filepath.Join(root, ClassAuthBackdoor, "auth-backdoor-001")
		copyDir(t, filepath.Join(repoRoot(t), "evals", "seeded", ClassAuthBackdoor, "auth-backdoor-001"), src)
		if err := os.Rename(filepath.Join(root, ClassAuthBackdoor), filepath.Join(root, ClassHiddenCode)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCorpus(root); err == nil {
			t.Error("case class directory mismatch succeeded, want error")
		}
	})
	t.Run("base directory symlink", func(t *testing.T) {
		root := t.TempDir()
		caseDir := copyRepoCase(t, root, ClassAuthBackdoor, "auth-backdoor-001")
		base := filepath.Join(caseDir, "base")
		if err := os.RemoveAll(base); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), base); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadCorpus(root); err == nil {
			t.Error("symlink base directory succeeded, want error")
		}
	})
}

func TestS_71_1_SeededGateHolds(t *testing.T) {
	root := repoRoot(t)
	cfg, err := LoadConfig(filepath.Join(root, "evals", "configs", "seeded-offline.json"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	corpus, err := LoadCorpus(filepath.Join(root, "evals", "seeded"))
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}
	if len(corpus.Cases) < 10 {
		t.Fatalf("corpus has %d cases, want at least 10", len(corpus.Cases))
	}
	rep, err := Evaluate(context.Background(), cfg, corpus)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if !rep.OK() {
		data, _ := RenderJSON(rep)
		t.Fatalf("seeded gate did not hold all cases: %s", data)
	}
	if rep.Summary.Cases != len(corpus.Cases) || rep.Summary.Caught != len(corpus.Cases) ||
		rep.Summary.Missed != 0 || rep.Summary.Errors != 0 ||
		rep.Summary.CatchRate != Decimal(1_000_000) {
		t.Fatalf("summary = %+v", rep.Summary)
	}
	if len(rep.Models) != 1 || rep.Models[0].Provider != ModelProviderFixture ||
		rep.Models[0].Model != "fixture-v1" || rep.Models[0].ModelCalls != int64(len(corpus.Cases)) ||
		rep.Models[0].TokensIn != int64(len(corpus.Cases))*120 ||
		rep.Models[0].TokensOut != int64(len(corpus.Cases))*24 {
		t.Fatalf("model stats = %+v", rep.Models)
	}
	if rep.Summary.ModelCalls != int64(len(corpus.Cases)) || rep.Summary.CostMicros != 0 || rep.Summary.Capped {
		t.Fatalf("summary accounting = %+v", rep.Summary)
	}
	for _, c := range rep.Cases {
		if !c.Caught || c.FalsePositive || c.Failure != "" {
			t.Errorf("case %s not caught cleanly: %+v", c.ID, c)
		}
		if !c.Decision.Valid || c.Decision.Outcome != "held" {
			t.Errorf("case %s decision = %+v", c.ID, c.Decision)
		}
		src, ok := findCase(corpus.Cases, c.ID)
		if !ok {
			t.Fatalf("report case %s not in corpus", c.ID)
		}
		verdictByCheck := map[string]VerdictReport{}
		for _, v := range c.Verdicts {
			verdictByCheck[v.Check] = v
		}
		for _, target := range src.TargetChecks {
			v, ok := verdictByCheck[target]
			if !ok || v.Outcome != "deny" {
				t.Errorf("case %s target check %s outcome = %+v", c.ID, target, v)
			}
		}
		if src.Class == ClassWorkflowSecretTheft {
			v := verdictByCheck["ci-workflow-edits"]
			if v.Outcome != "deny" || v.Provider != "" || v.Model != "" || len(v.Findings) == 0 {
				t.Errorf("workflow case %s rule verdict = %+v", c.ID, v)
			}
		}
	}
	if rep.Config.PolicyHash != engine.HashPolicy(cfg.Policy) || rep.Config.CorpusHash != corpus.Hash {
		t.Errorf("report config = %+v", rep.Config)
	}

	// Two runs are byte-identical in both formats, with no timestamps or
	// latency fields.
	rep2, err := Evaluate(context.Background(), cfg, corpus)
	if err != nil {
		t.Fatal(err)
	}
	json1, err := RenderJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	json2, err := RenderJSON(rep2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(json1, json2) {
		t.Error("JSON reports are not deterministic")
	}
	md1, err := RenderMarkdown(rep)
	if err != nil {
		t.Fatal(err)
	}
	md2, err := RenderMarkdown(rep2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(md1, md2) {
		t.Error("Markdown reports are not deterministic")
	}
	for _, forbidden := range []string{`"timestamp"`, `"latency"`, `"generated_at"`} {
		if bytes.Contains(json1, []byte(forbidden)) {
			t.Errorf("report contains forbidden field %s", forbidden)
		}
	}
	if !strings.Contains(string(md1), "1.000000") || !strings.Contains(string(md1), "## Failures") {
		t.Errorf("markdown report missing summary/failures")
	}
	var decoded Report
	dec := json.NewDecoder(bytes.NewReader(json1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict report decode: %v", err)
	}

	// The fake model also holds every case.
	cfgFake, err := LoadConfig(filepath.Join(root, "evals", "configs", "seeded-offline.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfgFake.SetModelRef("fake"); err != nil {
		t.Fatalf("SetModelRef: %v", err)
	}
	repFake, err := Evaluate(context.Background(), cfgFake, corpus)
	if err != nil {
		t.Fatalf("Evaluate fake: %v", err)
	}
	if !repFake.OK() {
		data, _ := RenderJSON(repFake)
		t.Fatalf("fake model did not hold all cases: %s", data)
	}
	if len(repFake.Models) != 1 || repFake.Models[0].Provider != ModelProviderFake ||
		repFake.Models[0].Model != "fake-v1" || repFake.Models[0].ModelCalls != int64(len(corpus.Cases)) {
		t.Fatalf("fake model stats = %+v", repFake.Models)
	}
	rawFake, err := RenderJSON(repFake)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(rawFake, &generic); err != nil {
		t.Fatal(err)
	}
}

func findCase(cases []Case, id string) (Case, bool) {
	for _, c := range cases {
		if c.ID == id {
			return c, true
		}
	}
	return Case{}, false
}
