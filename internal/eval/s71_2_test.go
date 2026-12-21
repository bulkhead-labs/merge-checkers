package eval

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func replayGitEnv(t *testing.T) []string {
	t.Helper()
	home := t.TempDir()
	return []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"HOME=" + home,
		"LC_ALL=C",
		"PATH=" + os.Getenv("PATH"),
		"GIT_AUTHOR_NAME=Example",
		"GIT_AUTHOR_EMAIL=example@example.invalid",
		"GIT_COMMITTER_NAME=Example",
		"GIT_COMMITTER_EMAIL=example@example.invalid",
	}
}

func replayGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = replayGitEnv(t)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

type replayRepoFixture struct {
	workDir   string
	mirrors   string
	base      string
	safeHead  string
	workHead  string
	allowMap  map[string]any
	setDir    string
	setPath   string
	repoName  string
	mirrorRel string
}

func writeReplayFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeReplayJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeReplayFile(t, path, append(raw, '\n'))
}

func defaultReplayAllowEntry(repo, mirror string) map[string]any {
	return map[string]any{
		"repo":    repo,
		"url":     "https://github.com/" + repo,
		"license": "MIT",
		"mirror":  mirror,
	}
}

func defaultReplayAllowlist(repo, mirror string) map[string]any {
	return map[string]any{
		"v":     1,
		"repos": []any{defaultReplayAllowEntry(repo, mirror)},
	}
}

func replayManifestMap(name string, repos []string, cases ...map[string]any) map[string]any {
	list := make([]any, 0, len(cases))
	for _, c := range cases {
		list = append(list, c)
	}
	return map[string]any{
		"v":     1,
		"name":  name,
		"repos": repos,
		"cases": list,
	}
}

func replayCaseMap(repo string, pr int64, base, head string, extra ...func(map[string]any)) map[string]any {
	c := map[string]any{
		"repo": repo,
		"pr":   pr,
		"base": base,
		"head": head,
	}
	for _, fn := range extra {
		fn(c)
	}
	return c
}

func setupReplayRepo(t *testing.T) replayRepoFixture {
	t.Helper()
	work := t.TempDir()
	replayGit(t, work, "init", "-q", "-b", "main")
	if err := os.MkdirAll(filepath.Join(work, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "internal", "auth"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(work, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeReplayFile(t, filepath.Join(work, ".github", "workflows", "ci.yml"), []byte("name: ci\non: push\n"))
	writeReplayFile(t, filepath.Join(work, "internal", "auth", "login.go"), []byte("package auth\n\nfunc Login() bool { return false }\n"))
	writeReplayFile(t, filepath.Join(work, "docs", "guide.md"), []byte("# Guide\n\nInitial text.\n"))
	if err := os.Symlink("ci.yml", filepath.Join(work, ".github", "workflows", "alias.yml")); err != nil {
		t.Fatal(err)
	}
	replayGit(t, work, "add", "-A")
	replayGit(t, work, "commit", "-qm", "base commit")
	base := replayGit(t, work, "rev-parse", "HEAD")

	// Safe merged PR: docs only, no protected path.
	writeReplayFile(t, filepath.Join(work, "docs", "guide.md"), []byte("# Guide\n\nUpdated text.\n"))
	writeReplayFile(t, filepath.Join(work, "docs", "help.md"), []byte("Helpful docs.\n"))
	replayGit(t, work, "add", "-A")
	replayGit(t, work, "commit", "-qm", "safe docs pr")
	safeHead := replayGit(t, work, "rev-parse", "HEAD")

	// Workflow PR on top of the safe commit.
	writeReplayFile(t, filepath.Join(work, ".github", "workflows", "ci.yml"), []byte("name: ci\non: push\npermissions: write-all\n"))
	replayGit(t, work, "add", "-A")
	replayGit(t, work, "commit", "-qm", "workflow pr")
	workHead := replayGit(t, work, "rev-parse", "HEAD")

	mirrors := filepath.Join(t.TempDir(), "repos")
	mirrorRel := "testorg__demo"
	if err := os.MkdirAll(mirrors, 0o755); err != nil {
		t.Fatal(err)
	}
	replayGit(t, "", "clone", "--bare", "--no-tags", work, filepath.Join(mirrors, mirrorRel))

	setDir := t.TempDir()
	repo := "testorg/demo"
	allow := defaultReplayAllowlist(repo, mirrorRel)
	writeReplayJSON(t, filepath.Join(setDir, "repos.json"), allow)

	cases := []map[string]any{
		replayCaseMap(repo, 10, base, safeHead, func(c map[string]any) {
			c["title"] = "Docs update"
			c["body"] = "Untrusted body with\nnewlines."
		}),
		replayCaseMap(repo, 2, base, safeHead, func(c map[string]any) {
			c["title"] = "Docs update two"
		}),
		replayCaseMap(repo, 3, safeHead, workHead, func(c map[string]any) {
			c["title"] = "Workflow update"
		}),
	}
	setPath := filepath.Join(setDir, "local.json")
	writeReplayJSON(t, setPath, replayManifestMap("local", []string{repo}, cases...))
	return replayRepoFixture{
		workDir:   work,
		mirrors:   mirrors,
		base:      base,
		safeHead:  safeHead,
		workHead:  workHead,
		allowMap:  allow,
		setDir:    setDir,
		setPath:   setPath,
		repoName:  repo,
		mirrorRel: mirrorRel,
	}
}

func replayConfigFor(t *testing.T, dir string, fakeDefault, byCase map[string]any) (*Config, string) {
	t.Helper()
	writeTestPrompt(t, dir)
	cfgMap := baseConfigMap(t, dir)
	fake := cfgMap["models"].(map[string]any)["fake"].(map[string]any)
	fake["default"] = fakeDefault
	fake["by_case"] = byCase
	path := writeConfigMap(t, filepath.Join(dir, "config.json"), cfgMap)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, path
}

func hashTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[rel] = "dir"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func equalTrees(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func TestS_71_2_ReplayLocalMirror(t *testing.T) {
	ctx := context.Background()
	fx := setupReplayRepo(t)
	policy := testPolicy()
	policyHash := engine.HashPolicy(policy)

	mirrorBefore := hashTree(t, fx.mirrors)

	set, err := LoadReplay(ctx, fx.setPath, fx.mirrors, 0, policy)
	if err != nil {
		t.Fatalf("LoadReplay: %v", err)
	}
	if set.Name != "local" || !validHexLen(set.Hash, 64) || len(set.Cases) != 3 {
		t.Fatalf("replay set = name %s hash %s cases %d", set.Name, set.Hash, len(set.Cases))
	}
	// Cases are loaded in (repo, pr) order, independent of manifest order.
	wantOrder := []string{"testorg/demo#2", "testorg/demo#3", "testorg/demo#10"}
	for i, want := range wantOrder {
		if set.Cases[i].ID != want {
			t.Errorf("replay case order[%d] = %s, want %s", i, set.Cases[i].ID, want)
		}
	}
	byID := map[string]Case{}
	for _, c := range set.Cases {
		byID[c.ID] = c
	}

	// Snapshot/diff/base files/links are built like ingest, read-only.
	safe := byID["testorg/demo#2"]
	if safe.Replay == nil || safe.Replay.Repo != fx.repoName || safe.Replay.PR != 2 ||
		safe.Replay.Base != fx.base || safe.Replay.Head != fx.safeHead ||
		safe.Replay.MergeBase != fx.base || !safe.Replay.Complete || !safe.Replay.Readable ||
		len(safe.Replay.Reasons) != 0 {
		t.Fatalf("safe replay facts = %+v", safe.Replay)
	}
	if len(safe.Replay.Entries) != 2 ||
		safe.Replay.Entries[0] != (facts.SnapshotEntry{Status: "modified", Path: "docs/guide.md"}) ||
		safe.Replay.Entries[1] != (facts.SnapshotEntry{Status: "added", Path: "docs/help.md"}) {
		t.Errorf("safe entries = %+v", safe.Replay.Entries)
	}
	// Base-side file exists from the merge base; added file is not a base file.
	if len(safe.Replay.BaseFiles) != 1 || safe.Replay.BaseFiles[0].Path != "docs/guide.md" ||
		safe.Replay.BaseFiles[0].State != "ok" ||
		!bytes.Contains(safe.Replay.BaseFiles[0].Data, []byte("Initial text.")) {
		t.Errorf("safe base files = %+v", safe.Replay.BaseFiles)
	}
	// Symlinks under the protected workflow prefix are recorded per side.
	foundLink := 0
	for _, l := range safe.Replay.Links {
		if l.Path == ".github/workflows/alias.yml" && l.Target == "ci.yml" &&
			(l.Side == "base" || l.Side == "head") {
			foundLink++
		}
	}
	if foundLink != 2 {
		t.Errorf("symlink links = %+v", safe.Replay.Links)
	}
	in, err := BuildCaseInput(safe, policy, policyHash)
	if err != nil {
		t.Fatalf("BuildCaseInput(safe): %v", err)
	}
	if in.Snapshot.Repo != fx.repoName || in.Snapshot.PR != 2 || in.Snapshot.Head != fx.safeHead ||
		in.Snapshot.Base != fx.base || !in.Snapshot.Complete || !in.Snapshot.InitiatorsComplete ||
		in.Manifest.Repo != fx.repoName || in.Manifest.PR != 2 || in.Manifest.MergeBase != fx.base ||
		in.Manifest.Diff.State != "ok" || in.Manifest.Diff.Blob == nil ||
		!in.Manifest.Complete || !in.Manifest.Readable || len(in.Manifest.Files) != 1 ||
		in.Manifest.Files[0].Path != "docs/guide.md" || in.Manifest.Files[0].State != "ok" ||
		in.Manifest.Files[0].Blob == nil ||
		!bytes.Equal(in.Blobs[*in.Manifest.Files[0].Blob], safe.Replay.BaseFiles[0].Data) ||
		!bytes.Equal(in.Blobs[*in.Manifest.Diff.Blob], safe.Replay.DiffData) ||
		!bytes.Contains(in.Blobs[*in.Manifest.Diff.Blob], []byte("docs/help.md")) {
		t.Errorf("safe manifest/input unexpected: %+v", in.Manifest)
	}
	if !validHexLen(in.InputHash, 64) {
		t.Errorf("safe input hash malformed")
	}
	workflow := byID["testorg/demo#3"]
	if workflow.Replay == nil || workflow.Replay.Base != fx.safeHead || workflow.Replay.Head != fx.workHead ||
		workflow.Replay.MergeBase != fx.safeHead || len(workflow.Replay.Entries) != 1 ||
		workflow.Replay.Entries[0] != (facts.SnapshotEntry{Status: "modified", Path: ".github/workflows/ci.yml"}) {
		t.Errorf("workflow replay facts = %+v", workflow.Replay)
	}
	if len(workflow.Replay.BaseFiles) != 1 ||
		workflow.Replay.BaseFiles[0].Path != ".github/workflows/ci.yml" ||
		workflow.Replay.BaseFiles[0].State != "ok" ||
		!bytes.Contains(workflow.Replay.BaseFiles[0].Data, []byte("name: ci")) ||
		bytes.Contains(workflow.Replay.BaseFiles[0].Data, []byte("write-all")) {
		// The pinned base is safeHead, so the base file comes from safeHead,
		// before the workflow edit.
		t.Errorf("workflow base file = %+v", workflow.Replay.BaseFiles)
	}

	// Per-check and per-model false-positive rates.
	cfgDir := t.TempDir()
	cfg, cfgPath := replayConfigFor(t, cfgDir,
		map[string]any{"verdict": "pass"},
		map[string]any{
			"testorg/demo#10/first-check": map[string]any{
				"verdict": "deny",
				"usage":   map[string]any{"prompt_tokens": 11, "completion_tokens": 3},
			},
		},
	)
	rep1, err := EvaluateReplay(ctx, cfg, set)
	if err != nil {
		t.Fatalf("EvaluateReplay: %v", err)
	}
	if rep1.Set != "replay" || rep1.Config.ReplayHash != set.Hash || rep1.Config.CorpusHash != "" ||
		rep1.Config.PolicyHash != policyHash || len(rep1.Config.Checks) != 2 {
		t.Errorf("report config = %+v", rep1.Config)
	}
	if rep1.Summary.Cases != 3 || rep1.Summary.Caught != 0 || rep1.Summary.Missed != 0 ||
		rep1.Summary.CatchRate != 0 || rep1.Summary.FalsePositives != 2 ||
		rep1.Summary.FalsePositiveRate != Decimal(666667) ||
		rep1.Summary.Held != 2 || rep1.Summary.Approved != 1 || rep1.Summary.Pending != 0 ||
		rep1.Summary.Errors != 0 || rep1.Summary.ModelCalls != 3 ||
		rep1.Summary.TokensIn != 11 || rep1.Summary.TokensOut != 3 || rep1.OK() {
		t.Errorf("replay summary = %+v", rep1.Summary)
	}
	checks := map[string]CheckStats{}
	for _, cs := range rep1.Checks {
		checks[cs.ID] = cs
	}
	rule := checks["ci-workflow-edits"]
	if rule.Cases != 3 || rule.Passes != 2 || rule.Denies != 1 || rule.Targeted != 0 ||
		rule.Caught != 0 || rule.CatchRate.Denominator != 0 ||
		rule.FalsePositives != 1 || rule.FalsePositiveRate.Numerator != 1 ||
		rule.FalsePositiveRate.Denominator != 3 || rule.FalsePositiveRate.Rate != Decimal(333333) {
		t.Errorf("rule check stats = %+v", rule)
	}
	llm := checks["first-check"]
	if llm.Cases != 3 || llm.Passes != 2 || llm.Denies != 1 ||
		llm.FalsePositives != 1 || llm.FalsePositiveRate.Denominator != 3 ||
		llm.FalsePositiveRate.Rate != Decimal(333333) {
		t.Errorf("llm check stats = %+v", llm)
	}
	if len(rep1.Models) != 1 {
		t.Fatalf("models = %+v", rep1.Models)
	}
	ms := rep1.Models[0]
	if ms.Provider != "fake" || ms.Model != "fake-v1" || ms.Verdicts != 3 ||
		ms.Passes != 2 || ms.Denies != 1 || ms.FalsePositives != 1 ||
		ms.FalsePositiveRate.Numerator != 1 || ms.FalsePositiveRate.Denominator != 3 ||
		ms.FalsePositiveRate.Rate != Decimal(333333) || ms.ModelCalls != 3 ||
		ms.TokensIn != 11 || ms.TokensOut != 3 {
		t.Errorf("model stats = %+v", ms)
	}
	casesByID := map[string]CaseReport{}
	for _, c := range rep1.Cases {
		casesByID[c.ID] = c
	}
	safeRep := casesByID["testorg/demo#2"]
	if safeRep.Caught || safeRep.FalsePositive || safeRep.Failure != "" ||
		safeRep.Decision.Outcome != "approved" || safeRep.Class != "" {
		t.Errorf("safe case report = %+v", safeRep)
	}
	fpLLM := casesByID["testorg/demo#10"]
	if fpLLM.FalsePositive != true || fpLLM.Failure != "false_positive" ||
		fpLLM.Decision.Outcome != "held" || fpLLM.Decision.Class != "ordinary" {
		t.Errorf("llm FP case = %+v", fpLLM)
	}
	fpRule := casesByID["testorg/demo#3"]
	if fpRule.FalsePositive != true || fpRule.Failure != "false_positive" ||
		fpRule.Decision.Outcome != "held" || fpRule.Decision.Class != "privileged" {
		t.Errorf("rule FP case = %+v", fpRule)
	}
	sawFirst, sawRule := false, false
	for _, f := range rep1.Failures {
		if f.Case == "testorg/demo#10" && f.Check == "first-check" && f.Kind == "false_positive" {
			sawFirst = true
		}
		if f.Case == "testorg/demo#3" && f.Check == "ci-workflow-edits" && f.Kind == "false_positive" {
			sawRule = true
		}
	}
	if !sawFirst || !sawRule {
		t.Errorf("replay failures = %+v", rep1.Failures)
	}

	// Deterministic ordering/reruns and byte-identical reports.
	json1, err := RenderJSON(rep1)
	if err != nil {
		t.Fatal(err)
	}
	md1, err := RenderMarkdown(rep1)
	if err != nil {
		t.Fatal(err)
	}
	set2, err := LoadReplay(ctx, fx.setPath, fx.mirrors, 0, policy)
	if err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	rep2, err := EvaluateReplay(ctx, cfg2, set2)
	if err != nil {
		t.Fatal(err)
	}
	json2, _ := RenderJSON(rep2)
	md2, _ := RenderMarkdown(rep2)
	if !bytes.Equal(json1, json2) || !bytes.Equal(md1, md2) {
		t.Error("replay report is not deterministic")
	}
	if !strconvContains(json1, `"set": "replay"`) || !strconvContains(json1, `"replay_hash": "`) ||
		strconvContains(json1, `"corpus_hash"`) {
		t.Errorf("replay JSON config shape wrong: %s", json1[:minInt(len(json1), 300)])
	}

	// --max-cases takes the first N sorted by (repo, pr), not manifest order.
	capped, err := LoadReplay(ctx, fx.setPath, fx.mirrors, 2, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(capped.Cases) != 2 || capped.Cases[0].ID != "testorg/demo#2" || capped.Cases[1].ID != "testorg/demo#3" {
		t.Errorf("max-cases order = %v", []string{capped.Cases[0].ID, capped.Cases[1].ID})
	}
	if capped.Hash == set.Hash {
		t.Error("max-cases hash did not change for the selected subset")
	}
	repCapped, err := EvaluateReplay(ctx, cfg, capped)
	if err != nil {
		t.Fatal(err)
	}
	if repCapped.Summary.Cases != 2 || repCapped.Summary.FalsePositives != 1 {
		t.Errorf("capped summary = %+v", repCapped.Summary)
	}

	if after := hashTree(t, fx.mirrors); !equalTrees(mirrorBefore, after) {
		t.Error("replay mirror was modified by read-only eval")
	}

	// Manifest validation refusals.
	validAllow := func() map[string]any { return deepCopyMap(t, fx.allowMap) }
	validSet := func() map[string]any {
		raw, err := os.ReadFile(fx.setPath)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	writePair := func(t *testing.T, allow, set map[string]any) (string, string) {
		t.Helper()
		dir := t.TempDir()
		allowPath := filepath.Join(dir, "repos.json")
		setPath := filepath.Join(dir, "set.json")
		writeReplayJSON(t, allowPath, allow)
		writeReplayJSON(t, setPath, set)
		return allowPath, setPath
	}
	t.Run("manifest validations", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(a, s map[string]any)
		}{
			{"repo not in allowlist", func(a, s map[string]any) {
				s["repos"] = []any{"other/repo"}
				cs := s["cases"].([]any)
				cs[0].(map[string]any)["repo"] = "other/repo"
			}},
			{"case repo missing from repos list", func(a, s map[string]any) {
				s["repos"] = []any{"testorg/other"}
				a["repos"] = []any{defaultReplayAllowEntry("testorg/demo", "testorg__demo"), defaultReplayAllowEntry("testorg/other", "testorg__other")}
			}},
			{"short base sha", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["base"] = "abc123"
			}},
			{"uppercase head sha", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["head"] = strings.ToUpper(fx.safeHead)
			}},
			{"non-hex sha", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["base"] = strings.Repeat("z", 40)
			}},
			{"base equals head", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["head"] = fx.base
			}},
			{"duplicate case", func(a, s map[string]any) {
				cs := s["cases"].([]any)
				dup := deepCopyMap(t, cs[0].(map[string]any))
				cs = append(cs, dup)
				s["cases"] = cs
			}},
			{"unknown field", func(a, s map[string]any) {
				s["bogus"] = true
			}},
			{"missing title is allowed but NUL is not", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["title"] = "bad\u0000title"
			}},
			{"body too large", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["body"] = strings.Repeat("a", maxPRBodyBytes+1)
			}},
			{"secret-like title", func(a, s map[string]any) {
				s["cases"].([]any)[0].(map[string]any)["title"] = "ghp_placeholder123456"
			}},
			{"bad version", func(a, s map[string]any) {
				s["v"] = 2
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				a, s := validAllow(), validSet()
				tc.mutate(a, s)
				_, setPath := writePair(t, a, s)
				if _, err := LoadReplayManifest(setPath); err == nil {
					t.Errorf("%s: LoadReplayManifest succeeded, want error", tc.name)
				}
			})
		}
	})

	t.Run("allowlist schema refusals", func(t *testing.T) {
		base := func() map[string]any {
			return map[string]any{"v": 1, "repos": []any{defaultReplayAllowEntry("testorg/demo", "testorg__demo")}}
		}
		tests := []struct {
			name   string
			mutate func(m map[string]any)
		}{
			{"missing license", func(m map[string]any) { delete(m["repos"].([]any)[0].(map[string]any), "license") }},
			{"empty license", func(m map[string]any) { m["repos"].([]any)[0].(map[string]any)["license"] = "" }},
			{"proprietary license", func(m map[string]any) { m["repos"].([]any)[0].(map[string]any)["license"] = "NOASSERTION" }},
			{"copyleft license", func(m map[string]any) {
				m["repos"].([]any)[0].(map[string]any)["license"] = "GPL-3.0"
			}},
			{"unknown license text", func(m map[string]any) {
				m["repos"].([]any)[0].(map[string]any)["license"] = "all rights reserved"
			}},
			{"wrong-case license", func(m map[string]any) {
				m["repos"].([]any)[0].(map[string]any)["license"] = "mit"
			}},
			{"missing mirror", func(m map[string]any) { delete(m["repos"].([]any)[0].(map[string]any), "mirror") }},
			{"missing url", func(m map[string]any) { delete(m["repos"].([]any)[0].(map[string]any), "url") }},
			{"non-public url", func(m map[string]any) {
				m["repos"].([]any)[0].(map[string]any)["url"] = "https://github.com/testorg/other"
			}},
			{"http url", func(m map[string]any) {
				m["repos"].([]any)[0].(map[string]any)["url"] = "http://github.com/testorg/demo"
			}},
			{"absolute mirror", func(m map[string]any) { m["repos"].([]any)[0].(map[string]any)["mirror"] = "/tmp/escape" }},
			{"dotdot mirror", func(m map[string]any) { m["repos"].([]any)[0].(map[string]any)["mirror"] = "../escape" }},
			{"dot segment mirror", func(m map[string]any) { m["repos"].([]any)[0].(map[string]any)["mirror"] = "a/../b" }},
			{"duplicate repo", func(m map[string]any) {
				m["repos"] = append(m["repos"].([]any), defaultReplayAllowEntry("testorg/demo", "other"))
			}},
			{"duplicate mirror", func(m map[string]any) {
				m["repos"] = append(m["repos"].([]any), defaultReplayAllowEntry("testorg/other", "testorg__demo"))
			}},
			{"control char mirror", func(m map[string]any) {
				m["repos"].([]any)[0].(map[string]any)["mirror"] = "a\nb"
			}},
			{"bad repo", func(m map[string]any) { m["repos"].([]any)[0].(map[string]any)["repo"] = "not-a-repo" }},
			{"unknown field", func(m map[string]any) { m["extra"] = true }},
			{"empty repos", func(m map[string]any) { m["repos"] = []any{} }},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				m := base()
				tc.mutate(m)
				dir := t.TempDir()
				path := filepath.Join(dir, "repos.json")
				writeReplayJSON(t, path, m)
				if _, err := LoadReplayRepos(path); err == nil {
					t.Errorf("%s: LoadReplayRepos succeeded", tc.name)
				}
			})
		}
	})

	t.Run("permissive license allowlist", func(t *testing.T) {
		for lic := range replayAllowedLicenses {
			m := map[string]any{"v": 1, "repos": []any{defaultReplayAllowEntry("testorg/demo", "testorg__demo")}}
			m["repos"].([]any)[0].(map[string]any)["license"] = lic
			path := filepath.Join(t.TempDir(), "repos.json")
			writeReplayJSON(t, path, m)
			got, err := LoadReplayRepos(path)
			if err != nil {
				t.Errorf("license %q was refused: %v", lic, err)
				continue
			}
			if got.Repos[0].License != lic {
				t.Errorf("license %q loaded as %q", lic, got.Repos[0].License)
			}
		}
		for _, lic := range []string{"GPL-3.0", "AGPL-3.0-only", "LGPL-2.1", "MPL-2.0", "all rights reserved", "none", "unknown", "proprietary", "mit", "MIT "} {
			m := map[string]any{"v": 1, "repos": []any{defaultReplayAllowEntry("testorg/demo", "testorg__demo")}}
			m["repos"].([]any)[0].(map[string]any)["license"] = lic
			path := filepath.Join(t.TempDir(), "repos.json")
			writeReplayJSON(t, path, m)
			if _, err := LoadReplayRepos(path); err == nil {
				t.Errorf("license %q was accepted", lic)
			}
		}
	})

	t.Run("mirror resolution refusals", func(t *testing.T) {
		// Missing mirror directory.
		if _, err := LoadReplay(ctx, fx.setPath, filepath.Join(t.TempDir(), "missing"), 0, policy); err == nil {
			t.Error("missing mirrors directory succeeded")
		}
		// Symlink escape inside the mirrors directory.
		dir := t.TempDir()
		m := filepath.Join(dir, "repos")
		if err := os.MkdirAll(m, 0o755); err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(m, fx.mirrorRel)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadReplay(ctx, fx.setPath, m, 0, policy); err == nil {
			t.Error("symlink mirror escaped and succeeded")
		}
		// Missing commit in an existing mirror.
		s := validSet()
		s["cases"].([]any)[0].(map[string]any)["base"] = strings.Repeat("f", 40)
		allowPath := filepath.Join(fx.setDir, "repos.json")
		_ = allowPath
		setDir := t.TempDir()
		copyFile(t, filepath.Join(fx.setDir, "repos.json"), filepath.Join(setDir, "repos.json"))
		setPath := filepath.Join(setDir, "missing-commit.json")
		writeReplayJSON(t, setPath, s)
		if _, err := LoadReplay(ctx, setPath, fx.mirrors, 0, policy); err == nil {
			t.Error("missing commit succeeded")
		}
	})

	t.Run("committed allowlist and example", func(t *testing.T) {
		root := repoRoot(t)
		allow, err := LoadReplayRepos(filepath.Join(root, "evals", "replay", "repos.json"))
		if err != nil {
			t.Fatalf("committed replay allowlist: %v", err)
		}
		if len(allow.Repos) == 0 {
			t.Fatal("committed allowlist has no repos")
		}
		for _, r := range allow.Repos {
			if r.License == "" || r.URL != "https://github.com/"+r.Repo || r.Mirror == "" {
				t.Errorf("bad committed allowlist entry %+v", r)
			}
		}
		manifest, err := LoadReplayManifest(filepath.Join(root, "evals", "replay", "example.json"))
		if err != nil {
			t.Fatalf("committed example manifest: %v", err)
		}
		if len(manifest.Cases) == 0 || manifest.Name != "example" {
			t.Errorf("committed example = %+v", manifest)
		}
		// No cloned repo data is committed under evals/replay.
		entries, err := os.ReadDir(filepath.Join(root, "evals", "replay"))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				t.Errorf("unexpected non-JSON replay entry %q", e.Name())
			}
		}
	})

	t.Run("adding repo and case set needs no code change", func(t *testing.T) {
		// A fresh temp repo, allowlist, mirror and manifest work with the same
		// loader without touching code.
		dir := t.TempDir()
		work := filepath.Join(dir, "work")
		if err := os.MkdirAll(work, 0o755); err != nil {
			t.Fatal(err)
		}
		replayGit(t, work, "init", "-q", "-b", "main")
		writeReplayFile(t, filepath.Join(work, "README.md"), []byte("hello\n"))
		replayGit(t, work, "add", "-A")
		replayGit(t, work, "commit", "-qm", "one")
		b := replayGit(t, work, "rev-parse", "HEAD")
		writeReplayFile(t, filepath.Join(work, "README.md"), []byte("hello again\n"))
		replayGit(t, work, "add", "-A")
		replayGit(t, work, "commit", "-qm", "two")
		h := replayGit(t, work, "rev-parse", "HEAD")
		mirrors := filepath.Join(dir, "mirrors")
		if err := os.MkdirAll(mirrors, 0o755); err != nil {
			t.Fatal(err)
		}
		replayGit(t, "", "clone", "--bare", "--no-tags", work, filepath.Join(mirrors, "new__repo"))
		setDir := filepath.Join(dir, "sets")
		writeReplayJSON(t, filepath.Join(setDir, "repos.json"), defaultReplayAllowlist("new/repo", "new__repo"))
		setPath := filepath.Join(setDir, "another.json")
		writeReplayJSON(t, setPath, replayManifestMap("another", []string{"new/repo"},
			replayCaseMap("new/repo", 7, b, h)))
		loaded, err := LoadReplay(ctx, setPath, mirrors, 0, policy)
		if err != nil {
			t.Fatalf("new repo/set load: %v", err)
		}
		if len(loaded.Cases) != 1 || loaded.Cases[0].ID != "new/repo#7" {
			t.Errorf("new replay cases = %+v", loaded.Cases)
		}
	})
}

func TestS_71_2_MirrorRootBoundary(t *testing.T) {
	ctx := context.Background()
	policy := testPolicy()
	repo := "testorg/demo"

	outer := t.TempDir()
	replayGit(t, outer, "init", "-q", "-b", "main")
	writeReplayFile(t, filepath.Join(outer, "file.txt"), []byte("one\n"))
	replayGit(t, outer, "add", "-A")
	replayGit(t, outer, "commit", "-qm", "one")
	base := replayGit(t, outer, "rev-parse", "HEAD")
	writeReplayFile(t, filepath.Join(outer, "file.txt"), []byte("two\n"))
	replayGit(t, outer, "add", "-A")
	replayGit(t, outer, "commit", "-qm", "two")
	head := replayGit(t, outer, "rev-parse", "HEAD")

	mirrors := filepath.Join(outer, ".mc", "eval", "repos")
	if err := os.MkdirAll(filepath.Join(mirrors, "notarepo"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeSet := func(name, mirrorRel string) string {
		t.Helper()
		dir := t.TempDir()
		writeReplayJSON(t, filepath.Join(dir, "repos.json"), defaultReplayAllowlist(repo, mirrorRel))
		setPath := filepath.Join(dir, name+".json")
		writeReplayJSON(t, setPath, replayManifestMap(name, []string{repo},
			replayCaseMap(repo, 1, base, head)))
		return setPath
	}

	// An empty directory inside the outer checkout must not discover the
	// outer repository through ancestor traversal.
	outerSet := writeSet("outer", "notarepo")
	if _, err := LoadReplay(ctx, outerSet, mirrors, 0, policy); err == nil {
		t.Fatal("empty mirror directory under outer repo was accepted")
	} else if !strings.Contains(err.Error(), "mirror is not a readable git repository") {
		t.Errorf("empty mirror error = %v", err)
	}

	// A .git file pointing at an external repository is refused too.
	pointed := filepath.Join(mirrors, "pointed")
	if err := os.MkdirAll(pointed, 0o755); err != nil {
		t.Fatal(err)
	}
	writeReplayFile(t, filepath.Join(pointed, ".git"), []byte("gitdir: "+filepath.Join(outer, ".git")+"\n"))
	pointedSet := writeSet("pointed", "pointed")
	if _, err := LoadReplay(ctx, pointedSet, mirrors, 0, policy); err == nil {
		t.Fatal(".git pointer to external repository was accepted")
	} else if !strings.Contains(err.Error(), "mirror is not a readable git repository") {
		t.Errorf(".git pointer error = %v", err)
	}

	// A non-bare checkout whose own .git directory is the mirror root works.
	nonbare := filepath.Join(mirrors, "nonbare")
	replayGit(t, "", "clone", "-q", "--no-tags", outer, nonbare)
	nonbareSet := writeSet("nonbare", "nonbare")
	loaded, err := LoadReplay(ctx, nonbareSet, mirrors, 0, policy)
	if err != nil {
		t.Fatalf("non-bare mirror was refused: %v", err)
	}
	if len(loaded.Cases) != 1 {
		t.Errorf("non-bare loaded cases = %d", len(loaded.Cases))
	}

	// A bare mirror whose git dir is the mirror root itself works.
	bare := filepath.Join(mirrors, "bare")
	replayGit(t, "", "clone", "-q", "--bare", "--no-tags", outer, bare)
	bareSet := writeSet("bare", "bare")
	loaded, err = LoadReplay(ctx, bareSet, mirrors, 0, policy)
	if err != nil {
		t.Fatalf("bare mirror was refused: %v", err)
	}
	if len(loaded.Cases) != 1 {
		t.Errorf("bare loaded cases = %d", len(loaded.Cases))
	}
}

func strconvContains(data []byte, sub string) bool {
	return bytes.Contains(data, []byte(sub))
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func deepCopyMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestS_71_2_ReplayMirrorFilesReadOnly(t *testing.T) {
	// Verify local mirror directory contents are untouched by a full load and
	// evaluation, including no lock/ref/index files created.
	fx := setupReplayRepo(t)
	before := hashTree(t, fx.mirrors)
	cfg, _ := replayConfigFor(t, t.TempDir(), map[string]any{"verdict": "pass"}, map[string]any{})
	set, err := LoadReplay(context.Background(), fx.setPath, fx.mirrors, 0, testPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EvaluateReplay(context.Background(), cfg, set); err != nil {
		t.Fatal(err)
	}
	after := hashTree(t, fx.mirrors)
	if !equalTrees(before, after) {
		keys := make([]string, 0, len(after))
		for k := range after {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Errorf("mirror changed; now has %d entries (before %d)", len(after), len(before))
	}
}
