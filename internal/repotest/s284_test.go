package repotest

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// S-284: the e2e workflow reports a result on every ready PR, passing quickly
// without a browser when no listed path is touched and failing closed to a
// full run on any doubt.

const scopeTestWorkflow = `name: e2e
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
    paths:
      - 'web/**'
      - 'Makefile'
`

const scopeTestWorkflowNoWeb = `name: e2e
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
    paths:
      - 'Makefile'
`

const scopeTestWorkflowUnsupported = `name: e2e
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
    paths:
      - 'web/[ab].tsx'
`

const scopeGoShim = `#!/bin/sh
if [ "$#" -lt 2 ] || [ "$1" != "run" ] || [ "$2" != "./internal/tools/e2escope" ]; then
  printf 'go shim: unexpected arguments: %s\n' "$*" >&2
  exit 1
fi
if [ ! -d ./internal/tools/e2escope ]; then
  printf 'go shim: base checkout has no ./internal/tools/e2escope\n' >&2
  exit 1
fi
shift 2
exec "$E2ESCOPE_BIN" "$@"
`

func scopeStep(t *testing.T) (int, map[string]any, []map[string]any) {
	t.Helper()
	return scopeStepForJob(t, "e2e")
}

func scopeStepForJob(t *testing.T, jobID string) (int, map[string]any, []map[string]any) {
	t.Helper()
	doc, _ := e2eWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs[jobID], "e2e.jobs."+jobID)
	rawSteps, ok := job["steps"].([]any)
	if !ok {
		t.Fatalf("%s job has no steps list", jobID)
	}
	steps := make([]map[string]any, len(rawSteps))
	for i, raw := range rawSteps {
		steps[i] = stringMap(t, raw, fmt.Sprintf("%s.steps[%d]", jobID, i))
	}
	for i, step := range steps {
		if id, _ := step["id"].(string); id == "scope" {
			return i, step, steps
		}
	}
	t.Fatalf("e2e workflow %s job has no step with id scope", jobID)
	return -1, nil, nil
}

func scopeScriptFromWorkflow(t *testing.T) string {
	t.Helper()
	_, step, _ := scopeStep(t)
	script, ok := step["run"].(string)
	if !ok || strings.TrimSpace(script) == "" {
		t.Fatal("scope step has no run script")
	}
	return script
}

func buildE2EScope(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "e2escope")
	cmd := exec.Command("go", "build", "-o", bin, "./internal/tools/e2escope")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build e2escope: %v\n%s", err, out)
	}
	return bin
}

func gitScope(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s (dir %s): %v\n%s", strings.Join(args, " "), dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeScopeFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func writeScopeExecutable(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

type scopeRepo struct {
	t       *testing.T
	dir     string
	baseSHA string
	prSHA   string
}

type scopeRepoOpts struct {
	baseWorkflow string
	baseNoTool   bool
	prFiles      map[string]string
	prDelete     []string
	prRenames    [][2]string
	prEmpty      bool
	noMerge      bool
}

// newScopeRepo builds a real git repo with a base commit on main, a PR commit
// and, unless noMerge is set, a merge commit whose first parent is the base
// tip and second parent is the PR head, like the merge ref GitHub checks out.
func newScopeRepo(t *testing.T, opts scopeRepoOpts) *scopeRepo {
	t.Helper()
	dir := t.TempDir()
	gitScope(t, dir, "init", "-q", "-b", "main")
	gitScope(t, dir, "config", "user.email", "scope@example.com")
	gitScope(t, dir, "config", "user.name", "scope test")
	gitScope(t, dir, "config", "commit.gpgsign", "false")

	workflow := opts.baseWorkflow
	if workflow == "" {
		workflow = scopeTestWorkflow
	}
	baseFiles := map[string]string{
		".github/workflows/e2e.yml": workflow,
		"README.md":                 "# test\n",
		"docs/guide.md":             "guide\n",
		"web/app.ts":                "export default 1;\n",
		"Makefile":                  "test:\n\t@true\n",
	}
	if !opts.baseNoTool {
		baseFiles["internal/tools/e2escope/main.go"] = "package main\n"
	}
	for rel, content := range baseFiles {
		writeScopeFile(t, dir, rel, content)
	}
	gitScope(t, dir, "add", "-A")
	gitScope(t, dir, "commit", "-q", "-m", "base")
	repo := &scopeRepo{t: t, dir: dir, baseSHA: gitScope(t, dir, "rev-parse", "HEAD")}

	gitScope(t, dir, "checkout", "-q", "-b", "pr")
	for rel, content := range opts.prFiles {
		writeScopeFile(t, dir, rel, content)
	}
	for _, rel := range opts.prDelete {
		gitScope(t, dir, "rm", "-q", rel)
	}
	for _, pair := range opts.prRenames {
		if parent := filepath.Dir(pair[1]); parent != "." {
			if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(parent)), 0o755); err != nil {
				t.Fatalf("mkdir for %s: %v", pair[1], err)
			}
		}
		gitScope(t, dir, "mv", pair[0], pair[1])
	}
	switch {
	case opts.prEmpty:
		gitScope(t, dir, "commit", "-q", "--allow-empty", "-m", "empty PR")
	case len(opts.prFiles) == 0 && len(opts.prDelete) == 0 && len(opts.prRenames) == 0:
		writeScopeFile(t, dir, "docs/guide.md", "guide changed\n")
		gitScope(t, dir, "add", "-A")
		gitScope(t, dir, "commit", "-q", "-m", "docs change")
	default:
		gitScope(t, dir, "add", "-A")
		gitScope(t, dir, "commit", "-q", "-m", "PR change")
	}
	repo.prSHA = gitScope(t, dir, "rev-parse", "HEAD")
	if opts.noMerge {
		return repo
	}
	gitScope(t, dir, "checkout", "-q", "main")
	gitScope(t, dir, "merge", "-q", "--no-ff", "--no-edit", "pr")
	parents := strings.Fields(gitScope(t, dir, "rev-list", "--parents", "-n", "1", "HEAD"))
	if len(parents) != 3 || parents[1] != repo.baseSHA || parents[2] != repo.prSHA {
		t.Fatalf("fixture HEAD parents = %v, want base %s and PR head %s", parents, repo.baseSHA, repo.prSHA)
	}
	return repo
}

type scopeResult struct {
	verdict string
	stdout  string
	stderr  string
}

func runScopeScript(t *testing.T, script string, repo *scopeRepo, headSHA, toolBin string) scopeResult {
	t.Helper()
	binDir := t.TempDir()
	writeScopeExecutable(t, filepath.Join(binDir, "go"), scopeGoShim)
	scriptFile := filepath.Join(t.TempDir(), "scope.sh")
	if err := os.WriteFile(scriptFile, []byte(script), 0o600); err != nil {
		t.Fatalf("write scope script: %v", err)
	}
	outputFile := filepath.Join(t.TempDir(), "github-output")

	values := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		values[k] = v
	}
	for _, k := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG", "GIT_CONFIG_COUNT"} {
		delete(values, k)
	}
	path := values["PATH"]
	if path == "" {
		path = os.Getenv("PATH")
	}
	values["PATH"] = binDir + ":" + path
	values["GIT_CONFIG_NOSYSTEM"] = "1"
	values["GIT_CONFIG_GLOBAL"] = "/dev/null"
	values["RUNNER_TEMP"] = t.TempDir()
	values["GITHUB_OUTPUT"] = outputFile
	values["GITHUB_WORKSPACE"] = repo.dir
	values["PR_HEAD_SHA"] = headSHA
	values["E2ESCOPE_BIN"] = toolBin
	env := make([]string, 0, len(values))
	for k, v := range values {
		env = append(env, k+"="+v)
	}

	cmd := exec.Command("bash", "-e", scriptFile)
	cmd.Dir = repo.dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("scope script failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("read GITHUB_OUTPUT: %v", err)
	}
	verdict := ""
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "verdict="); ok {
			verdict = v
		}
	}
	if verdict != "skip" && verdict != "run" {
		t.Fatalf("GITHUB_OUTPUT verdict = %q, want skip or run:\n%s", verdict, data)
	}
	if !strings.Contains(stdout.String(), "e2e scope: "+verdict+"\n") {
		t.Errorf("scope stdout does not report %q:\n%s", verdict, stdout.String())
	}
	return scopeResult{verdict: verdict, stdout: stdout.String(), stderr: stderr.String()}
}

func TestS_284_1_ScopeScriptDecidesFromBase(t *testing.T) {
	toolBin := buildE2EScope(t)
	script := scopeScriptFromWorkflow(t)

	t.Run("docs-only PR skips without a browser", func(t *testing.T) {
		repo := newScopeRepo(t, scopeRepoOpts{})
		res := runScopeScript(t, script, repo, repo.prSHA, toolBin)
		if res.verdict != "skip" {
			t.Fatalf("verdict = %s, want skip\nstdout:\n%s\nstderr:\n%s", res.verdict, res.stdout, res.stderr)
		}
	})

	runCases := []struct {
		name       string
		opts       scopeRepoOpts
		wantStderr []string
	}{
		{
			name:       "listed file edited",
			opts:       scopeRepoOpts{prFiles: map[string]string{"web/app.ts": "export default 2;\n"}},
			wantStderr: []string{"web/app.ts", "web/**"},
		},
		{
			name:       "listed file deleted",
			opts:       scopeRepoOpts{prDelete: []string{"web/app.ts"}},
			wantStderr: []string{"web/app.ts"},
		},
		{
			name:       "listed file renamed out of a listed folder",
			opts:       scopeRepoOpts{prRenames: [][2]string{{"web/app.ts", "docs/app.ts"}}},
			wantStderr: []string{"web/app.ts"},
		},
		{
			name:       "unlisted file renamed into a listed folder",
			opts:       scopeRepoOpts{prRenames: [][2]string{{"docs/guide.md", "web/guide.md"}}},
			wantStderr: []string{"web/guide.md"},
		},
		{
			name: "PR removes web/** from the list and edits web/",
			opts: scopeRepoOpts{prFiles: map[string]string{
				".github/workflows/e2e.yml": scopeTestWorkflowNoWeb,
				"web/app.ts":                "export default 4;\n",
			}},
			wantStderr: []string{"web/app.ts"},
		},
		{
			name:       "HEAD is not a merge commit",
			opts:       scopeRepoOpts{noMerge: true},
			wantStderr: []string{"merge commit"},
		},
		{
			name:       "second parent is not the PR head",
			opts:       scopeRepoOpts{},
			wantStderr: []string{"not the PR head"},
		},
		{
			name:       "empty diff",
			opts:       scopeRepoOpts{prEmpty: true},
			wantStderr: []string{"empty diff"},
		},
		{
			name:       "base checkout has no scope tool",
			opts:       scopeRepoOpts{baseNoTool: true},
			wantStderr: []string{"no ./internal/tools/e2escope"},
		},
		{
			name:       "base workflow has an unsupported pattern",
			opts:       scopeRepoOpts{baseWorkflow: scopeTestWorkflowUnsupported},
			wantStderr: []string{"unsupported path pattern"},
		},
	}
	for _, tc := range runCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := newScopeRepo(t, tc.opts)
			head := repo.prSHA
			if tc.name == "second parent is not the PR head" {
				head = repo.baseSHA
			}
			res := runScopeScript(t, script, repo, head, toolBin)
			if res.verdict != "run" {
				t.Fatalf("verdict = %s, want run\nstdout:\n%s\nstderr:\n%s", res.verdict, res.stdout, res.stderr)
			}
			for _, want := range tc.wantStderr {
				if !strings.Contains(res.stderr, want) {
					t.Errorf("stderr missing %q:\n%s", want, res.stderr)
				}
			}
		})
	}

	t.Run("listed file last among 3500 changed files", func(t *testing.T) {
		files := make(map[string]string, 3500)
		for i := 0; i < 3499; i++ {
			files[fmt.Sprintf("other/f%04d.txt", i)] = "x\n"
		}
		files["web/zz-last.ts"] = "export default 3;\n"
		repo := newScopeRepo(t, scopeRepoOpts{prFiles: files})
		changed := strings.Fields(gitScope(t, repo.dir, "diff", "--name-only", "HEAD^1..HEAD"))
		if len(changed) != 3500 || changed[len(changed)-1] != "web/zz-last.ts" {
			t.Fatalf("fixture changed files = %d with last %q, want 3500 ending web/zz-last.ts", len(changed), changed[len(changed)-1])
		}
		res := runScopeScript(t, script, repo, repo.prSHA, toolBin)
		if res.verdict != "run" {
			t.Fatalf("verdict = %s, want run\nstdout:\n%s\nstderr:\n%s", res.verdict, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stderr, "web/zz-last.ts") {
			t.Errorf("stderr does not name the last changed matching path:\n%s", res.stderr)
		}
	})

	t.Run("tool prints skip but exits 1", func(t *testing.T) {
		fake := filepath.Join(t.TempDir(), "exit1")
		writeScopeExecutable(t, fake, "#!/bin/sh\nprintf 'skip\\n'\nexit 1\n")
		repo := newScopeRepo(t, scopeRepoOpts{})
		res := runScopeScript(t, script, repo, repo.prSHA, fake)
		if res.verdict != "run" {
			t.Fatalf("verdict = %s, want run\nstdout:\n%s\nstderr:\n%s", res.verdict, res.stdout, res.stderr)
		}
	})

	t.Run("tool prints anything extra", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			script string
		}{
			{"extra line", "#!/bin/sh\nprintf 'skip\\nextra\\n'\n"},
			{"trailing space", "#!/bin/sh\nprintf 'skip \\n'\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				fake := filepath.Join(t.TempDir(), "extra")
				writeScopeExecutable(t, fake, tc.script)
				repo := newScopeRepo(t, scopeRepoOpts{})
				res := runScopeScript(t, script, repo, repo.prSHA, fake)
				if res.verdict != "run" {
					t.Fatalf("verdict = %s, want run\nstdout:\n%s\nstderr:\n%s", res.verdict, res.stdout, res.stderr)
				}
			})
		}
	})

	t.Run("scope tool prints only skip or run on stdout", func(t *testing.T) {
		repo := newScopeRepo(t, scopeRepoOpts{})
		cmd := exec.Command(toolBin, "--repo", repo.dir, "--head", repo.prSHA)
		cmd.Dir = filepath.Join(t.TempDir(), "base")
		if err := os.MkdirAll(cmd.Dir, 0o755); err != nil {
			t.Fatal(err)
		}
		// The tool reads the workflow from its working directory (the base
		// checkout); materialise the base tree there.
		gitCmdScopeCheckout(t, repo.dir, "HEAD^1", cmd.Dir)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("e2escope failed: %v", err)
		}
		if string(out) != "skip\n" {
			t.Fatalf("e2escope stdout = %q, want %q", out, "skip\n")
		}
	})
}

func gitCmdScopeCheckout(t *testing.T, repoDir, rev, target string) {
	t.Helper()
	// Export the base tree into target without leaving a worktree registration.
	cmd := exec.Command("git", "-C", repoDir, "archive", rev)
	archive, err := cmd.Output()
	if err != nil {
		t.Fatalf("git archive %s: %v", rev, err)
	}
	tar := exec.Command("tar", "-x", "-C", target)
	tar.Stdin = bytes.NewReader(archive)
	if out, err := tar.CombinedOutput(); err != nil {
		t.Fatalf("tar extract base tree: %v\n%s", err, out)
	}
}

func TestS_284_1_EveryLaterStepNeedsNonSkipVerdict(t *testing.T) {
	for _, jobID := range []string{"e2e", "e2e-webkit"} {
		t.Run(jobID, func(t *testing.T) {
			scopeIdx, scopeStep, steps := scopeStepForJob(t, jobID)
			if got, _ := scopeStep["if"].(string); got != "github.event_name == 'pull_request'" {
				t.Errorf("scope step if = %q, want github.event_name == 'pull_request'", scopeStep["if"])
			}
			const verdictCond = "steps.scope.outputs.verdict != 'skip'"
			scopeBeforeRun := false
			for i, step := range steps {
				uses, _ := step["uses"].(string)
				if i < scopeIdx {
					if _, isRun := step["run"]; isRun {
						t.Errorf("step %d before scope is a run step; scope must be the first run step", i)
					}
					continue
				}
				if i == scopeIdx {
					scopeBeforeRun = true
					continue
				}
				ifExpr, _ := step["if"].(string)
				if !strings.Contains(ifExpr, verdictCond) {
					t.Errorf("step %d after scope must run only when verdict != 'skip'; if = %q", i, ifExpr)
					continue
				}
				switch {
				case strings.HasPrefix(uses, "actions/upload-artifact@"):
					if !strings.Contains(ifExpr, "always()") {
						t.Errorf("upload step if = %q, want always() && %s", ifExpr, verdictCond)
					}
				case strings.HasPrefix(uses, "actions/cache/save@"):
					for _, want := range []string{"success()", verdictCond, "steps.go-cache.outputs.cache-hit != 'true'"} {
						if !strings.Contains(ifExpr, want) {
							t.Errorf("Go cache save if = %q missing %q", ifExpr, want)
						}
					}
				default:
					nonPRCond := verdictCond + " && github.event_name != 'pull_request'"
					if jobID == "e2e-webkit" {
						if ifExpr != verdictCond {
							t.Errorf("step %d if = %q, want only %q (WebKit also runs on pull requests)", i, ifExpr, verdictCond)
						}
					} else if ifExpr != verdictCond && ifExpr != nonPRCond {
						t.Errorf("step %d if = %q, want only %q (or %q for main-only extra browser steps)", i, ifExpr, verdictCond, nonPRCond)
					}
				}
				if _, ok := step["continue-on-error"]; ok && !strings.HasPrefix(uses, "actions/cache/save@") {
					t.Errorf("step %d sets continue-on-error; only the Go cache save may", i)
				}
			}
			if !scopeBeforeRun {
				t.Fatal("scope step not found in workflow steps")
			}
			// The setup-node and Go cache restore steps must exist and be after scope.
			foundSetupNode, foundGoCache := false, false
			for i, step := range steps {
				uses, _ := step["uses"].(string)
				if strings.HasPrefix(uses, "actions/setup-node@") {
					foundSetupNode = true
					if i < scopeIdx {
						t.Errorf("setup-node step %d must come after scope step %d", i, scopeIdx)
					}
				}
				if strings.HasPrefix(uses, "actions/cache/restore@") {
					foundGoCache = true
					if i < scopeIdx {
						t.Errorf("Go cache restore step %d must come after scope step %d", i, scopeIdx)
					}
				}
			}
			if !foundSetupNode {
				t.Error("e2e workflow has no setup-node step")
			}
			if !foundGoCache {
				t.Error("e2e workflow has no Go cache restore step")
			}
		})
	}
}

func TestS_284_2_SingleJobNoNeedsAndNoPullRequestPaths(t *testing.T) {
	doc, _ := e2eWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	if len(jobs) != 2 || jobs["e2e"] == nil || jobs["e2e-webkit"] == nil {
		t.Fatalf("jobs = %v, want exactly e2e and e2e-webkit", mapKeys(jobs))
	}
	for _, jobID := range []string{"e2e", "e2e-webkit"} {
		job := stringMap(t, jobs[jobID], "e2e.jobs."+jobID)
		for _, forbidden := range []string{"needs", "continue-on-error"} {
			if _, ok := job[forbidden]; ok {
				t.Errorf("jobs.%s must not set %s: each job reports its own result", jobID, forbidden)
			}
		}
	}
	triggers := stringMap(t, doc["on"], "e2e.on")
	pr := stringMap(t, triggers["pull_request"], "e2e.on.pull_request")
	for _, forbidden := range []string{"paths", "paths-ignore"} {
		if _, ok := pr[forbidden]; ok {
			t.Errorf("on.pull_request must not set %s: every ready PR must report e2e", forbidden)
		}
	}
	push := stringMap(t, triggers["push"], "e2e.on.push")
	paths := stringList(t, push["paths"], "e2e.on.push.paths")
	requireStringSet(t, paths, e2eWorkflowPaths, "e2e.on.push.paths")

	_, _, steps := scopeStep(t)
	foundE2E := false
	for i, step := range steps {
		run, _ := step["run"].(string)
		if strings.TrimSpace(run) != "make e2e" {
			continue
		}
		foundE2E = true
		if ifExpr, _ := step["if"].(string); ifExpr != "steps.scope.outputs.verdict != 'skip'" {
			t.Errorf("make e2e step %d if = %q, want only the verdict condition", i, step["if"])
		}
		if _, ok := step["continue-on-error"]; ok {
			t.Errorf("make e2e step %d must not set continue-on-error", i)
		}
	}
	if !foundE2E {
		t.Fatal("e2e workflow has no make e2e step")
	}

	entries, err := os.ReadDir(filepath.Join(repoRoot(t), ".github", "workflows"))
	if err != nil {
		t.Fatalf("read .github/workflows: %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".yml") || name == "e2e.yml" {
			continue
		}
		var workflow any
		if err := yaml.Unmarshal([]byte(readRepoFile(t, filepath.Join(".github", "workflows", name))), &workflow); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		doc := stringMap(t, workflow, name)
		rawJobs, ok := doc["jobs"]
		if !ok {
			continue
		}
		jobMap := stringMap(t, rawJobs, name+".jobs")
		for id, rawJob := range jobMap {
			if id == "e2e" {
				t.Errorf("%s has a job with id e2e; only e2e.yml may report e2e", name)
			}
			other := stringMap(t, rawJob, name+".jobs."+id)
			if jobName, _ := other["name"].(string); jobName == "e2e" {
				t.Errorf("%s job %s has name e2e; only e2e.yml may report e2e", name, id)
			}
		}
	}
}

func TestS_284_3_DraftRunIsSkippedAndNeverNamedE2E(t *testing.T) {
	doc, _ := e2eWorkflow(t)
	triggers := stringMap(t, doc["on"], "e2e.on")
	pr := stringMap(t, triggers["pull_request"], "e2e.on.pull_request")
	requirePRTypes(t, pr, "e2e.on.pull_request")

	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs["e2e"], "e2e.jobs.e2e")
	requireDraftGuard(t, job, "e2e.jobs.e2e")
	requireDraftSafeJobName(t, job, "e2e.jobs.e2e", workflowE2EJobName, workflowDraftE2ESkippedName, "e2e")
}

func TestS_284_2_DocsSayE2EIsRequired(t *testing.T) {
	normalized := func(rel string) string {
		return strings.ToLower(strings.Join(strings.Fields(readRepoFile(t, rel)), " "))
	}
	for _, tc := range []struct {
		file string
		want string
	}{
		{"AGENTS.md", "the `main` ruleset requires both `check` and `e2e`"},
		{"docs/process.md", "the `main` ruleset requires both `check` and `e2e`"},
		{"README.md", "github's `main` ruleset requires both `check` and `e2e`"},
		{".github/pull_request_template.md", "github's `main` ruleset requires both `check` and `e2e`"},
		{"docs/design/build-and-ci.md", "`check` and `e2e` are both required by ruleset `main`"},
	} {
		if text := normalized(tc.file); !strings.Contains(text, tc.want) {
			t.Errorf("%s missing %q", tc.file, tc.want)
		}
	}

	design := readRepoFile(t, "docs/design/build-and-ci.md")
	for _, stale := range []string{"requires only `check`", "will be reused", "under a minute"} {
		if strings.Contains(design, stale) {
			t.Errorf("docs/design/build-and-ci.md still says %q", stale)
		}
	}
	if notBuilt := sectionText(design, "## Not built yet"); strings.Contains(notBuilt, "#284") {
		t.Error("docs/design/build-and-ci.md Not built yet still carries #284")
	}
	if process := readRepoFile(t, "docs/process.md"); strings.Contains(process, "ruleset requires the `check` job") {
		t.Error("docs/process.md still says the ruleset requires only the check job")
	}
	if agents := readRepoFile(t, "AGENTS.md"); strings.Contains(agents, "satisfy the required `check` context") {
		t.Error("AGENTS.md still says only check is required")
	}
}
