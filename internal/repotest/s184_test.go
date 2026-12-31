package repotest

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// S-184 e2e workflow invariants: PR-triggered real-stack e2e stays separate
// from the required fast check job, bounded, read-only, pinned and free of
// secrets, and uploads only allowlisted, secret-scanned evidence.

var e2eWorkflowPaths = []string{
	"web/**",
	"e2e/**",
	"api/**",
	"db/**",
	"internal/alerts/**",
	"internal/api/**",
	"internal/audit/**",
	"internal/authz/**",
	"internal/blob/**",
	"internal/changeclass/**",
	"internal/checkname/**",
	"internal/checks/**",
	"internal/demo/**",
	"internal/devstack/**",
	"internal/doctor/**",
	"internal/e2eweb/**",
	"internal/engine/**",
	"internal/enforce/**",
	"internal/enroll/**",
	"internal/eval/**",
	"internal/events/**",
	"internal/facts/**",
	"internal/flow/**",
	"internal/ghfake/**",
	"internal/github/**",
	"internal/ingest/**",
	"internal/jcs/**",
	"internal/keys/**",
	"internal/llmcheck/**",
	"internal/mcp/**",
	"internal/mds3/**",
	"internal/mirror/**",
	"internal/models/**",
	"internal/pgcluster/**",
	"internal/pgtest/**",
	"internal/play/**",
	"internal/policydiff/**",
	"internal/policystore/**",
	"internal/prinput/**",
	"internal/proposals/**",
	"internal/queue/**",
	"internal/release/**",
	"internal/s3/**",
	"internal/secrets/**",
	"internal/settings/**",
	"internal/signer/**",
	"internal/store/**",
	"internal/tokenadmin/**",
	"internal/tools/noskip/**",
	"internal/webauthn/**",
	"internal/webui/**",
	"cmd/mc/**",
	"Makefile",
	".nvmrc",
	".github/workflows/**",
	"go.mod",
	"go.sum",
}

func e2eWorkflow(t *testing.T) (map[string]any, string) {
	t.Helper()
	text := readRepoFile(t, filepath.Join(".github", "workflows", "e2e.yml"))
	var workflow any
	if err := yaml.Unmarshal([]byte(text), &workflow); err != nil {
		t.Fatalf("parse .github/workflows/e2e.yml: %v", err)
	}
	return stringMap(t, workflow, "e2e workflow"), text
}

func requireStringSet(t *testing.T, got []string, want []string, path string) {
	t.Helper()
	wantSet := map[string]bool{}
	for _, item := range want {
		wantSet[item] = true
	}
	gotSet := map[string]bool{}
	for _, item := range got {
		if gotSet[item] {
			t.Errorf("%s has duplicate %q", path, item)
		}
		gotSet[item] = true
		if !wantSet[item] {
			t.Errorf("%s has unexpected entry %q", path, item)
		}
	}
	for _, item := range want {
		if !gotSet[item] {
			t.Errorf("%s missing %q", path, item)
		}
	}
}

func TestS_184_1_E2EWorkflowTriggersPathsPermissionsConcurrency(t *testing.T) {
	doc, text := e2eWorkflow(t)

	if got, ok := doc["name"].(string); !ok || got != "e2e" {
		t.Errorf("workflow name = %v, want e2e", doc["name"])
	}

	triggersRaw, ok := doc["on"]
	if !ok {
		t.Fatalf("workflow missing on trigger; keys: %v", mapKeys(doc))
	}
	triggers := stringMap(t, triggersRaw, "e2e.on")
	if len(triggers) != 3 {
		t.Errorf("triggers = %v, want exactly pull_request, push and workflow_dispatch", mapKeys(triggers))
	}
	for _, forbidden := range []string{"schedule", "pull_request_target", "workflow_call"} {
		if _, ok := triggers[forbidden]; ok {
			t.Errorf("workflow must not have trigger %q", forbidden)
		}
	}
	if _, ok := triggers["workflow_dispatch"]; !ok {
		t.Error("workflow missing workflow_dispatch trigger")
	}
	if _, ok := triggers["schedule"]; ok {
		t.Error("workflow must not have a nightly schedule; nightly/live-model runs stay in M4/#153")
	}

	for _, name := range []string{"pull_request", "push"} {
		raw, ok := triggers[name]
		if !ok {
			t.Errorf("workflow missing trigger %q", name)
			continue
		}
		config := stringMap(t, raw, "on."+name)
		wantKeys := 2
		if name == "pull_request" {
			requirePRTypes(t, config, "on."+name)
			for _, forbidden := range []string{"paths", "paths-ignore"} {
				if _, ok := config[forbidden]; ok {
					t.Errorf("on.pull_request must not filter %s: every ready PR reports e2e", forbidden)
				}
			}
		}
		if len(config) != wantKeys {
			t.Errorf("on.%s has keys %v, want %d (branches and paths on push; branches and types on pull_request)", name, mapKeys(config), wantKeys)
		}
		branches := stringList(t, config["branches"], "on."+name+".branches")
		if len(branches) != 1 || branches[0] != "main" {
			t.Errorf("on.%s.branches = %v, want [main]", name, branches)
		}
		if name != "push" {
			continue
		}
		paths := stringList(t, config["paths"], "on."+name+".paths")
		requireStringSet(t, paths, e2eWorkflowPaths, "on."+name+".paths")
		for _, path := range paths {
			switch path {
			case "**", "*", ".", "./**", ".github/**", ".github/workflows/e2e.yml/**":
				t.Errorf("on.%s.paths contains a too-broad path %q", name, path)
			}
		}
	}

	permsRaw, ok := doc["permissions"]
	if !ok {
		t.Fatal("workflow missing top-level permissions")
	}
	perms := stringMap(t, permsRaw, "e2e.permissions")
	if len(perms) != 1 || perms["contents"] != "read" {
		t.Errorf("permissions = %v, want exactly {contents: read}", perms)
	}

	concurrencyRaw, ok := doc["concurrency"]
	if !ok {
		t.Fatal("workflow missing concurrency")
	}
	concurrency := stringMap(t, concurrencyRaw, "e2e.concurrency")
	requireWorkflowConcurrency(t, concurrency, "e2e.concurrency")

	lower := strings.ToLower(text)
	if strings.Contains(lower, "pull_request_target") {
		t.Error("e2e workflow must not mention pull_request_target")
	}
	if regexp.MustCompile(`(?m)^\s*schedule\s*:`).MatchString(text) {
		t.Error("e2e workflow must not define a schedule trigger")
	}
	for _, forbidden := range []string{"workflow_run", "repository_dispatch"} {
		if strings.Contains(text, forbidden) {
			t.Errorf("e2e workflow must not use %q", forbidden)
		}
	}
}

func TestS_184_2_E2EJobPinnedBoundedAndSecretFree(t *testing.T) {
	doc, text := e2eWorkflow(t)

	jobsRaw, ok := doc["jobs"]
	if !ok {
		t.Fatal("workflow missing jobs")
	}
	jobs := stringMap(t, jobsRaw, "e2e.jobs")
	if len(jobs) != 2 {
		t.Fatalf("jobs = %v, want exactly e2e and e2e-webkit", mapKeys(jobs))
	}
	jobRaw, ok := jobs["e2e"]
	if !ok {
		t.Fatalf("jobs = %v, want job id e2e", mapKeys(jobs))
	}
	webkitRaw, ok := jobs["e2e-webkit"]
	if !ok {
		t.Fatalf("jobs = %v, want job id e2e-webkit", mapKeys(jobs))
	}
	job := stringMap(t, jobRaw, "jobs.e2e")
	if _, ok := job["needs"]; ok {
		t.Error("jobs.e2e must not set needs: e2e reports only its own result")
	}
	requireDraftGuard(t, job, "jobs.e2e")
	requireDraftSafeJobName(t, job, "jobs.e2e", workflowE2EJobName, workflowDraftE2ESkippedName, "e2e")
	if runsOn, ok := job["runs-on"].(string); !ok || runsOn != "ubuntu-latest" {
		t.Errorf("jobs.e2e.runs-on = %v, want ubuntu-latest", job["runs-on"])
	}
	jobTimeout, ok := job["timeout-minutes"].(int)
	if !ok || jobTimeout < 30 || jobTimeout > 60 {
		t.Errorf("jobs.e2e.timeout-minutes = %v, want a bounded 30..60 minutes", job["timeout-minutes"])
	}
	if _, ok := job["permissions"]; ok {
		t.Error("jobs.e2e must not override top-level read-only permissions")
	}
	for _, forbidden := range []string{"strategy", "matrix", "services", "container"} {
		if _, ok := job[forbidden]; ok {
			t.Errorf("jobs.e2e must not define %q", forbidden)
		}
	}

	envRaw, ok := job["env"]
	if !ok {
		t.Fatal("jobs.e2e missing env with TMPDIR=/var/tmp")
	}
	env := stringMap(t, envRaw, "jobs.e2e.env")
	if len(env) != 1 || env["TMPDIR"] != "/var/tmp" {
		t.Errorf("jobs.e2e.env = %v, want exactly TMPDIR=/var/tmp (no tokens/secrets)", env)
	}

	stepsRaw, ok := job["steps"]
	if !ok {
		t.Fatal("jobs.e2e missing steps")
	}
	stepList, ok := stepsRaw.([]any)
	if !ok || len(stepList) == 0 {
		t.Fatalf("jobs.e2e.steps = %T, want a non-empty list", stepsRaw)
	}
	steps := make([]map[string]any, len(stepList))
	for i, raw := range stepList {
		steps[i] = stringMap(t, raw, fmt.Sprintf("jobs.e2e.steps[%d]", i))
	}

	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	foundCheckout, foundSetupNode, foundSetupGo, foundPostgresCache, foundPlaywrightCache := false, false, false, false, false
	foundUpload := false
	foundRunScope, foundRunDeps, foundRunInstall, foundRunE2E := false, false, false, false
	foundRunInstallExtra, foundRunFirefox := false, false
	firstRunIndex := -1
	scopeIndex, setupNodeIndex, goCacheRestoreIndex, depsIndex, playwrightCacheIndex := -1, -1, -1, -1, -1
	scopeScript := ""
	var runCommands []string
	seenUpload := false
	for i, step := range steps {
		if uses, ok := step["uses"].(string); ok {
			if !pinned.MatchString(uses) {
				t.Errorf("step %d uses %q, want a 40-character commit SHA pin", i, uses)
			}
			if _, hasRun := step["run"]; hasRun {
				t.Errorf("step %d has both uses and run", i)
			}
			action, _, _ := strings.Cut(uses, "@")
			if strings.Contains(action, "download-artifact") {
				t.Errorf("step %d must not download artifacts: %s", i, uses)
			}
			with := map[string]any{}
			if raw, ok := step["with"]; ok {
				with = stringMap(t, raw, "jobs.e2e.steps.with")
			}
			switch action {
			case "actions/checkout":
				foundCheckout = true
				if persist, ok := with["persist-credentials"].(bool); !ok || persist {
					t.Errorf("actions/checkout persist-credentials = %v, want false", with["persist-credentials"])
				}
				if depth, ok := with["fetch-depth"].(int); !ok || depth != 2 {
					t.Errorf("actions/checkout fetch-depth = %v, want 2 for HEAD^1", with["fetch-depth"])
				}
			case "actions/setup-node":
				foundSetupNode = true
				setupNodeIndex = i
				if v, ok := with["node-version-file"].(string); !ok || v != ".nvmrc" {
					t.Errorf("actions/setup-node node-version-file = %v, want .nvmrc", with["node-version-file"])
				}
				if v, ok := with["cache"].(string); !ok || v != "npm" {
					t.Errorf("actions/setup-node cache = %v, want npm", with["cache"])
				}
				cachePaths, _ := with["cache-dependency-path"].(string)
				for _, want := range []string{"web/package-lock.json", "e2e/web/package-lock.json"} {
					if !strings.Contains(cachePaths, want) {
						t.Errorf("setup-node cache-dependency-path = %q, missing %q", cachePaths, want)
					}
				}
			case "actions/setup-go":
				foundSetupGo = true
				if v, ok := with["go-version-file"].(string); !ok || v != "go.mod" {
					t.Errorf("actions/setup-go go-version-file = %v, want go.mod", with["go-version-file"])
				}
				if cache, ok := with["cache"].(bool); !ok || cache {
					t.Errorf("actions/setup-go cache = %v, want explicit false; explicit cache steps own caching", with["cache"])
				}
			case "actions/cache", "actions/cache/restore", "actions/cache/save":
				path, _ := with["path"].(string)
				switch {
				case strings.Contains(path, "~/.cache/ms-playwright"):
					foundPlaywrightCache = true
					if strings.Contains(uses, "actions/cache/save") || strings.Contains(uses, "actions/cache/restore") {
						t.Errorf("Playwright browser cache uses %s, want combined actions/cache", uses)
					}
					key, _ := with["key"].(string)
					for _, want := range []string{"1260", "hashFiles('e2e/web/package-lock.json')"} {
						if !strings.Contains(key, want) {
							t.Errorf("Playwright cache key = %q, missing %q", key, want)
						}
					}
					if restoreKeys, ok := with["restore-keys"].(string); !ok || !strings.Contains(restoreKeys, "1260") {
						t.Errorf("Playwright restore-keys = %v, want revision 1260 prefix", with["restore-keys"])
					}
					playwrightCacheIndex = i
				case strings.Contains(path, "~/.cache/mc/postgres"):
					foundPostgresCache = true
					wantKey := "mc-pg-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('internal/pgcluster/pins.go') }}"
					if key, _ := with["key"].(string); key != wantKey {
						t.Errorf("Postgres cache key = %v, want %s", with["key"], wantKey)
					}
					if strings.Contains(uses, "actions/cache/") {
						t.Errorf("Postgres cache uses %s, want actions/cache matching ci.yml", uses)
					}
				case strings.Contains(path, "go/pkg/mod"):
					wantKey := "go-${{ runner.os }}-${{ runner.arch }}-go-${{ steps.setup-go.outputs.go-version }}-${{ hashFiles('go.mod', 'go.sum') }}"
					if key, _ := with["key"].(string); key != wantKey {
						t.Errorf("Go cache step key = %v, want %s", with["key"], wantKey)
					}
					if strings.Contains(uses, "actions/cache/restore") {
						goCacheRestoreIndex = i
						if id, _ := step["id"].(string); id != "go-cache" {
							t.Errorf("Go cache restore id = %v, want go-cache", step["id"])
						}
						if restoreKeys, ok := with["restore-keys"].(string); !ok || !strings.Contains(restoreKeys, "go-${{ runner.os }}-${{ runner.arch }}-go-${{ steps.setup-go.outputs.go-version }}-") {
							t.Errorf("Go cache restore-keys = %v, want Go version prefix", with["restore-keys"])
						}
					}
					if strings.Contains(uses, "actions/cache/save") {
						t.Errorf("e2e workflow must restore the Go cache only; ci.yml saves the shared key (#188)")
					}
				default:
					t.Errorf("step %d unexpected cache path %v", i, with["path"])
				}
			case "actions/upload-artifact":
				if seenUpload {
					t.Error("workflow has more than one upload-artifact step")
				}
				seenUpload = true
				foundUpload = true
				if ifExpr, ok := step["if"].(string); !ok || !strings.Contains(ifExpr, "always()") {
					t.Errorf("upload-artifact if = %v, want always() so failure evidence is kept", step["if"])
				}
				if v, ok := with["if-no-files-found"].(string); !ok || v != "ignore" {
					t.Errorf("upload-artifact if-no-files-found = %v, want ignore", with["if-no-files-found"])
				}
				if v, ok := with["retention-days"].(int); !ok || v != 14 {
					t.Errorf("upload-artifact retention-days = %v, want 14", with["retention-days"])
				}
				pathsRaw, _ := with["path"].(string)
				for _, line := range strings.Split(pathsRaw, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					if !strings.HasPrefix(line, ".mc/e2e-artifacts/") {
						t.Errorf("upload path %q is not under .mc/e2e-artifacts/", line)
					}
					for _, forbidden := range []string{"**", "keys", "secrets", "control.token", "pg/data", ".sops", ".age", "*.key", ".pem", "mirror-"} {
						if strings.Contains(line, forbidden) {
							t.Errorf("upload path %q contains forbidden/broad pattern %q", line, forbidden)
						}
					}
					if strings.HasSuffix(line, "*") && !strings.HasSuffix(line, "/*.png") {
						t.Errorf("upload path %q is a broad wildcard", line)
					}
				}
				for _, want := range []string{
					".mc/e2e-artifacts/s123-play/evidence.txt",
					".mc/e2e-artifacts/s123-play/transcript.txt",
					".mc/e2e-artifacts/s123-play/*.png",
					".mc/e2e-artifacts/*/*/stack.json",
					".mc/e2e-artifacts/*/*/ghfake/state.json",
					".mc/e2e-artifacts/*/*/logs/*.log",
					".mc/e2e-artifacts/*/*/pg/*.log",
					".mc/e2e-artifacts/*/*/*.txt",
					".mc/e2e-artifacts/*/*/*.json",
					".mc/e2e-artifacts/*/*/*.jsonl",
				} {
					if !strings.Contains(pathsRaw, want) {
						t.Errorf("upload-artifact path missing allowlisted %q", want)
					}
				}
			}
			continue
		}

		run, ok := step["run"].(string)
		if !ok {
			t.Errorf("step %d has neither run nor uses", i)
			continue
		}
		if firstRunIndex < 0 {
			firstRunIndex = i
		}
		run = strings.TrimSpace(run)
		runCommands = append(runCommands, run)
		if strings.Contains(run, "${{") {
			t.Errorf("run step %q interpolates expressions; script injection risk", run)
		}
		timeout, ok := step["timeout-minutes"].(int)
		if !ok || timeout < 1 || timeout > 30 {
			t.Errorf("run step %q timeout-minutes = %v, want 1..30", run, step["timeout-minutes"])
		}
		id, _ := step["id"].(string)
		switch {
		case id == "scope":
			if firstRunIndex != i {
				t.Errorf("scope step (%d) must be the first run step (%d)", i, firstRunIndex)
			}
			if foundRunScope {
				t.Error("workflow has more than one scope step")
			}
			foundRunScope = true
			scopeIndex = i
			scopeScript = run
			if timeout != 5 {
				t.Errorf("scope timeout-minutes = %d, want 5", timeout)
			}
			if ifExpr, ok := step["if"].(string); !ok || ifExpr != "github.event_name == 'pull_request'" {
				t.Errorf("scope if = %v, want github.event_name == 'pull_request'", step["if"])
			}
			scopeEnv, ok := step["env"].(map[string]any)
			if !ok || len(scopeEnv) != 1 || scopeEnv["PR_HEAD_SHA"] != "${{ github.event.pull_request.head.sha }}" {
				t.Errorf("scope env = %v, want only PR_HEAD_SHA=${{ github.event.pull_request.head.sha }}", step["env"])
			}
			for _, want := range []string{
				`verdict=run`,
				`git worktree add --quiet --detach "$RUNNER_TEMP/base" HEAD^1`,
				`GOMODCACHE="$RUNNER_TEMP/gomod" GOCACHE="$RUNNER_TEMP/gocache" timeout 180 go run ./internal/tools/e2escope --repo "$GITHUB_WORKSPACE" --head "$PR_HEAD_SHA"`,
				`[ "$out" = skip ]`,
				`echo "verdict=$verdict" >> "$GITHUB_OUTPUT"`,
			} {
				if !strings.Contains(run, want) {
					t.Errorf("scope script missing %q", want)
				}
			}
		case run == "make web-e2e-deps":
			foundRunDeps = true
			depsIndex = i
		case run == "scripts/playwright-install-with-deps.sh 3 140 --only-shell chromium":
			foundRunInstall = true
			if timeout != 10 {
				t.Errorf("Chromium install timeout-minutes = %d, want 10", timeout)
			}
		case run == "make e2e":
			foundRunE2E = true
			if timeout != 30 {
				t.Errorf("make e2e timeout-minutes = %d, want 30", timeout)
			}
		case run == "scripts/playwright-install-with-deps.sh 3 520 firefox":
			foundRunInstallExtra = true
			if timeout != 30 {
				t.Errorf("Firefox install timeout-minutes = %d, want 30", timeout)
			}
			requireNonPRStepIf(t, step, "Firefox install")
		case run == "make e2e-browser MC_E2E_BROWSER=firefox":
			foundRunFirefox = true
			if timeout != 15 {
				t.Errorf("Firefox e2e timeout-minutes = %d, want 15", timeout)
			}
			requireNonPRStepIf(t, step, "Firefox e2e")
		default:
			t.Errorf("unexpected run step %q; want the PR scope step, make web-e2e-deps, the Playwright Chromium and Firefox installs, make e2e and the main-only Firefox run", run)
		}
	}
	if !foundCheckout {
		t.Error("e2e job does not use actions/checkout")
	}
	if !foundSetupNode {
		t.Error("e2e job does not use actions/setup-node")
	}
	if !foundSetupGo {
		t.Error("e2e job does not use actions/setup-go")
	}
	if !foundPostgresCache {
		t.Error("e2e job has no Postgres download cache")
	}
	if !foundPlaywrightCache {
		t.Error("e2e job has no Playwright Chromium revision 1260 cache")
	}
	if !foundUpload {
		t.Error("e2e job has no allowlisted artifact upload")
	}
	if !foundRunScope || !foundRunDeps || !foundRunInstall || !foundRunE2E {
		t.Errorf("missing required run steps: scope=%v deps=%v install=%v e2e=%v", foundRunScope, foundRunDeps, foundRunInstall, foundRunE2E)
	}
	if !foundRunInstallExtra || !foundRunFirefox {
		t.Errorf("missing main-only Firefox steps: install=%v firefox=%v", foundRunInstallExtra, foundRunFirefox)
	}
	if scopeIndex < 0 || setupNodeIndex < 0 || scopeIndex > setupNodeIndex {
		t.Errorf("scope step (%d) must come before setup-node (%d)", scopeIndex, setupNodeIndex)
	}
	if scopeIndex < 0 || goCacheRestoreIndex < 0 || scopeIndex > goCacheRestoreIndex {
		t.Errorf("scope step (%d) must come before the Go cache restore (%d)", scopeIndex, goCacheRestoreIndex)
	}
	if playwrightCacheIndex < 0 || depsIndex < 0 || playwrightCacheIndex > depsIndex {
		t.Errorf("Playwright cache step (%d) must come before make web-e2e-deps (%d)", playwrightCacheIndex, depsIndex)
	}
	wantRuns := []string{
		scopeScript,
		"make web-e2e-deps",
		"scripts/playwright-install-with-deps.sh 3 140 --only-shell chromium",
		"make e2e",
		"scripts/playwright-install-with-deps.sh 3 520 firefox",
		"make e2e-browser MC_E2E_BROWSER=firefox",
	}
	if len(runCommands) != len(wantRuns) {
		t.Errorf("run commands = %v, want %v", runCommands, wantRuns)
	} else {
		for i := range wantRuns {
			if runCommands[i] != wantRuns[i] {
				t.Errorf("run command %d = %q, want %q", i, runCommands[i], wantRuns[i])
			}
		}
	}
	if jobTimeout < 30+5 {
		t.Errorf("jobs.e2e.timeout-minutes = %d, want at least make e2e cap 30 + 5 minutes headroom", jobTimeout)
	}
	checkE2EWebkitJob(t, webkitRaw, scopeScript)

	lower := strings.ToLower(text)
	for _, forbidden := range []string{
		"secrets.", "secrets[", "github.token", "github_token", "mct_", "ghp_", "ghs_",
		"age-secret-key-", "-----begin", "sops_age_key", "mc_e2e_control_token",
		"client_secret", "api_key", "openai", "anthropic", "password",
	} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("e2e workflow contains forbidden secret/live-model marker %q", forbidden)
		}
	}
}

func requireNonPRStepIf(t *testing.T, step map[string]any, label string) {
	t.Helper()
	ifExpr, _ := step["if"].(string)
	if !strings.Contains(ifExpr, "steps.scope.outputs.verdict != 'skip'") ||
		!strings.Contains(ifExpr, "github.event_name != 'pull_request'") {
		t.Errorf("%s if = %q, want the scope verdict guard and github.event_name != 'pull_request' (extra browsers never run on pull requests)", label, ifExpr)
	}
}

// checkE2EWebkitJob checks the separate WebKit job: same rules as e2e
// (pinned SHAs, read-only permissions, draft guard and conditional name, its
// own scope step, 45-minute cap, allowlisted evidence under its own name) and
// no `needs` in either direction. WebKit runs on every ready PR that needs
// browser tests; Firefox stays main/dispatch only in the e2e job.
func checkE2EWebkitJob(t *testing.T, raw any, wantScope string) {
	t.Helper()
	job := stringMap(t, raw, "jobs.e2e-webkit")
	if _, ok := job["needs"]; ok {
		t.Error("jobs.e2e-webkit must not set needs: e2e-webkit reports only its own result")
	}
	if _, ok := job["continue-on-error"]; ok {
		t.Error("jobs.e2e-webkit must not set continue-on-error")
	}
	requireDraftGuard(t, job, "jobs.e2e-webkit")
	requireDraftSafeJobName(t, job, "jobs.e2e-webkit", workflowE2EWebkitJobName, workflowDraftE2EWebkitSkippedName, "e2e-webkit")
	if runsOn, ok := job["runs-on"].(string); !ok || runsOn != "ubuntu-latest" {
		t.Errorf("jobs.e2e-webkit.runs-on = %v, want ubuntu-latest", job["runs-on"])
	}
	if timeout, ok := job["timeout-minutes"].(int); !ok || timeout != 45 {
		t.Errorf("jobs.e2e-webkit.timeout-minutes = %v, want the 45-minute cap", job["timeout-minutes"])
	}
	if _, ok := job["permissions"]; ok {
		t.Error("jobs.e2e-webkit must not override top-level read-only permissions")
	}
	for _, forbidden := range []string{"strategy", "matrix", "services", "container"} {
		if _, ok := job[forbidden]; ok {
			t.Errorf("jobs.e2e-webkit must not define %q", forbidden)
		}
	}
	envRaw, ok := job["env"]
	if !ok {
		t.Fatal("jobs.e2e-webkit missing env with TMPDIR=/var/tmp")
	}
	env := stringMap(t, envRaw, "jobs.e2e-webkit.env")
	if len(env) != 1 || env["TMPDIR"] != "/var/tmp" {
		t.Errorf("jobs.e2e-webkit.env = %v, want exactly TMPDIR=/var/tmp", env)
	}
	stepsRaw, ok := job["steps"]
	if !ok {
		t.Fatal("jobs.e2e-webkit missing steps")
	}
	stepList, ok := stepsRaw.([]any)
	if !ok || len(stepList) == 0 {
		t.Fatalf("jobs.e2e-webkit.steps = %T, want a non-empty list", stepsRaw)
	}
	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	foundCheckout, foundSetupNode, foundSetupGo, foundPostgresCache, foundPlaywrightCache, foundUpload := false, false, false, false, false, false
	scopeIndex, setupNodeIndex, goCacheRestoreIndex, depsIndex, playwrightCacheIndex := -1, -1, -1, -1, -1
	var runCommands []string
	seenUpload := false
	firstRunIndex := -1
	for i, rawStep := range stepList {
		step := stringMap(t, rawStep, fmt.Sprintf("jobs.e2e-webkit.steps[%d]", i))
		if uses, ok := step["uses"].(string); ok {
			if !pinned.MatchString(uses) {
				t.Errorf("e2e-webkit step %d uses %q, want a 40-character commit SHA pin", i, uses)
			}
			if _, hasRun := step["run"]; hasRun {
				t.Errorf("e2e-webkit step %d has both uses and run", i)
			}
			action, _, _ := strings.Cut(uses, "@")
			if strings.Contains(action, "download-artifact") {
				t.Errorf("e2e-webkit step %d must not download artifacts: %s", i, uses)
			}
			with := map[string]any{}
			if raw, ok := step["with"]; ok {
				with = stringMap(t, raw, "jobs.e2e-webkit.steps.with")
			}
			switch action {
			case "actions/checkout":
				foundCheckout = true
				if persist, ok := with["persist-credentials"].(bool); !ok || persist {
					t.Errorf("actions/checkout persist-credentials = %v, want false", with["persist-credentials"])
				}
				if depth, ok := with["fetch-depth"].(int); !ok || depth != 2 {
					t.Errorf("actions/checkout fetch-depth = %v, want 2 for HEAD^1", with["fetch-depth"])
				}
			case "actions/setup-node":
				foundSetupNode = true
				setupNodeIndex = i
				if v, ok := with["node-version-file"].(string); !ok || v != ".nvmrc" {
					t.Errorf("actions/setup-node node-version-file = %v, want .nvmrc", with["node-version-file"])
				}
				if v, ok := with["cache"].(string); !ok || v != "npm" {
					t.Errorf("actions/setup-node cache = %v, want npm", with["cache"])
				}
				cachePaths, _ := with["cache-dependency-path"].(string)
				for _, want := range []string{"web/package-lock.json", "e2e/web/package-lock.json"} {
					if !strings.Contains(cachePaths, want) {
						t.Errorf("setup-node cache-dependency-path = %q, missing %q", cachePaths, want)
					}
				}
			case "actions/setup-go":
				foundSetupGo = true
				if v, ok := with["go-version-file"].(string); !ok || v != "go.mod" {
					t.Errorf("actions/setup-go go-version-file = %v, want go.mod", with["go-version-file"])
				}
				if cache, ok := with["cache"].(bool); !ok || cache {
					t.Errorf("actions/setup-go cache = %v, want explicit false", with["cache"])
				}
			case "actions/cache", "actions/cache/restore", "actions/cache/save":
				path, _ := with["path"].(string)
				switch {
				case strings.Contains(path, "~/.cache/ms-playwright"):
					foundPlaywrightCache = true
					playwrightCacheIndex = i
					if strings.Contains(uses, "actions/cache/save") || strings.Contains(uses, "actions/cache/restore") {
						t.Errorf("WebKit Playwright cache uses %s, want combined actions/cache", uses)
					}
					key, _ := with["key"].(string)
					for _, want := range []string{"2413", "webkit", "hashFiles('e2e/web/package-lock.json')"} {
						if !strings.Contains(key, want) {
							t.Errorf("WebKit Playwright cache key = %q, missing %q", key, want)
						}
					}
					if restoreKeys, ok := with["restore-keys"].(string); !ok || !strings.Contains(restoreKeys, "2413") || !strings.Contains(restoreKeys, "webkit") {
						t.Errorf("WebKit Playwright restore-keys = %v, want a WebKit revision 2413 prefix", with["restore-keys"])
					}
				case strings.Contains(path, "~/.cache/mc/postgres"):
					foundPostgresCache = true
					wantKey := "mc-pg-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('internal/pgcluster/pins.go') }}"
					if key, _ := with["key"].(string); key != wantKey {
						t.Errorf("Postgres cache key = %v, want %s", with["key"], wantKey)
					}
				case strings.Contains(path, "go/pkg/mod"):
					wantKey := "go-${{ runner.os }}-${{ runner.arch }}-go-${{ steps.setup-go.outputs.go-version }}-${{ hashFiles('go.mod', 'go.sum') }}"
					if key, _ := with["key"].(string); key != wantKey {
						t.Errorf("Go cache step key = %v, want %s", with["key"], wantKey)
					}
					if strings.Contains(uses, "actions/cache/restore") {
						goCacheRestoreIndex = i
						if id, _ := step["id"].(string); id != "go-cache" {
							t.Errorf("Go cache restore id = %v, want go-cache", step["id"])
						}
					}
					if strings.Contains(uses, "actions/cache/save") {
						t.Errorf("e2e-webkit must restore the Go cache only; ci.yml saves the shared key")
					}
				default:
					t.Errorf("e2e-webkit step %d unexpected cache path %v", i, with["path"])
				}
			case "actions/upload-artifact":
				if seenUpload {
					t.Error("e2e-webkit has more than one upload-artifact step")
				}
				seenUpload = true
				foundUpload = true
				if ifExpr, ok := step["if"].(string); !ok || !strings.Contains(ifExpr, "always()") {
					t.Errorf("e2e-webkit upload-artifact if = %v, want always()", step["if"])
				}
				if name, _ := with["name"].(string); !strings.HasPrefix(name, "e2e-evidence-webkit-") {
					t.Errorf("e2e-webkit upload-artifact name = %v, want e2e-evidence-webkit-*", with["name"])
				}
				if v, ok := with["if-no-files-found"].(string); !ok || v != "ignore" {
					t.Errorf("e2e-webkit upload-artifact if-no-files-found = %v, want ignore", with["if-no-files-found"])
				}
				if v, ok := with["retention-days"].(int); !ok || v != 14 {
					t.Errorf("e2e-webkit upload-artifact retention-days = %v, want 14", with["retention-days"])
				}
				pathsRaw, _ := with["path"].(string)
				for _, line := range strings.Split(pathsRaw, "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					if !strings.HasPrefix(line, ".mc/e2e-artifacts/") {
						t.Errorf("e2e-webkit upload path %q is not under .mc/e2e-artifacts/", line)
					}
					for _, forbidden := range []string{"**", "keys", "secrets", "control.token", "pg/data", ".sops", ".age", "*.key", ".pem", "mirror-"} {
						if strings.Contains(line, forbidden) {
							t.Errorf("e2e-webkit upload path %q contains forbidden/broad pattern %q", line, forbidden)
						}
					}
				}
			}
			continue
		}
		run, ok := step["run"].(string)
		if !ok {
			t.Errorf("e2e-webkit step %d has neither run nor uses", i)
			continue
		}
		if firstRunIndex < 0 {
			firstRunIndex = i
		}
		run = strings.TrimSpace(run)
		runCommands = append(runCommands, run)
		if strings.Contains(run, "${{") {
			t.Errorf("e2e-webkit run step %q interpolates expressions; script injection risk", run)
		}
		timeout, ok := step["timeout-minutes"].(int)
		if !ok || timeout < 1 || timeout > 30 {
			t.Errorf("e2e-webkit run step %q timeout-minutes = %v, want 1..30", run, step["timeout-minutes"])
		}
		id, _ := step["id"].(string)
		switch {
		case id == "scope":
			if firstRunIndex != i {
				t.Errorf("e2e-webkit scope step (%d) must be the first run step (%d)", i, firstRunIndex)
			}
			scopeIndex = i
			if run != wantScope {
				t.Errorf("e2e-webkit scope step must be identical to the e2e scope step")
			}
			if timeout != 5 {
				t.Errorf("e2e-webkit scope timeout-minutes = %d, want 5", timeout)
			}
			if ifExpr, ok := step["if"].(string); !ok || ifExpr != "github.event_name == 'pull_request'" {
				t.Errorf("e2e-webkit scope if = %v, want github.event_name == 'pull_request'", step["if"])
			}
		case run == "make web-e2e-deps":
			depsIndex = i
			if timeout != 5 {
				t.Errorf("e2e-webkit make web-e2e-deps timeout-minutes = %d, want 5", timeout)
			}
		case run == "scripts/playwright-install-with-deps.sh 3 520 webkit":
			if timeout != 30 {
				t.Errorf("e2e-webkit WebKit install timeout-minutes = %d, want 30", timeout)
			}
		case run == "make e2e-browser MC_E2E_BROWSER=webkit":
			if timeout != 10 {
				t.Errorf("e2e-webkit run timeout-minutes = %d, want 10", timeout)
			}
		default:
			t.Errorf("unexpected e2e-webkit run step %q", run)
		}
		// Every step after the scope step except the evidence upload runs only
		// when the scope verdict is not skip, and WebKit steps run on pull
		// requests too (no non-PR condition anywhere in this job).
		exit := false
		if ifExpr, _ := step["if"].(string); strings.Contains(ifExpr, "github.event_name != 'pull_request'") {
			t.Errorf("e2e-webkit step %q must run on pull requests too", run)
			exit = true
		}
		if !exit && i > scopeIndex {
			ifExpr, _ := step["if"].(string)
			if ifExpr != "steps.scope.outputs.verdict != 'skip'" {
				t.Errorf("e2e-webkit step %d if = %q, want steps.scope.outputs.verdict != 'skip'", i, ifExpr)
			}
		}
		if _, ok := step["continue-on-error"]; ok {
			t.Errorf("e2e-webkit step %q sets continue-on-error", run)
		}
	}
	if !foundCheckout || !foundSetupNode || !foundSetupGo || !foundPostgresCache || !foundPlaywrightCache || !foundUpload {
		t.Errorf("e2e-webkit missing required steps: checkout=%v setup-node=%v setup-go=%v postgres-cache=%v playwright-cache=%v upload=%v",
			foundCheckout, foundSetupNode, foundSetupGo, foundPostgresCache, foundPlaywrightCache, foundUpload)
	}
	if scopeIndex < 0 || setupNodeIndex < 0 || scopeIndex > setupNodeIndex {
		t.Errorf("e2e-webkit scope step (%d) must come before setup-node (%d)", scopeIndex, setupNodeIndex)
	}
	if scopeIndex < 0 || goCacheRestoreIndex < 0 || scopeIndex > goCacheRestoreIndex {
		t.Errorf("e2e-webkit scope step (%d) must come before the Go cache restore (%d)", scopeIndex, goCacheRestoreIndex)
	}
	if playwrightCacheIndex < 0 || depsIndex < 0 || playwrightCacheIndex > depsIndex {
		t.Errorf("e2e-webkit Playwright cache step (%d) must come before make web-e2e-deps (%d)", playwrightCacheIndex, depsIndex)
	}
	wantRuns := []string{
		strings.TrimSpace(wantScope),
		"make web-e2e-deps",
		"scripts/playwright-install-with-deps.sh 3 520 webkit",
		"make e2e-browser MC_E2E_BROWSER=webkit",
	}
	if len(runCommands) != len(wantRuns) {
		t.Errorf("e2e-webkit run commands = %v, want %v", runCommands, wantRuns)
	} else {
		for i := range wantRuns {
			if runCommands[i] != wantRuns[i] {
				t.Errorf("e2e-webkit run command %d = %q, want %q", i, runCommands[i], wantRuns[i])
			}
		}
	}
}

func TestS_184_3_WorkflowDocsAndInventory(t *testing.T) {
	doc, _ := e2eWorkflow(t)
	jobs := stringMap(t, doc["jobs"], "e2e.jobs")
	job := stringMap(t, jobs["e2e"], "e2e.jobs.e2e")
	stepsRaw := job["steps"].([]any)
	uploadPaths := ""
	for _, raw := range stepsRaw {
		step := stringMap(t, raw, "step")
		if uses, ok := step["uses"].(string); ok && strings.HasPrefix(uses, "actions/upload-artifact@") {
			with := stringMap(t, step["with"], "upload-artifact.with")
			uploadPaths, _ = with["path"].(string)
			if name, _ := with["name"].(string); !strings.HasPrefix(name, "e2e-evidence-") {
				t.Errorf("upload-artifact name = %v, want e2e-evidence-*", with["name"])
			}
		}
	}
	if uploadPaths == "" {
		t.Fatal("e2e workflow has no upload-artifact step")
	}
	// Explicit allowlist: no directory globs and no files outside evidence names.
	for _, line := range strings.Split(uploadPaths, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, "/") || strings.HasSuffix(line, "/**") || strings.HasSuffix(line, "/*") {
			t.Errorf("upload path %q must not be an unfiltered directory glob", line)
		}
	}

	names, err := readDirNames(repoRoot(t) + "/.github/workflows")
	if err != nil {
		t.Fatalf("read .github/workflows: %v", err)
	}
	if len(names) != 3 || names[0] != "ci.yml" || names[1] != "e2e.yml" || names[2] != "mirror-e2e.yml" {
		t.Errorf(".github/workflows = %v, want ci.yml, e2e.yml and mirror-e2e.yml", names)
	}
	for _, name := range names {
		text := readRepoFile(t, filepath.Join(".github", "workflows", name))
		if strings.Contains(text, "pull_request_target") {
			t.Errorf("%s must not use pull_request_target", name)
		}
		lower := strings.ToLower(text)
		if strings.Contains(lower, "secrets.") || strings.Contains(lower, "${{ secrets") {
			t.Errorf("%s must not reference repository secrets", name)
		}
	}

	buildDoc := readDesign(t, "build-and-ci.md")
	where := sectionText(buildDoc, "### Where the work runs")
	for _, want := range []string{"e2e.yml", "1260", "e2e-artifacts"} {
		if !strings.Contains(where, want) {
			t.Errorf("docs/design/build-and-ci.md Where the work runs missing %q", want)
		}
	}
	for _, want := range []string{
		".github/workflows/e2e.yml",
		"pull_request",
		"pushes to `main`",
		"workflow_dispatch",
		"web/**",
		"e2e/**",
		"TMPDIR=/var/tmp",
		"1260",
		".mc/e2e-artifacts/",
		"14 days",
		"45-minute cap",
	} {
		if !strings.Contains(where, want) {
			t.Errorf("docs/design/build-and-ci.md Where the work runs missing %q", want)
		}
	}
	for _, forbidden := range []string{"Actions runs deferred to M4", "Actions e2e runs wait for M4", "Actions e2e runs and browser availability or caching in CI wait for M4"} {
		if strings.Contains(allDesign(t), forbidden) {
			t.Errorf("docs/design still contains stale %q", forbidden)
		}
	}
	notBuilt := sectionText(buildDoc, "## Not built yet")
	for _, want := range []string{"A nightly run", "#153"} {
		if !strings.Contains(notBuilt, want) {
			t.Errorf("docs/design/build-and-ci.md Not built yet missing %q", want)
		}
	}

	agents := readRepoFile(t, "AGENTS.md")
	for _, want := range []string{".github/workflows/e2e.yml", "workflow_dispatch", "path-filtered", "1260", "allowlisted", "browser-free"} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}
	readme := readRepoFile(t, "README.md")
	for _, want := range []string{".github/workflows/e2e.yml", "path-filtered", "1260", "allowlisted", "e2e-artifacts"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q", want)
		}
	}
	if strings.Contains(readme, "Browser tests in CI wait for M4") {
		t.Error("README.md still says browser tests in CI wait for M4")
	}
}
