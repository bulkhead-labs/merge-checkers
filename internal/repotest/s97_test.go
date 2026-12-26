package repotest

import (
	"regexp"
	"strings"
	"testing"
)

var ciCheckStepRuns = []string{
	"make fmt-check vet",
	"make openapi sqlc-check api-check web-check web-e2e-check",
	"make test",
}

const (
	ciGoCacheKey                 = "go-${{ runner.os }}-${{ runner.arch }}-go-${{ steps.setup-go.outputs.go-version }}-${{ hashFiles('go.mod', 'go.sum') }}"
	ciGoCacheRestoreKey          = "go-${{ runner.os }}-${{ runner.arch }}-go-${{ steps.setup-go.outputs.go-version }}-"
	ciGoCacheBootstrapKey        = "setup-go-bootstrap-${{ hashFiles('go.mod', 'go.sum') }}"
	ciGoCacheBootstrapRestoreKey = "setup-go-${{ runner.os }}-x64-"
	ciGoCacheBootstrapGuard      = "steps.go-cache.outputs.cache-matched-key == '' && github.event_name == 'push' && github.ref == 'refs/heads/main'"
	ciGoCacheSaveGuard           = "success() && steps.go-cache.outputs.cache-hit != 'true'"
	ciPostgresCachePath          = "~/.cache/mc/postgres"
	ciPostgresCacheKey           = "mc-pg-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('internal/pgcluster/pins.go') }}"
)

func ciStepAction(step map[string]any) string {
	uses, _ := step["uses"].(string)
	if uses == "" {
		return ""
	}
	action, _, _ := strings.Cut(uses, "@")
	return action
}

func ciStepWith(t *testing.T, step map[string]any) map[string]any {
	t.Helper()
	raw, ok := step["with"]
	if !ok {
		return map[string]any{}
	}
	return stringMap(t, raw, "jobs.check.steps.with")
}

func ciNonEmptyLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func ciLinesEqual(got, want []string) bool {
	return strings.Join(got, "\n") == strings.Join(want, "\n")
}

func ciCheckRun(run string) bool {
	for _, cmd := range ciCheckStepRuns {
		if run == cmd {
			return true
		}
	}
	return false
}

func isBootstrapGoCacheStep(step map[string]any) bool {
	if ciStepAction(step) != "actions/cache/restore" {
		return false
	}
	id, _ := step["id"].(string)
	return id != "go-cache"
}

func isGoCacheSaveStep(step map[string]any) bool {
	return ciStepAction(step) == "actions/cache/save"
}

func makefileCheckPrereqs(t *testing.T) []string {
	t.Helper()
	for _, line := range strings.Split(readRepoFile(t, "Makefile"), "\n") {
		if strings.HasPrefix(line, "check:") {
			return strings.Fields(strings.TrimPrefix(line, "check:"))
		}
	}
	t.Fatal("Makefile has no check target")
	return nil
}

func TestS_97_1_CICheckStepsMatchMakefileWithCapsAndPins(t *testing.T) {
	job, steps := ciCheckJob(t)
	if cap, ok := job["timeout-minutes"].(int); !ok || cap != 30 {
		t.Errorf("jobs.check.timeout-minutes = %v, want 30", job["timeout-minutes"])
	}

	pinned := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	var checkRuns []string
	raceIndex, lastRunIndex := -1, -1
	for i, step := range steps {
		uses, hasUses := step["uses"].(string)
		if hasUses {
			if !pinned.MatchString(uses) {
				t.Errorf("step %d uses %q, want a 40-character commit SHA pin", i, uses)
			}
		} else if _, present := step["uses"]; present {
			t.Errorf("step %d uses is not a string", i)
		}
		if rawCap, hasCap := step["timeout-minutes"]; hasCap {
			if cap, ok := rawCap.(int); !ok || cap <= 0 || cap > 18 {
				t.Errorf("step %d timeout-minutes = %v, want an integer from 1 to 18", i, rawCap)
			}
		}

		run, isRun := step["run"].(string)
		if !isRun {
			continue
		}
		if step["uses"] != nil {
			t.Errorf("step %d has both run and uses", i)
		}
		run = strings.TrimSpace(run)
		lastRunIndex = i
		cap, ok := step["timeout-minutes"].(int)
		if !ok || cap <= 0 {
			t.Errorf("run step %d (%s) timeout-minutes = %v, want a positive integer", i, run, step["timeout-minutes"])
		}
		if run == "make race" {
			if cap != 18 {
				t.Errorf("make race timeout-minutes = %v, want 18", step["timeout-minutes"])
			}
			if raceIndex >= 0 {
				t.Error("workflow has more than one make race step")
			}
			raceIndex = i
			if guard, ok := step["if"].(string); !ok || guard != ciRaceGuard {
				t.Errorf("make race if = %v, want %q", step["if"], ciRaceGuard)
			}
			continue
		}
		if cap != 10 {
			t.Errorf("run step %d (%s) timeout-minutes = %v, want 10", i, run, step["timeout-minutes"])
		}
		if _, hasIf := step["if"]; hasIf {
			t.Errorf("check step %d (%s) must not have an if", i, run)
		}
		if !ciCheckRun(run) {
			t.Errorf("unexpected run step %q; want one of %q or make race", run, ciCheckStepRuns)
		}
		checkRuns = append(checkRuns, run)
	}
	if !ciLinesEqual(checkRuns, ciCheckStepRuns) {
		t.Errorf("check run steps = %q, want %q in order", checkRuns, ciCheckStepRuns)
	}
	if raceIndex < 0 {
		t.Fatal("workflow has no make race step")
	}
	if raceIndex != lastRunIndex {
		t.Errorf("make race step index = %d, last run step = %d; want make race last", raceIndex, lastRunIndex)
	}

	var flattened []string
	for _, run := range checkRuns {
		fields := strings.Fields(run)
		if len(fields) < 2 || fields[0] != "make" {
			t.Errorf("check run step %q is not a make invocation", run)
			continue
		}
		flattened = append(flattened, fields[1:]...)
	}
	wantTargets := makefileCheckPrereqs(t)
	if !ciLinesEqual(flattened, wantTargets) {
		t.Errorf("flattened CI check targets = %v, want Makefile check prerequisites %v in order", flattened, wantTargets)
	}
}

func TestS_97_2_GoCacheAndPostgresLayout(t *testing.T) {
	_, steps := ciCheckJob(t)

	var (
		goCacheIndex, bootstrapIndex, saveIndex, postgresIndex, firstRunIndex, lastRunIndex int
		goCacheStep, bootstrapStep, saveStep, postgresStep, setupGoStep                     map[string]any
		cacheRefs                                                                           = map[string]string{}
	)
	goCacheIndex, bootstrapIndex, saveIndex, postgresIndex, firstRunIndex, lastRunIndex = -1, -1, -1, -1, -1, -1

	for i, step := range steps {
		if run, ok := step["run"].(string); ok && strings.TrimSpace(run) != "" {
			if firstRunIndex < 0 {
				firstRunIndex = i
			}
			lastRunIndex = i
		}
		uses, ok := step["uses"].(string)
		if !ok {
			continue
		}
		action, ref, found := strings.Cut(uses, "@")
		if !found {
			continue
		}
		if strings.HasPrefix(action, "actions/cache") {
			cacheRefs[action] = ref
		}
		switch action {
		case "actions/setup-go":
			setupGoStep = step
		case "actions/cache/restore":
			id, _ := step["id"].(string)
			if id == "go-cache" {
				if goCacheStep != nil {
					t.Error("workflow has more than one go-cache restore step")
				}
				goCacheStep = step
				goCacheIndex = i
			} else {
				if bootstrapStep != nil {
					t.Error("workflow has more than one Go cache bootstrap restore step")
				}
				bootstrapStep = step
				bootstrapIndex = i
			}
		case "actions/cache/save":
			if saveStep != nil {
				t.Error("workflow has more than one Go cache save step")
			}
			saveStep = step
			saveIndex = i
		case "actions/cache":
			if postgresStep != nil {
				t.Error("workflow has more than one Postgres cache step")
			}
			postgresStep = step
			postgresIndex = i
		default:
			if strings.HasPrefix(action, "actions/cache/") {
				t.Errorf("unexpected cache action %q at step %d", action, i)
			}
		}
	}

	if setupGoStep == nil {
		t.Fatal("workflow has no actions/setup-go step")
	}
	if id, _ := setupGoStep["id"].(string); id != "setup-go" {
		t.Errorf("actions/setup-go id = %v, want setup-go", setupGoStep["id"])
	}
	setupGoWith := ciStepWith(t, setupGoStep)
	if versionFile, _ := setupGoWith["go-version-file"].(string); versionFile != "go.mod" {
		t.Errorf("actions/setup-go go-version-file = %v, want go.mod", setupGoWith["go-version-file"])
	}
	if cache, ok := setupGoWith["cache"].(bool); !ok || cache {
		t.Errorf("actions/setup-go cache = %v, want explicit false", setupGoWith["cache"])
	}

	if goCacheStep == nil || bootstrapStep == nil || saveStep == nil || postgresStep == nil {
		t.Fatalf("missing cache steps: restore=%v bootstrap=%v save=%v postgres=%v",
			goCacheStep != nil, bootstrapStep != nil, saveStep != nil, postgresStep != nil)
	}
	if len(cacheRefs) != 3 {
		t.Errorf("cache action refs = %v, want actions/cache, actions/cache/restore and actions/cache/save", cacheRefs)
	}
	for action, ref := range cacheRefs {
		if ref != cacheRefs["actions/cache"] {
			t.Errorf("%s ref = %q, want the same SHA as actions/cache %q", action, ref, cacheRefs["actions/cache"])
		}
	}

	wantPaths := []string{"~/go/pkg/mod", "~/.cache/go-build"}
	// actions/cache hashes the raw path inputs into the cache version, while
	// setup-go passes go env's absolute GOMODCACHE and GOCACHE paths. The
	// bootstrap restore must use those same absolute paths to match the old
	// setup-go cache version on ubuntu-latest.
	wantBootstrapPaths := []string{"/home/runner/go/pkg/mod", "/home/runner/.cache/go-build"}

	if _, hasIf := goCacheStep["if"]; hasIf {
		t.Error("go-cache restore step must run on both PRs and main pushes")
	}
	goCacheWith := ciStepWith(t, goCacheStep)
	if got := ciNonEmptyLines(asString(goCacheWith["path"])); !ciLinesEqual(got, wantPaths) {
		t.Errorf("go-cache restore path = %q, want %q in order", got, wantPaths)
	}
	if key, _ := goCacheWith["key"].(string); key != ciGoCacheKey {
		t.Errorf("go-cache restore key = %q, want %q", key, ciGoCacheKey)
	}
	if got := ciNonEmptyLines(asString(goCacheWith["restore-keys"])); !ciLinesEqual(got, []string{ciGoCacheRestoreKey}) {
		t.Errorf("go-cache restore-keys = %q, want [%q]", got, ciGoCacheRestoreKey)
	}

	if guard, ok := bootstrapStep["if"].(string); !ok || guard != ciGoCacheBootstrapGuard {
		t.Errorf("Go cache bootstrap if = %v, want %q", bootstrapStep["if"], ciGoCacheBootstrapGuard)
	}
	bootstrapWith := ciStepWith(t, bootstrapStep)
	if got := ciNonEmptyLines(asString(bootstrapWith["path"])); !ciLinesEqual(got, wantBootstrapPaths) {
		t.Errorf("Go cache bootstrap path = %q, want %q in order", got, wantBootstrapPaths)
	}
	if key, _ := bootstrapWith["key"].(string); key != ciGoCacheBootstrapKey {
		t.Errorf("Go cache bootstrap key = %q, want %q", key, ciGoCacheBootstrapKey)
	}
	if got := ciNonEmptyLines(asString(bootstrapWith["restore-keys"])); !ciLinesEqual(got, []string{ciGoCacheBootstrapRestoreKey}) {
		t.Errorf("Go cache bootstrap restore-keys = %q, want [%q]", got, ciGoCacheBootstrapRestoreKey)
	}

	if guard, ok := saveStep["if"].(string); !ok || guard != ciGoCacheSaveGuard {
		t.Errorf("Go cache save if = %v, want %q", saveStep["if"], ciGoCacheSaveGuard)
	}
	if cont, ok := saveStep["continue-on-error"].(bool); !ok || !cont {
		t.Errorf("Go cache save continue-on-error = %v, want true", saveStep["continue-on-error"])
	}
	saveWith := ciStepWith(t, saveStep)
	if got := ciNonEmptyLines(asString(saveWith["path"])); !ciLinesEqual(got, wantPaths) {
		t.Errorf("Go cache save path = %q, want %q in order", got, wantPaths)
	}
	if key, _ := saveWith["key"].(string); key != ciGoCacheKey {
		t.Errorf("Go cache save key = %q, want %q", key, ciGoCacheKey)
	}
	if _, hasRestoreKeys := saveWith["restore-keys"]; hasRestoreKeys {
		t.Error("Go cache save step must not have restore-keys")
	}

	postgresWith := ciStepWith(t, postgresStep)
	if path, _ := postgresWith["path"].(string); path != ciPostgresCachePath {
		t.Errorf("Postgres cache path = %v, want %s", postgresWith["path"], ciPostgresCachePath)
	}
	if key, _ := postgresWith["key"].(string); key != ciPostgresCacheKey {
		t.Errorf("Postgres cache key = %v, want %s", postgresWith["key"], ciPostgresCacheKey)
	}

	if firstRunIndex < 0 {
		t.Fatal("workflow has no run steps")
	}
	if goCacheIndex >= firstRunIndex {
		t.Errorf("go-cache restore step (%d) must come before the first run step (%d)", goCacheIndex, firstRunIndex)
	}
	if bootstrapIndex >= firstRunIndex {
		t.Errorf("Go cache bootstrap step (%d) must come before the first run step (%d)", bootstrapIndex, firstRunIndex)
	}
	if bootstrapIndex <= goCacheIndex {
		t.Errorf("Go cache bootstrap step (%d) must come after go-cache restore (%d)", bootstrapIndex, goCacheIndex)
	}
	if postgresIndex >= firstRunIndex {
		t.Errorf("Postgres cache step (%d) must come before the first run step (%d)", postgresIndex, firstRunIndex)
	}
	if saveIndex <= lastRunIndex {
		t.Errorf("Go cache save step (%d) must come after the last run step (%d), including make race", saveIndex, lastRunIndex)
	}
}

func TestS_97_3_DocsAndAgentsDescribeSplitAndCache(t *testing.T) {
	tech := readRepoFile(t, "docs/technical-design.md")
	where := sectionText(tech, "### Where the work runs")
	var row string
	for _, line := range strings.Split(where, "\n") {
		if strings.HasPrefix(line, "|") && strings.Contains(line, "`make check`") && strings.Contains(line, "push to `main`") {
			row = line
			break
		}
	}
	if row == "" {
		t.Fatal("technical-design.md Where the work runs has no make check row")
	}
	for _, want := range []string{
		"30-minute cap",
		"10-minute caps on the make check steps",
		"18 minutes on `make race`",
		"about 10-12 minutes",
		"three bounded steps",
		"`make fmt-check vet`",
		"`make test`",
		"local `make check` is unchanged",
		"`actions/cache/restore`",
		"`actions/cache/save`",
		"bootstrap",
		"Postgres download cache",
	} {
		if !strings.Contains(row, want) {
			t.Errorf("Where the work runs row missing %q: %s", want, row)
		}
	}

	changelog := sectionText(tech, "## Change log")
	foundChange := false
	for _, line := range strings.Split(changelog, "\n") {
		if strings.HasPrefix(line, "|") && strings.Contains(line, "#97") {
			foundChange = true
			for _, want := range []string{"local `make check`", "Makefile", "bootstrap"} {
				if !strings.Contains(line, want) {
					t.Errorf("Change log #97 row missing %q: %s", want, line)
				}
			}
			break
		}
	}
	if !foundChange {
		t.Error("technical-design.md Change log has no row referencing #97")
	}

	agents := readRepoFile(t, "AGENTS.md")
	for _, want := range []string{
		"three bounded",
		"make fmt-check vet",
		"make openapi",
		"sqlc-check api-check web-check web-e2e-check",
		"make test",
		"actions/cache/restore",
		"local `make check` is unchanged",
	} {
		if !strings.Contains(agents, want) {
			t.Errorf("AGENTS.md missing %q", want)
		}
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
