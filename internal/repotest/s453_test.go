package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

// TestS_453_5_EveryRandomStepTestTakesExtraSeeds checks the make check guard:
// DiscoverWalkTests finds every web/src/**/*_random_steps.test.{ts,tsx} file,
// and the Makefile's web-check asks Vitest what those files would run with a
// sentinel MC_WALK_SEEDS and hands the list to internal/tools/walkguard, which
// fails naming any file with no case ending `seed <sentinel>`. The guard reads
// Vitest's list, not the test's source; walkguard's own tests cover its
// verdicts on fixture listings.
func TestS_453_5_EveryRandomStepTestTakesExtraSeeds(t *testing.T) {
	t.Run("the repo's random-step tests are discovered with their counts", func(t *testing.T) {
		tests, err := prready.DiscoverWalkTests(repoRoot(t))
		if err != nil {
			t.Fatalf("DiscoverWalkTests on the repo: %v", err)
		}
		got := map[string]int{}
		for _, wt := range tests {
			got[wt.Path] = wt.Count
		}
		for path, count := range map[string]int{
			"web/src/s419_random_steps.test.tsx": 2000,
			"web/src/s369_random_steps.test.tsx": 300,
			"web/src/s366_random_steps.test.tsx": 300,
		} {
			if got[path] != count {
				t.Errorf("discovered %s with %d sequences, want %d; all tests: %v", path, got[path], count, got)
			}
		}
	})

	writeTest := func(name string) string {
		dir := t.TempDir()
		path := filepath.Join(dir, "web", "src", filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("// stub\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("a .ts test and a nested test get the default count", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.ts")
		path := filepath.Join(dir, "web", "src", "nested", "s998_random_steps.test.tsx")
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("// stub\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		tests, err := prready.DiscoverWalkTests(dir)
		if err != nil {
			t.Fatalf("DiscoverWalkTests: %v", err)
		}
		want := map[string]int{
			"web/src/s999_random_steps.test.ts":         prready.DefaultWalkCount,
			"web/src/nested/s998_random_steps.test.tsx": prready.DefaultWalkCount,
		}
		if len(tests) != len(want) {
			t.Fatalf("DiscoverWalkTests = %+v, want %d tests", tests, len(want))
		}
		for _, wt := range tests {
			if want[wt.Path] != wt.Count || want[wt.Path] == 0 {
				t.Errorf("discovered %s with count %d, want %v", wt.Path, wt.Count, want)
			}
		}
	})

	t.Run("no random-step test at all is an error", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := prready.DiscoverWalkTests(dir); err == nil {
			t.Fatal("DiscoverWalkTests succeeded with no random-step tests")
		}
	})

	t.Run("web-check runs vitest list and walkguard with the same sentinel", func(t *testing.T) {
		makefile := readRepoFile(t, "Makefile")
		recipe := targetRecipe(t, makefile, "web-check")
		for _, want := range []string{
			"vitest list _random_steps",
			"--json=",
			"./internal/tools/walkguard",
			"mktemp",
			"trap",
		} {
			if !strings.Contains(recipe, want) {
				t.Errorf("Makefile web-check recipe missing %q:\n%s", want, recipe)
			}
		}
		seedMatch := regexp.MustCompile(`MC_WALK_SEEDS=([0-9]+)`).FindStringSubmatch(recipe)
		if seedMatch == nil {
			t.Fatalf("Makefile web-check recipe does not set MC_WALK_SEEDS explicitly:\n%s", recipe)
		}
		sentinelMatch := regexp.MustCompile(`walkguard[^\n]*-sentinel[ =]+([0-9]+)`).FindStringSubmatch(recipe)
		if sentinelMatch == nil {
			t.Fatalf("Makefile web-check recipe does not pass -sentinel to walkguard:\n%s", recipe)
		}
		if seedMatch[1] != sentinelMatch[1] {
			t.Errorf("web-check sets MC_WALK_SEEDS=%s but walkguard -sentinel=%s; they must be the same", seedMatch[1], sentinelMatch[1])
		}
		// The list and the guard share one shell line, so a failing vitest list
		// stops the recipe instead of leaving the guard to read an old or
		// missing file, and nothing hides an exit code.
		lines := strings.Split(recipe, "\n")
		listLine, guardLine := -1, -1
		for i, line := range lines {
			if strings.Contains(line, "vitest list _random_steps") {
				listLine = i
			}
			if strings.Contains(line, "internal/tools/walkguard") {
				guardLine = i
			}
		}
		if listLine < 0 || guardLine < 0 {
			t.Fatalf("web-check recipe lacks vitest list or walkguard:\n%s", recipe)
		}
		if guardLine != listLine+1 || !strings.HasSuffix(strings.TrimSpace(lines[listLine]), `\`) {
			t.Errorf("vitest list and walkguard are not one continued shell line:\n%s", recipe)
		}
		guardBlock := strings.Join(lines[listLine:], "\n")
		for _, banned := range []string{"|| true", "|| :", "|| exit 0", "set +e", "--passWithNoTests"} {
			if strings.Contains(guardBlock, banned) {
				t.Errorf("Makefile web-check guard block contains %q, which could hide a failure:\n%s", banned, guardBlock)
			}
		}
	})
}
