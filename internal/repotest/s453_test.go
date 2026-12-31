package repotest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

const validWalkTest = `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
const SEEDS = [1, 2, 3];
it.each(withExtraSeeds(SEEDS))("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`

// TestS_453_5_EveryRandomStepTestTakesExtraSeeds is the make check guard:
// every web/src/**/*_random_steps.test.{ts,tsx} in the repo must build its
// cases with .each(withExtraSeeds(<fixed list>))(...), and one that cannot
// take extra sequences is named.
func TestS_453_5_EveryRandomStepTestTakesExtraSeeds(t *testing.T) {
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

	writeTest := func(name, source string) string {
		dir := t.TempDir()
		path := filepath.Join(dir, "web", "src", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("a random-step test without withExtraSeeds is named", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.tsx", `import { it } from "vitest";
const SEEDS = [1, 2, 3];
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`)
		_, err := prready.DiscoverWalkTests(dir)
		if err == nil {
			t.Fatal("DiscoverWalkTests accepted a random-step test without withExtraSeeds")
		}
		for _, want := range []string{"web/src/s999_random_steps.test.tsx", "withExtraSeeds"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q missing %q", err, want)
			}
		}
	})

	t.Run("a commented-out call does not count", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.tsx", `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
const SEEDS = [1, 2, 3];
// it.each(withExtraSeeds(SEEDS))("stub random walk: seed %i", () => {});
/* withExtraSeeds(SEEDS) */
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`)
		_, err := prready.DiscoverWalkTests(dir)
		if err == nil {
			t.Fatal("DiscoverWalkTests counted a commented-out withExtraSeeds call")
		}
		if !strings.Contains(err.Error(), "web/src/s999_random_steps.test.tsx") {
			t.Errorf("error %q does not name the file", err)
		}
	})

	t.Run("a case that does not iterate the helper's result is named", func(t *testing.T) {
		for name, body := range map[string]string{
			"assigned but unused": `const seeds = withExtraSeeds(SEEDS);
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
			"sliced": `it.each(withExtraSeeds(SEEDS).slice(0, 2))("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
			"filtered": `it.each(withExtraSeeds(SEEDS).filter((seed: number) => seed > 1))("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
			"spread into a smaller list": `it.each([...withExtraSeeds(SEEDS)].slice(0, 2))("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
			"only in a string": `it("mentions .each(withExtraSeeds(SEEDS))(", () => {});
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
			"only in a template": "const note = `.each(withExtraSeeds(SEEDS))(`;\n" + `void note;
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
			"only in a regex": `const note = /\.each\(withExtraSeeds\(SEEDS\)\)\(/;
void note;
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});`,
		} {
			t.Run(name, func(t *testing.T) {
				dir := writeTest("s999_random_steps.test.tsx", `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
const SEEDS = [1, 2, 3];
`+body+`
`)
				_, err := prready.DiscoverWalkTests(dir)
				if err == nil {
					t.Fatalf("DiscoverWalkTests accepted a random-step test whose cases do not iterate withExtraSeeds (%s)", name)
				}
				for _, want := range []string{"web/src/s999_random_steps.test.tsx", "withExtraSeeds"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q missing %q", err, want)
					}
				}
			})
		}
	})

	t.Run("a call without the import is named", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.tsx", `import { it } from "vitest";
import { withExtraSeeds } from "./somewhereElse";
const SEEDS = [1, 2, 3];
it.each(withExtraSeeds(SEEDS))("stub random walk: seed %i", () => {});
`)
		_, err := prready.DiscoverWalkTests(dir)
		if err == nil {
			t.Fatal("DiscoverWalkTests accepted a walk test importing withExtraSeeds from elsewhere")
		}
		if !strings.Contains(err.Error(), "web/src/s999_random_steps.test.tsx") {
			t.Errorf("error %q does not name the file", err)
		}
	})

	t.Run("a valid test passes with the default count", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.tsx", validWalkTest)
		tests, err := prready.DiscoverWalkTests(dir)
		if err != nil {
			t.Fatalf("DiscoverWalkTests: %v", err)
		}
		if len(tests) != 1 || tests[0].Path != "web/src/s999_random_steps.test.tsx" || tests[0].Count != prready.DefaultWalkCount {
			t.Errorf("DiscoverWalkTests = %+v, want the one test with count %d", tests, prready.DefaultWalkCount)
		}
	})

	t.Run("a .ts random-step test is discovered and checked", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.ts", validWalkTest)
		tests, err := prready.DiscoverWalkTests(dir)
		if err != nil {
			t.Fatalf("DiscoverWalkTests: %v", err)
		}
		if len(tests) != 1 || tests[0].Path != "web/src/s999_random_steps.test.ts" || tests[0].Count != prready.DefaultWalkCount {
			t.Errorf("DiscoverWalkTests = %+v, want the one .ts test with count %d", tests, prready.DefaultWalkCount)
		}
	})

	t.Run("a .ts random-step test that ignores the helper is named", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.ts", `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
const SEEDS = [1, 2, 3];
const seeds = withExtraSeeds(SEEDS);
void seeds;
it.each(SEEDS)("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`)
		_, err := prready.DiscoverWalkTests(dir)
		if err == nil {
			t.Fatal("DiscoverWalkTests accepted a .ts random-step test that does not iterate withExtraSeeds")
		}
		if !strings.Contains(err.Error(), "web/src/s999_random_steps.test.ts") {
			t.Errorf("error %q does not name the file", err)
		}
	})

	t.Run("a nested random-step test is discovered and checked", func(t *testing.T) {
		dir := writeTest("nested/s999_random_steps.test.tsx", validWalkTest)
		tests, err := prready.DiscoverWalkTests(dir)
		if err != nil {
			t.Fatalf("DiscoverWalkTests: %v", err)
		}
		if len(tests) != 1 || tests[0].Path != "web/src/nested/s999_random_steps.test.tsx" || tests[0].Count != prready.DefaultWalkCount {
			t.Errorf("DiscoverWalkTests = %+v, want the one nested test with count %d", tests, prready.DefaultWalkCount)
		}
	})

	t.Run("a fixed list literal passes", func(t *testing.T) {
		dir := writeTest("s999_random_steps.test.tsx", `import { it } from "vitest";
import { withExtraSeeds } from "./testing/randomSteps";
it.each(withExtraSeeds([1, 2, 3]))("stub random walk: seed %i", (seed: number) => {
  void seed;
});
`)
		if _, err := prready.DiscoverWalkTests(dir); err != nil {
			t.Fatalf("DiscoverWalkTests rejected a fixed list literal: %v", err)
		}
	})

	t.Run("no random-step test at all is an error", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := prready.DiscoverWalkTests(dir); err == nil {
			t.Fatal("DiscoverWalkTests succeeded with no random-step tests")
		}
	})
}
