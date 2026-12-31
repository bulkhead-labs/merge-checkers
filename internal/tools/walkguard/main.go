// Command walkguard checks that every random-step test takes extra sequences.
// It asks Vitest instead of reading the test's source: it reads the JSON that
// `vitest list _random_steps --json=<file>` writes with MC_WALK_SEEDS set to a
// sentinel no fixed seed uses, and requires a listed case of every discovered
// web/src/**/*_random_steps.test.{ts,tsx} file whose title ends `seed <sentinel>`.
// It runs no test.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/prready"
)

// DefaultSentinel is the seed make check passes in MC_WALK_SEEDS. Fixed seeds
// in the random-step tests are small numbers (1 to a few hundred), so no fixed
// seed is this value.
const DefaultSentinel = "999999937"

var sentinelRE = regexp.MustCompile(`^[1-9][0-9]*$`)

// listedCase is one entry of vitest list --json: the test's full name and the
// file that declares it.
type listedCase struct {
	Name string `json:"name"`
	File string `json:"file"`
}

func main() {
	os.Exit(runMain(os.Args[1:], os.Stdout, os.Stderr))
}

func runMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("walkguard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listPath := fs.String("list", "", "JSON file written by vitest list _random_steps --json=<file>")
	root := fs.String("root", ".", "repository root holding web/src")
	sentinel := fs.String("sentinel", DefaultSentinel, "seed value passed in MC_WALK_SEEDS to vitest list")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: walkguard -list <file> [-root <dir>] [-sentinel <seed>]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "walkguard: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *listPath == "" {
		fmt.Fprintln(stderr, "walkguard: -list is required")
		fs.Usage()
		return 2
	}
	if !sentinelRE.MatchString(*sentinel) {
		fmt.Fprintf(stderr, "walkguard: invalid -sentinel %q: must be a positive whole number\n", *sentinel)
		return 2
	}
	testCount, err := check(*root, *listPath, *sentinel)
	if err != nil {
		fmt.Fprintf(stderr, "walkguard: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "walkguard: %d random-step tests take seed %s\n", testCount, *sentinel)
	return 0
}

// check reads the Vitest list at listPath and requires a case ending
// `seed <sentinel>` for every discovered random-step test. It returns the
// number of tests checked.
func check(root, listPath, sentinel string) (int, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return 0, fmt.Errorf("resolve root %s: %w", root, err)
	}
	tests, err := prready.DiscoverWalkTests(absRoot)
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(listPath)
	if err != nil {
		return 0, fmt.Errorf("read Vitest list %s: %w", listPath, err)
	}
	var listed []listedCase
	if err := json.Unmarshal(data, &listed); err != nil {
		return 0, fmt.Errorf("parse Vitest list %s: %w", listPath, err)
	}
	if len(listed) == 0 {
		return 0, fmt.Errorf("Vitest list %s has no cases; vitest list _random_steps must list the random-step tests with MC_WALK_SEEDS=%s", listPath, sentinel)
	}
	names := make(map[string][]string)
	for _, c := range listed {
		rel := listedRelative(absRoot, c.File)
		names[rel] = append(names[rel], c.Name)
	}
	suffix := "seed " + sentinel
	var problems []error
	for _, wt := range tests {
		cases := names[wt.Path]
		if len(cases) == 0 {
			problems = append(problems, fmt.Errorf("%s: Vitest lists no case for this random-step test; build its cases with it.each(withExtraSeeds(SEEDS))(\"... seed %%i\", ...) so MC_WALK_SEEDS adds sequences", wt.Path))
			continue
		}
		found := false
		for _, name := range cases {
			if endsWithSeed(name, suffix) {
				found = true
				break
			}
		}
		if !found {
			problems = append(problems, fmt.Errorf("%s: Vitest lists no case ending %q; build its cases with it.each(withExtraSeeds(SEEDS))(\"... seed %%i\", ...) so MC_WALK_SEEDS=%s adds a sequence", wt.Path, suffix, sentinel))
		}
	}
	if len(problems) > 0 {
		return 0, errors.Join(problems...)
	}
	return len(tests), nil
}

// listedRelative returns the slash-separated path of a listed file relative to
// the repository root, or the cleaned path as given when it is outside root.
func listedRelative(absRoot, listedFile string) string {
	file := listedFile
	if !filepath.IsAbs(file) {
		file = filepath.Join(absRoot, filepath.FromSlash(listedFile))
	}
	if rel, err := filepath.Rel(absRoot, file); err == nil && !outside(rel) {
		return filepath.ToSlash(filepath.Clean(rel))
	}
	// The root may be a symlink; compare against its real path too.
	if realRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		if realFile, err := filepath.EvalSymlinks(file); err == nil {
			if rel, err := filepath.Rel(realRoot, realFile); err == nil && !outside(rel) {
				return filepath.ToSlash(filepath.Clean(rel))
			}
		}
	}
	return filepath.ToSlash(filepath.Clean(listedFile))
}

func outside(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// endsWithSeed reports whether a case title ends with `suffix` (`seed <n>`)
// and not as the tail of a longer word or number.
func endsWithSeed(name, suffix string) bool {
	name = strings.TrimSpace(name)
	if !strings.HasSuffix(name, suffix) {
		return false
	}
	before := name[:len(name)-len(suffix)]
	if before == "" {
		return true
	}
	c := before[len(before)-1]
	return !(c == '_' || c == '$' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
}
