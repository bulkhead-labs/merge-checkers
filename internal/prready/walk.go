package prready

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// A random-step test is a web/src/**/*_random_steps.test.{ts,tsx} file, the
// same scope as Vitest's src/**/*.test.{ts,tsx} include that could hold one.
// Its cases are built with .each(withExtraSeeds(SEEDS)) so that MC_WALK_SEEDS
// adds sequences; make pr-ready walks new ones derived from the head commit.
const (
	walkTestDir     = "web/src"
	walkTestGlob    = "web/src/**/*_random_steps.test.{ts,tsx}"
	walkTestSuffix  = "_random_steps.test.ts"
	walkTestSuffixX = "_random_steps.test.tsx"
	walkSeedVersion = "mc-walk-v1"
	walkSeedBase    = 10000
	walkSeedModulus = 2_000_000_000
	// DefaultWalkCount is the number of new sequences for a random-step test
	// that has no entry in walkCounts.
	DefaultWalkCount = 300
	WalkSkipReason   = "no changed path under web/"
)

// walkCounts sets how many new sequences each known random-step test walks.
// A new test needs only the withExtraSeeds contract and gets DefaultWalkCount.
var walkCounts = map[string]int{
	"web/src/s419_random_steps.test.tsx": 2000,
	"web/src/s369_random_steps.test.tsx": 300,
	"web/src/s366_random_steps.test.tsx": 300,
}

// WalkTest is one random-step test file and how many new sequences it takes.
type WalkTest struct {
	Path  string
	Count int
}

// WalkRange is the inclusive range of new seeds a walk of Path passed.
type WalkRange struct {
	Path       string
	Start, End uint64
}

// WalkSummary is what the paste block says about the random-step walks: the
// ranges each test walked, or that they were skipped because no changed path
// is under web/.
type WalkSummary struct {
	Skipped bool
	Ranges  []WalkRange
}

// WalkCount returns how many new sequences the test at path takes.
func WalkCount(path string) int {
	if count, ok := walkCounts[path]; ok {
		return count
	}
	return DefaultWalkCount
}

// WalkSeeds returns the inclusive seed range for testPath at headSHA. The
// numbers come from the head commit and the test path alone, so the same head
// always gets the same sequences, another head gets different ones, and adding
// a test does not shift the others.
func WalkSeeds(headSHA, testPath string, count int) (uint64, uint64, error) {
	if strings.TrimSpace(headSHA) == "" {
		return 0, 0, errors.New("empty head SHA")
	}
	if count <= 0 {
		return 0, 0, fmt.Errorf("walk count must be positive, got %d", count)
	}
	sum := sha256.Sum256([]byte(walkSeedVersion + ":" + headSHA + ":" + testPath))
	start := uint64(binary.BigEndian.Uint32(sum[:4])%walkSeedModulus) + walkSeedBase
	return start, start + uint64(count) - 1, nil
}

// DiscoverWalkTests returns every web/src/**/*_random_steps.test.{ts,tsx} file
// under dir, sorted, with its walk count. It looks only at file names: whether
// a file's cases take extra sequences is checked by internal/tools/walkguard
// against what Vitest lists, not by reading the source. Finding no such file
// is an error, so a rename cannot quietly drop the walks.
func DiscoverWalkTests(dir string) ([]WalkTest, error) {
	root := filepath.Join(dir, filepath.FromSlash(walkTestDir))
	var matches []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), walkTestSuffixX) || strings.HasSuffix(d.Name(), walkTestSuffix) {
			matches = append(matches, path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("walk %s: %w", walkTestGlob, err)
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no random-step tests found at %s", walkTestGlob)
	}
	sort.Strings(matches)
	var tests []WalkTest
	for _, match := range matches {
		rel, err := filepath.Rel(dir, match)
		if err != nil {
			rel = match
		}
		rel = filepath.ToSlash(rel)
		tests = append(tests, WalkTest{Path: rel, Count: WalkCount(rel)})
	}
	sort.Slice(tests, func(i, j int) bool { return tests[i].Path < tests[j].Path })
	return tests, nil
}

// walkMakeEnv keeps only the variables the walk child needs, so an inherited
// MC_WALK_SEEDS, VITEST_*, NODE_OPTIONS or make variable cannot change, skip
// or shrink the run.
func walkMakeEnv(env []string) []string {
	var out []string
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "LANG"} {
		if v, ok := envLookup(env, name); ok {
			out = append(out, name+"="+v)
		}
	}
	return out
}

func envLookup(env []string, name string) (string, bool) {
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok && k == name {
			return v, true
		}
	}
	return "", false
}

type vitestReport struct {
	TestResults []struct {
		AssertionResults []struct {
			Title  string `json:"title"`
			Status string `json:"status"`
		} `json:"assertionResults"`
	} `json:"testResults"`
}

type walkCase struct {
	seed   uint64
	status string
}

var walkSeedTitleRE = regexp.MustCompile(`(?:^|[^0-9A-Za-z_])seed ([0-9]+)$`)

func parseWalkReport(data []byte) ([]walkCase, error) {
	var report vitestReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse Vitest JSON report: %w", err)
	}
	var cases []walkCase
	for _, file := range report.TestResults {
		for _, a := range file.AssertionResults {
			m := walkSeedTitleRE.FindStringSubmatch(strings.TrimSpace(a.Title))
			if m == nil {
				continue
			}
			seed, err := strconv.ParseUint(m[1], 10, 64)
			if err != nil {
				continue
			}
			cases = append(cases, walkCase{seed: seed, status: a.Status})
		}
	}
	return cases, nil
}

// verifyWalkReport fails unless every seed from start to end passed and no
// seed case in the report was skipped or failed, so a run that took fewer
// sequences than asked cannot pass.
func verifyWalkReport(data []byte, path string, start, end uint64) error {
	cases, err := parseWalkReport(data)
	if err != nil {
		return fmt.Errorf("random steps %s: %w", path, err)
	}
	passed := make(map[uint64]bool)
	for _, c := range cases {
		if c.status != "passed" {
			return fmt.Errorf("random steps %s: seed %d has status %q, want passed", path, c.seed, c.status)
		}
		passed[c.seed] = true
	}
	for seed := start; seed <= end; seed++ {
		if !passed[seed] {
			return fmt.Errorf("random steps %s: seed %d is missing from the report (asked for %d-%d)", path, seed, start, end)
		}
	}
	return nil
}

func failedWalkSeed(data []byte) (uint64, bool) {
	cases, err := parseWalkReport(data)
	if err != nil {
		return 0, false
	}
	for _, c := range cases {
		if c.status == "failed" {
			return c.seed, true
		}
	}
	return 0, false
}

// runWalk runs one random-step test for the seeds start..end through the
// Makefile's random-steps target, in an allowlisted environment, and checks
// the Vitest JSON report for every seed.
func (r *runner) runWalk(wt WalkTest, start, end uint64) error {
	env := walkMakeEnv(r.env)
	tmpBase := ""
	if v, ok := envLookup(env, "TMPDIR"); ok && v != "" {
		tmpBase = v
	}
	tmp, err := os.MkdirTemp(tmpBase, "mc-prready-walk-*")
	if err != nil {
		return fmt.Errorf("random steps %s: temp dir: %w", wt.Path, err)
	}
	defer os.RemoveAll(tmp)
	report := filepath.Join(tmp, "report.json")
	testArg := strings.TrimPrefix(wt.Path, "web/")
	args := []string{
		"random-steps",
		"WALK_TEST=" + testArg,
		fmt.Sprintf("WALK_SEEDS=%d-%d", start, end),
		"WALK_REPORT=" + report,
	}
	fmt.Fprintf(r.stderr, "pr-ready: make random-steps %s seeds %d-%d\n", wt.Path, start, end)
	_, code, err := r.stream("make", args, env)
	if err != nil {
		return fmt.Errorf("run make random-steps: %w", err)
	}
	data, readErr := os.ReadFile(report)
	if code != 0 {
		if readErr == nil {
			if seed, ok := failedWalkSeed(data); ok {
				return fmt.Errorf("random steps failed in %s: rerun: cd web && MC_WALK_SEEDS=%d-%d npx vitest run %s -t \"seed %d$\"",
					wt.Path, seed, seed, testArg, seed)
			}
		}
		return fmt.Errorf("random steps failed in %s (exit %d): rerun: cd web && MC_WALK_SEEDS=%d-%d npx vitest run %s",
			wt.Path, code, start, end, testArg)
	}
	if readErr != nil {
		return fmt.Errorf("random steps %s: read report: %w", wt.Path, readErr)
	}
	return verifyWalkReport(data, wt.Path, start, end)
}
