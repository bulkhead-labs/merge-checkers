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
	walkTestModule  = "./testing/randomSteps"
	walkTestFunc    = "withExtraSeeds"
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

var (
	walkImportRE = regexp.MustCompile(`(?s)import\s+(?:type\s+)?\{([^}]*)\}\s+from\s+["']` + regexp.QuoteMeta(walkTestModule) + `["']`)
	// A case takes extra sequences only when it iterates withExtraSeeds of a
	// fixed seed list. Assigning the result, slicing or filtering it, spreading
	// it into another list, or naming the helper in a string does not count.
	walkCaseRE = regexp.MustCompile(`\.each\s*\(\s*` + walkTestFunc + `\s*\(\s*(?:\[[^\[\]()]*\]|[A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*\)\s*\(`)
)

// DiscoverWalkTests returns every web/src/**/*_random_steps.test.{ts,tsx} file
// under dir, with its walk count, and an error naming each file that does not
// import withExtraSeeds from ./testing/randomSteps and build its cases with
// .each(withExtraSeeds(<fixed list>))(...). Finding no such file is an error
// too, so a rename cannot quietly drop the walks.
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
	var problems []error
	for _, match := range matches {
		rel, err := filepath.Rel(dir, match)
		if err != nil {
			rel = match
		}
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(match)
		if err != nil {
			problems = append(problems, fmt.Errorf("read %s: %w", rel, err))
			continue
		}
		if !importsWalkFunc(stripTS(string(data), false)) {
			problems = append(problems, fmt.Errorf("%s: random-step test does not import %s from %s", rel, walkTestFunc, walkTestModule))
			continue
		}
		if !walkCaseRE.MatchString(stripTS(string(data), true)) {
			problems = append(problems, fmt.Errorf("%s: random-step test does not build its cases with .each(%s(<fixed list>))(...) from %s", rel, walkTestFunc, walkTestModule))
			continue
		}
		tests = append(tests, WalkTest{Path: rel, Count: WalkCount(rel)})
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	sort.Slice(tests, func(i, j int) bool { return tests[i].Path < tests[j].Path })
	return tests, nil
}

func importsWalkFunc(source string) bool {
	for _, m := range walkImportRE.FindAllStringSubmatch(source, -1) {
		for _, spec := range strings.Split(m[1], ",") {
			name := strings.TrimSpace(spec)
			if strings.HasPrefix(name, "type ") {
				continue
			}
			if before, _, ok := strings.Cut(name, " as "); ok {
				name = strings.TrimSpace(before)
			}
			if name == walkTestFunc {
				return true
			}
		}
	}
	return false
}

// stripTS blanks out // and /* */ comments. When blankStrings is true it also
// blanks string, template and regex literals, so text inside them (a title, a
// comment, a regex) cannot count as code. The length and newlines are kept, so
// it leaves comments alone for an import path string and blanks a commented-out
// or quoted call alike.
func stripTS(src string, blankStrings bool) string {
	b := []byte(src)
	out := make([]byte, len(b))
	copy(out, b)
	const (
		code = iota
		lineComment
		blockComment
		single
		double
		template
		regex
	)
	state := code
	charClass := false
	blank := func(i int) {
		if blankStrings && b[i] != '\n' {
			out[i] = ' '
		}
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		var next byte
		if i+1 < len(b) {
			next = b[i+1]
		}
		switch state {
		case code:
			switch {
			case c == '/' && next == '/':
				state = lineComment
				out[i], out[i+1] = ' ', ' '
				i++
			case c == '/' && next == '*':
				state = blockComment
				out[i], out[i+1] = ' ', ' '
				i++
			case c == '/' && regexStarts(b, i):
				state = regex
				charClass = false
				blank(i)
			case c == '\'':
				state = single
				blank(i)
			case c == '"':
				state = double
				blank(i)
			case c == '`':
				state = template
				blank(i)
			}
		case lineComment:
			if c == '\n' {
				state = code
			} else {
				out[i] = ' '
			}
		case blockComment:
			if c == '*' && next == '/' {
				out[i], out[i+1] = ' ', ' '
				i++
				state = code
			} else if c != '\n' {
				out[i] = ' '
			}
		case regex:
			if c == '\\' && i+1 < len(b) {
				blank(i)
				blank(i + 1)
				i++
				continue
			}
			blank(i)
			if c == '[' {
				charClass = true
			} else if c == ']' {
				charClass = false
			} else if c == '/' && !charClass {
				state = code
			}
		case single, double, template:
			if c == '\\' && i+1 < len(b) {
				blank(i)
				blank(i + 1)
				i++
				continue
			}
			blank(i)
			if (state == single && c == '\'') || (state == double && c == '"') || (state == template && c == '`') {
				state = code
			}
		}
	}
	return string(out)
}

// regexStarts reports whether the / at i starts a regex literal rather than a
// division, from the token before it.
func regexStarts(b []byte, i int) bool {
	j := i - 1
	for j >= 0 && (b[j] == ' ' || b[j] == '\t' || b[j] == '\n' || b[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	switch b[j] {
	case '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '~', '+', '-', '*', '%', '^', '<', '>':
		return true
	}
	if isIdentByte(b[j]) {
		end := j + 1
		for j >= 0 && isIdentByte(b[j]) {
			j--
		}
		switch string(b[j+1 : end]) {
		case "return", "typeof", "case", "in", "of", "new", "delete", "void", "throw", "do", "else", "yield", "await", "instanceof":
			return true
		}
	}
	return false
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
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
