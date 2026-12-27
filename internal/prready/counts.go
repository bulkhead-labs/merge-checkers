package prready

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Counts is the passed/skipped test count reported by one check.
type Counts struct {
	Passed  int
	Skipped int
}

// Add returns the sum of two test counts.
func (c Counts) Add(o Counts) Counts {
	return Counts{Passed: c.Passed + o.Passed, Skipped: c.Skipped + o.Skipped}
}

var (
	ansiRE          = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	noskipSummaryRE = regexp.MustCompile(`(?m)^tests: ([0-9]+) passed, ([0-9]+) skipped[ \t]*$`)
	vitestSummaryRE = regexp.MustCompile(`(?m)^[ \t]*Tests[ \t]+([^\n]+)[ \t]*\(([0-9]+)\)[ \t]*$`)
	vitestTokenRE   = regexp.MustCompile(`^([0-9]+)[ \t]+(passed|skipped|todo|failed)$`)
)

// StripANSI removes ANSI color and control sequences from terminal output.
func StripANSI(s string) string {
	return ansiRE.ReplaceAllString(s, "")
}

// ParseNoskipSummary reads the last "tests: N passed, M skipped" line that
// internal/tools/noskip prints. A missing line is an error.
func ParseNoskipSummary(s string) (Counts, error) {
	matches := noskipSummaryRE.FindAllStringSubmatch(StripANSI(s), -1)
	if len(matches) == 0 {
		return Counts{}, errors.New("missing noskip summary line (tests: N passed, M skipped)")
	}
	m := matches[len(matches)-1]
	passed, err := strconv.Atoi(m[1])
	if err != nil {
		return Counts{}, fmt.Errorf("parse noskip passed count: %w", err)
	}
	skipped, err := strconv.Atoi(m[2])
	if err != nil {
		return Counts{}, fmt.Errorf("parse noskip skipped count: %w", err)
	}
	return Counts{Passed: passed, Skipped: skipped}, nil
}

// ParseVitestSummary reads the last Vitest "Tests  N passed (total)" summary
// line, with or without skipped tests, and fails if the line is missing or
// unparseable.
func ParseVitestSummary(s string) (Counts, error) {
	matches := vitestSummaryRE.FindAllStringSubmatch(StripANSI(s), -1)
	if len(matches) == 0 {
		return Counts{}, errors.New("missing Vitest summary line (Tests  N passed (total))")
	}
	m := matches[len(matches)-1]
	total, err := strconv.Atoi(m[2])
	if err != nil {
		return Counts{}, fmt.Errorf("parse Vitest total count: %w", err)
	}
	var c Counts
	for _, part := range strings.Split(m[1], "|") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		tm := vitestTokenRE.FindStringSubmatch(token)
		if tm == nil {
			return Counts{}, fmt.Errorf("unrecognised Vitest summary token %q", token)
		}
		n, err := strconv.Atoi(tm[1])
		if err != nil {
			return Counts{}, fmt.Errorf("parse Vitest token %q: %w", token, err)
		}
		switch tm[2] {
		case "passed":
			c.Passed += n
		case "skipped":
			c.Skipped += n
		default:
			return Counts{}, fmt.Errorf("Vitest reported %d %s", n, tm[2])
		}
	}
	if c.Passed+c.Skipped != total {
		return Counts{}, fmt.Errorf("Vitest summary counts %d passed + %d skipped != total %d", c.Passed, c.Skipped, total)
	}
	return c, nil
}
