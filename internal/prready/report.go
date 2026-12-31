package prready

import (
	"fmt"
	"strings"
)

// E2ESkipReason is printed and put in the paste block when no changed path
// matches the e2e workflow's on.push.paths list.
const E2ESkipReason = "no changed path matches .github/workflows/e2e.yml paths"

// Line renders the paste block's random steps line.
func (w WalkSummary) Line() string {
	if w.Skipped {
		return fmt.Sprintf("- random steps: skipped — %s (0 passed, 0 skipped)", WalkSkipReason)
	}
	parts := make([]string, 0, len(w.Ranges))
	for _, r := range w.Ranges {
		parts = append(parts, fmt.Sprintf("%s %d-%d", r.Path, r.Start, r.End))
	}
	return fmt.Sprintf("- random steps: passed (%s)", strings.Join(parts, ", "))
}

// FormatBlock renders the short block to paste into the PR description. It is
// only called after every required check passed.
func FormatBlock(pr int, sha string, check, build, e2e Counts, e2eSkipped bool, walks WalkSummary) string {
	e2eLine := fmt.Sprintf("- make e2e: passed (%d passed, %d skipped)", e2e.Passed, e2e.Skipped)
	if e2eSkipped {
		e2eLine = fmt.Sprintf("- make e2e: skipped — %s (0 passed, 0 skipped)", E2ESkipReason)
	}
	return fmt.Sprintf("pr-ready: PR #%d at %s\n- make check: passed (%d passed, %d skipped)\n%s\n- make build: passed (%d passed, %d skipped)\n%s\n",
		pr, sha, check.Passed, check.Skipped, walks.Line(), build.Passed, build.Skipped, e2eLine)
}
