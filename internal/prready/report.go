package prready

import "fmt"

// E2ESkipReason is printed and put in the paste block when no changed path
// matches the e2e workflow's on.pull_request.paths list.
const E2ESkipReason = "no changed path matches .github/workflows/e2e.yml paths"

// FormatBlock renders the short block to paste into the PR description. It is
// only called after every required check passed.
func FormatBlock(pr int, sha string, check, build, e2e Counts, e2eSkipped bool) string {
	e2eLine := fmt.Sprintf("- make e2e: passed (%d passed, %d skipped)", e2e.Passed, e2e.Skipped)
	if e2eSkipped {
		e2eLine = fmt.Sprintf("- make e2e: skipped — %s (0 passed, 0 skipped)", E2ESkipReason)
	}
	return fmt.Sprintf("pr-ready: PR #%d at %s\n- make check: passed (%d passed, %d skipped)\n- make build: passed (%d passed, %d skipped)\n%s\n",
		pr, sha, check.Passed, check.Skipped, build.Passed, build.Skipped, e2eLine)
}
