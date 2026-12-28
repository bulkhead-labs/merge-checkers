package prready

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// E2EScope decides whether the browser tests are needed for a pull request
// checked out as GitHub's merge commit at repo. HEAD must be a merge commit
// with exactly two parents, the first the base tip and the second the PR head
// SHA; anything else is an error. workflowFile is the e2e workflow document to
// read the path list from (the base checkout's copy, so a PR cannot change its
// own verdict). It returns the changed paths that match the list; no matches
// means the browser tests can be skipped. Any doubt, including an empty diff,
// is an error.
func E2EScope(ctx context.Context, repo, head, workflowFile string) ([]PathMatch, error) {
	if strings.TrimSpace(repo) == "" {
		return nil, errors.New("empty PR checkout path")
	}
	head = strings.TrimSpace(head)
	if head == "" {
		return nil, errors.New("empty PR head SHA")
	}
	r := &runner{ctx: ctx, dir: repo, env: os.Environ(), stdout: io.Discard, stderr: io.Discard}

	out, errOut, code, err := r.git("rev-list", "--parents", "-n", "1", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("run git rev-list HEAD: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git rev-list HEAD failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	fields := strings.Fields(out)
	if len(fields) != 3 {
		return nil, fmt.Errorf("HEAD must be a merge commit with exactly two parents, got %d parent(s)", max(len(fields)-1, 0))
	}
	if !strings.EqualFold(fields[2], head) {
		return nil, fmt.Errorf("HEAD second parent %s is not the PR head %s", fields[2], head)
	}

	data, err := os.ReadFile(workflowFile)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", workflowFile, err)
	}
	patterns, err := ParsePathFilter(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", workflowFile, err)
	}

	files, err := r.changedFiles("HEAD^1")
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("empty diff between HEAD^1 and HEAD")
	}
	return MatchPaths(patterns, files), nil
}
