package github

import (
	"context"
	"errors"
	"fmt"

	gogithub "github.com/google/go-github/v93/github"
)

// CreateCheckRun creates a check run on owner/repo with this installation
// token.
func (c *InstallationClient) CreateCheckRun(ctx context.Context, owner, repo string, body gogithub.CreateCheckRunOptions) (*gogithub.CheckRun, error) {
	if c == nil || c.gh == nil {
		return nil, errors.New("github: nil installation client")
	}
	if owner == "" || repo == "" {
		return nil, errors.New("github: owner and repo are required")
	}
	run, _, err := c.gh.Checks.CreateCheckRun(ctx, owner, repo, body)
	if err != nil {
		return nil, fmt.Errorf("github: create check run %s/%s: %w", owner, repo, err)
	}
	if run == nil || run.GetID() <= 0 {
		return nil, errors.New("github: create check run response has no id")
	}
	return run, nil
}
