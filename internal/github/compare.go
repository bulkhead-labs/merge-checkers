package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// CompareMeta is the merge-base metadata of a compare response.
type CompareMeta struct {
	BaseSHA          string
	BaseTreeSHA      string
	MergeBaseSHA     string
	MergeBaseTreeSHA string
	Rate             Rate
}

func (c *InstallationClient) CompareMeta(ctx context.Context, owner, repo, base, head string) (CompareMeta, error) {
	if owner == "" || repo == "" || base == "" || head == "" {
		return CompareMeta{}, errors.New("github: owner, repo, base and head are required")
	}
	path := fmt.Sprintf("repos/%s/%s/compare/%s...%s", queryEscape(owner), queryEscape(repo), queryEscape(base), queryEscape(head))
	q := map[string]string{"per_page": "1"}
	resp, err := c.request(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return CompareMeta{Rate: respRate(resp)}, err
	}
	var raw struct {
		BaseCommit struct {
			SHA    string `json:"sha"`
			Commit struct {
				Tree struct {
					SHA string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"base_commit"`
		MergeBaseCommit struct {
			SHA    string `json:"sha"`
			Commit struct {
				Tree struct {
					SHA string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"merge_base_commit"`
	}
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return CompareMeta{Rate: resp.Rate}, fmt.Errorf("github: decode compare: %w", err)
	}
	if raw.MergeBaseCommit.SHA == "" {
		return CompareMeta{Rate: resp.Rate}, errors.New("github: compare response has no merge base")
	}
	return CompareMeta{
		BaseSHA:          raw.BaseCommit.SHA,
		BaseTreeSHA:      raw.BaseCommit.Commit.Tree.SHA,
		MergeBaseSHA:     raw.MergeBaseCommit.SHA,
		MergeBaseTreeSHA: raw.MergeBaseCommit.Commit.Tree.SHA,
		Rate:             resp.Rate,
	}, nil
}

// DiffResult is the raw unified diff for a compare.
type DiffResult struct {
	Data []byte
	Rate Rate
}

func (c *InstallationClient) CompareDiff(ctx context.Context, owner, repo, base, head string) (DiffResult, error) {
	if owner == "" || repo == "" || base == "" || head == "" {
		return DiffResult{}, errors.New("github: owner, repo, base and head are required")
	}
	path := fmt.Sprintf("repos/%s/%s/compare/%s...%s", queryEscape(owner), queryEscape(repo), queryEscape(base), queryEscape(head))
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "application/vnd.github.diff")
	if err != nil {
		return DiffResult{Rate: respRate(resp)}, err
	}
	return DiffResult{Data: resp.Body, Rate: resp.Rate}, nil
}
