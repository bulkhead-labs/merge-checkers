package github

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// CommitInfo is the subset of a commit response ingest uses.
type CommitInfo struct {
	SHA      string
	TreeSHA  string
	AuthorID int64
	Rate     Rate
}

type rawCommitInfo struct {
	SHA    string `json:"sha"`
	Commit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	} `json:"commit"`
	Author    *rawUser `json:"author"`
	Committer *rawUser `json:"committer"`
}

func (c *InstallationClient) GetCommit(ctx context.Context, owner, repo, ref string) (CommitInfo, error) {
	if owner == "" || repo == "" || ref == "" {
		return CommitInfo{}, errors.New("github: owner, repo and ref are required")
	}
	path := fmt.Sprintf("repos/%s/%s/commits/%s", queryEscape(owner), queryEscape(repo), queryEscape(ref))
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return CommitInfo{Rate: respRate(resp)}, err
	}
	var raw rawCommitInfo
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return CommitInfo{Rate: resp.Rate}, fmt.Errorf("github: decode commit: %w", err)
	}
	info := CommitInfo{SHA: raw.SHA, TreeSHA: raw.Commit.Tree.SHA, Rate: resp.Rate}
	if raw.Author != nil {
		info.AuthorID = raw.Author.ID
	}
	return info, nil
}

// TreeEntry is one entry of a git tree.
type TreeEntry struct {
	Path string
	Mode string
	Type string
	SHA  string
	Size int
}

// TreeResult is one git tree response.
type TreeResult struct {
	SHA       string
	Entries   []TreeEntry
	Truncated bool
	Rate      Rate
}

type rawTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int    `json:"size"`
}

func (c *InstallationClient) GetTree(ctx context.Context, owner, repo, sha string, recursive bool) (TreeResult, error) {
	if owner == "" || repo == "" || sha == "" {
		return TreeResult{}, errors.New("github: owner, repo and tree sha are required")
	}
	path := fmt.Sprintf("repos/%s/%s/git/trees/%s", queryEscape(owner), queryEscape(repo), queryEscape(sha))
	var q map[string]string
	if recursive {
		q = map[string]string{"recursive": "1"}
	}
	resp, err := c.request(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return TreeResult{Rate: respRate(resp)}, err
	}
	var raw struct {
		SHA       string         `json:"sha"`
		Tree      []rawTreeEntry `json:"tree"`
		Truncated bool           `json:"truncated"`
	}
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return TreeResult{Rate: resp.Rate}, fmt.Errorf("github: decode tree: %w", err)
	}
	out := make([]TreeEntry, 0, len(raw.Tree))
	for _, e := range raw.Tree {
		out = append(out, TreeEntry{Path: e.Path, Mode: e.Mode, Type: e.Type, SHA: e.SHA, Size: e.Size})
	}
	return TreeResult{SHA: raw.SHA, Entries: out, Truncated: raw.Truncated, Rate: resp.Rate}, nil
}

// BlobResult is a decoded git blob.
type BlobResult struct {
	SHA  string
	Size int
	Data []byte
	Rate Rate
}

func (c *InstallationClient) GetBlob(ctx context.Context, owner, repo, sha string) (BlobResult, error) {
	if owner == "" || repo == "" || sha == "" {
		return BlobResult{}, errors.New("github: owner, repo and blob sha are required")
	}
	path := fmt.Sprintf("repos/%s/%s/git/blobs/%s", queryEscape(owner), queryEscape(repo), queryEscape(sha))
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return BlobResult{Rate: respRate(resp)}, err
	}
	var raw struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return BlobResult{Rate: resp.Rate}, fmt.Errorf("github: decode blob: %w", err)
	}
	if raw.Encoding != "base64" {
		return BlobResult{Rate: resp.Rate}, fmt.Errorf("github: unsupported blob encoding %q", raw.Encoding)
	}
	data, err := base64.StdEncoding.DecodeString(raw.Content)
	if err != nil {
		return BlobResult{Rate: resp.Rate}, fmt.Errorf("github: decode blob content: %w", err)
	}
	return BlobResult{SHA: raw.SHA, Size: len(data), Data: data, Rate: resp.Rate}, nil
}
