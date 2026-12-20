package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// Ref is one side of a PR or commit reference.
type Ref struct {
	SHA string
	Ref string
}

// RepoRef is the repository identity returned inside a PR response.
type RepoRef struct {
	Owner string
	Name  string
}

// Pull is the subset of a GitHub pull request ingest needs.
type Pull struct {
	Number       int64
	State        string
	Title        string
	Body         string
	UserID       int64
	UserLogin    string
	Head         Ref
	Base         Ref
	BaseRepo     RepoRef
	HeadRepo     RepoRef
	ChangedFiles int
	Commits      int
}

// PullResult is GetPull's result with the parsed rate state.
type PullResult struct {
	Pull Pull
	Rate Rate
}

type rawUser struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
}

type rawRepo struct {
	Name  string  `json:"name"`
	Owner rawUser `json:"owner"`
}

type rawRef struct {
	Ref  string  `json:"ref"`
	SHA  string  `json:"sha"`
	Repo rawRepo `json:"repo"`
}

type rawPull struct {
	Number       int64   `json:"number"`
	State        string  `json:"state"`
	Title        string  `json:"title"`
	Body         *string `json:"body"`
	User         rawUser `json:"user"`
	Head         rawRef  `json:"head"`
	Base         rawRef  `json:"base"`
	ChangedFiles int     `json:"changed_files"`
	Commits      int     `json:"commits"`
}

func (c *InstallationClient) GetPull(ctx context.Context, owner, repo string, number int64) (PullResult, error) {
	if owner == "" || repo == "" || number <= 0 {
		return PullResult{}, errors.New("github: owner, repo and pull number are required")
	}
	path := fmt.Sprintf("repos/%s/%s/pulls/%d", queryEscape(owner), queryEscape(repo), number)
	resp, err := c.request(ctx, http.MethodGet, path, nil, nil, "")
	if err != nil {
		return PullResult{Rate: respRate(resp)}, err
	}
	var raw rawPull
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return PullResult{Rate: resp.Rate}, fmt.Errorf("github: decode pull: %w", err)
	}
	body := ""
	if raw.Body != nil {
		body = *raw.Body
	}
	p := Pull{
		Number:       raw.Number,
		State:        raw.State,
		Title:        raw.Title,
		Body:         body,
		UserID:       raw.User.ID,
		UserLogin:    raw.User.Login,
		Head:         Ref{SHA: raw.Head.SHA, Ref: raw.Head.Ref},
		Base:         Ref{SHA: raw.Base.SHA, Ref: raw.Base.Ref},
		BaseRepo:     RepoRef{Owner: raw.Base.Repo.Owner.Login, Name: raw.Base.Repo.Name},
		HeadRepo:     RepoRef{Owner: raw.Head.Repo.Owner.Login, Name: raw.Head.Repo.Name},
		ChangedFiles: raw.ChangedFiles,
		Commits:      raw.Commits,
	}
	return PullResult{Pull: p, Rate: resp.Rate}, nil
}

// PullFile is one entry of the PR files list, with paths exactly as decoded.
type PullFile struct {
	Filename         string
	PreviousFilename string
	Status           string
	SHA              string
	Changes          int
}

// PullFilesPage is one page of the PR files list.
type PullFilesPage struct {
	Files    []PullFile
	NextPage bool
	Rate     Rate
}

type rawPullFile struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
	Status           string `json:"status"`
	SHA              string `json:"sha"`
	Changes          int    `json:"changes"`
}

func (c *InstallationClient) ListPullFiles(ctx context.Context, owner, repo string, number int64, perPage, page int) (PullFilesPage, error) {
	if owner == "" || repo == "" || number <= 0 {
		return PullFilesPage{}, errors.New("github: owner, repo and pull number are required")
	}
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	if page <= 0 {
		page = 1
	}
	path := fmt.Sprintf("repos/%s/%s/pulls/%d/files", queryEscape(owner), queryEscape(repo), number)
	q := map[string]string{"per_page": strconv.Itoa(perPage), "page": strconv.Itoa(page)}
	resp, err := c.request(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return PullFilesPage{Rate: respRate(resp)}, err
	}
	var raw []rawPullFile
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return PullFilesPage{Rate: resp.Rate}, fmt.Errorf("github: decode pull files: %w", err)
	}
	out := make([]PullFile, 0, len(raw))
	for _, f := range raw {
		out = append(out, PullFile{
			Filename:         f.Filename,
			PreviousFilename: f.PreviousFilename,
			Status:           f.Status,
			SHA:              f.SHA,
			Changes:          f.Changes,
		})
	}
	return PullFilesPage{Files: out, NextPage: hasNextLink(resp.Header.Get("Link")), Rate: resp.Rate}, nil
}

// Commit is one commit with linked GitHub users when present.
type Commit struct {
	SHA         string
	AuthorID    int64
	CommitterID int64
}

// PullCommitsPage is one page of a PR's commits.
type PullCommitsPage struct {
	Commits  []Commit
	NextPage bool
	Rate     Rate
}

type rawCommit struct {
	SHA    string   `json:"sha"`
	Author *rawUser `json:"author"`
	Comm   *rawUser `json:"committer"`
}

func (c *InstallationClient) ListPullCommits(ctx context.Context, owner, repo string, number int64, perPage, page int) (PullCommitsPage, error) {
	if owner == "" || repo == "" || number <= 0 {
		return PullCommitsPage{}, errors.New("github: owner, repo and pull number are required")
	}
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	if page <= 0 {
		page = 1
	}
	path := fmt.Sprintf("repos/%s/%s/pulls/%d/commits", queryEscape(owner), queryEscape(repo), number)
	q := map[string]string{"per_page": strconv.Itoa(perPage), "page": strconv.Itoa(page)}
	resp, err := c.request(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return PullCommitsPage{Rate: respRate(resp)}, err
	}
	var raw []rawCommit
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return PullCommitsPage{Rate: resp.Rate}, fmt.Errorf("github: decode pull commits: %w", err)
	}
	out := make([]Commit, 0, len(raw))
	for _, rc := range raw {
		cm := Commit{SHA: rc.SHA}
		if rc.Author != nil {
			cm.AuthorID = rc.Author.ID
		}
		if rc.Comm != nil {
			cm.CommitterID = rc.Comm.ID
		}
		out = append(out, cm)
	}
	return PullCommitsPage{Commits: out, NextPage: hasNextLink(resp.Header.Get("Link")), Rate: resp.Rate}, nil
}

// Review is one PR review.
type Review struct {
	ID          int64
	UserID      int64
	UserLogin   string
	State       string
	CommitID    string
	Body        string
	SubmittedAt time.Time
}

// ReviewsPage is one page of PR reviews.
type ReviewsPage struct {
	Reviews  []Review
	NextPage bool
	Rate     Rate
}

type rawReview struct {
	ID          int64   `json:"id"`
	User        rawUser `json:"user"`
	State       string  `json:"state"`
	CommitID    *string `json:"commit_id"`
	Body        string  `json:"body"`
	SubmittedAt string  `json:"submitted_at"`
}

func (c *InstallationClient) ListReviews(ctx context.Context, owner, repo string, number int64, perPage, page int) (ReviewsPage, error) {
	if owner == "" || repo == "" || number <= 0 {
		return ReviewsPage{}, errors.New("github: owner, repo and pull number are required")
	}
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	if page <= 0 {
		page = 1
	}
	path := fmt.Sprintf("repos/%s/%s/pulls/%d/reviews", queryEscape(owner), queryEscape(repo), number)
	q := map[string]string{"per_page": strconv.Itoa(perPage), "page": strconv.Itoa(page)}
	resp, err := c.request(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return ReviewsPage{Rate: respRate(resp)}, err
	}
	var raw []rawReview
	if err := json.Unmarshal(resp.Body, &raw); err != nil {
		return ReviewsPage{Rate: resp.Rate}, fmt.Errorf("github: decode reviews: %w", err)
	}
	out := make([]Review, 0, len(raw))
	for _, rr := range raw {
		rev := Review{
			ID:        rr.ID,
			UserID:    rr.User.ID,
			UserLogin: rr.User.Login,
			State:     rr.State,
			Body:      rr.Body,
		}
		if rr.CommitID != nil {
			rev.CommitID = *rr.CommitID
		}
		if rr.SubmittedAt != "" {
			if t, err := time.Parse(time.RFC3339, rr.SubmittedAt); err == nil {
				rev.SubmittedAt = t
			}
		}
		out = append(out, rev)
	}
	return ReviewsPage{Reviews: out, NextPage: hasNextLink(resp.Header.Get("Link")), Rate: resp.Rate}, nil
}

// OpenPullsResult is the list of open PRs with conditional-request state.
type OpenPullsResult struct {
	Pulls       []Pull
	ETag        string
	NotModified bool
	Rate        Rate
}

func (c *InstallationClient) ListOpenPulls(ctx context.Context, owner, repo, etag string) (OpenPullsResult, error) {
	if owner == "" || repo == "" {
		return OpenPullsResult{}, errors.New("github: owner and repo are required")
	}
	path := fmt.Sprintf("repos/%s/%s/pulls", queryEscape(owner), queryEscape(repo))
	var all []Pull
	var firstETag string
	var lastRate Rate
	for page := 1; page <= 100; page++ {
		q := map[string]string{"state": "open", "per_page": "100", "page": strconv.Itoa(page)}
		headers := map[string]string{}
		if page == 1 && etag != "" {
			headers["If-None-Match"] = etag
		}
		resp, err := c.request(ctx, http.MethodGet, path, q, headers, "")
		if errors.Is(err, ErrNotModified) {
			if page == 1 {
				tag := etag
				if resp != nil {
					if t := resp.Header.Get("ETag"); t != "" {
						tag = t
					}
				}
				return OpenPullsResult{ETag: tag, NotModified: true, Rate: respRate(resp)}, nil
			}
			break
		}
		if err != nil {
			return OpenPullsResult{ETag: firstETag, Rate: respRate(resp)}, err
		}
		if page == 1 {
			firstETag = resp.Header.Get("ETag")
		}
		lastRate = resp.Rate
		var raw []rawPull
		if err := json.Unmarshal(resp.Body, &raw); err != nil {
			return OpenPullsResult{ETag: firstETag, Rate: lastRate}, fmt.Errorf("github: decode open pulls: %w", err)
		}
		for _, rp := range raw {
			body := ""
			if rp.Body != nil {
				body = *rp.Body
			}
			all = append(all, Pull{
				Number:       rp.Number,
				State:        rp.State,
				Title:        rp.Title,
				Body:         body,
				UserID:       rp.User.ID,
				UserLogin:    rp.User.Login,
				Head:         Ref{SHA: rp.Head.SHA, Ref: rp.Head.Ref},
				Base:         Ref{SHA: rp.Base.SHA, Ref: rp.Base.Ref},
				BaseRepo:     RepoRef{Owner: rp.Base.Repo.Owner.Login, Name: rp.Base.Repo.Name},
				HeadRepo:     RepoRef{Owner: rp.Head.Repo.Owner.Login, Name: rp.Head.Repo.Name},
				ChangedFiles: rp.ChangedFiles,
				Commits:      rp.Commits,
			})
		}
		if !hasNextLink(resp.Header.Get("Link")) {
			break
		}
	}
	return OpenPullsResult{Pulls: all, ETag: firstETag, Rate: lastRate}, nil
}

func respRate(resp *rawResponse) Rate {
	if resp == nil {
		return Rate{}
	}
	return resp.Rate
}
