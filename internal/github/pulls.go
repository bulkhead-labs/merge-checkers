package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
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
	ID    int64
	Owner string
	Name  string
}

// Pull is the subset of a GitHub pull request ingest and backtest need.
type Pull struct {
	Number         int64
	State          string
	Title          string
	Body           string
	UserID         int64
	UserLogin      string
	Head           Ref
	Base           Ref
	BaseRepo       RepoRef
	HeadRepo       RepoRef
	ChangedFiles   int
	Commits        int
	Draft          bool
	Merged         bool
	MergedAt       *time.Time
	MergeCommitSHA string
	CreatedAt      time.Time
	UpdatedAt      time.Time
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
	ID    int64   `json:"id"`
	Name  string  `json:"name"`
	Owner rawUser `json:"owner"`
}

type rawRef struct {
	Ref  string  `json:"ref"`
	SHA  string  `json:"sha"`
	Repo rawRepo `json:"repo"`
}

type rawPull struct {
	Number         int64   `json:"number"`
	State          string  `json:"state"`
	Title          string  `json:"title"`
	Body           *string `json:"body"`
	User           rawUser `json:"user"`
	Head           rawRef  `json:"head"`
	Base           rawRef  `json:"base"`
	ChangedFiles   int     `json:"changed_files"`
	Commits        int     `json:"commits"`
	Draft          bool    `json:"draft"`
	Merged         bool    `json:"merged"`
	MergedAt       *string `json:"merged_at"`
	MergeCommitSHA *string `json:"merge_commit_sha"`
	CreatedAt      string  `json:"created_at"`
	UpdatedAt      string  `json:"updated_at"`
}

func parsePullTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

func pullFromRaw(raw rawPull) Pull {
	body := ""
	if raw.Body != nil {
		body = *raw.Body
	}
	var mergedAt *time.Time
	if raw.MergedAt != nil && *raw.MergedAt != "" {
		if t, err := time.Parse(time.RFC3339, *raw.MergedAt); err == nil {
			mergedAt = &t
		}
	}
	mergeCommit := ""
	if raw.MergeCommitSHA != nil {
		mergeCommit = *raw.MergeCommitSHA
	}
	return Pull{
		Number:         raw.Number,
		State:          raw.State,
		Title:          raw.Title,
		Body:           body,
		UserID:         raw.User.ID,
		UserLogin:      raw.User.Login,
		Head:           Ref{SHA: raw.Head.SHA, Ref: raw.Head.Ref},
		Base:           Ref{SHA: raw.Base.SHA, Ref: raw.Base.Ref},
		BaseRepo:       RepoRef{ID: raw.Base.Repo.ID, Owner: raw.Base.Repo.Owner.Login, Name: raw.Base.Repo.Name},
		HeadRepo:       RepoRef{ID: raw.Head.Repo.ID, Owner: raw.Head.Repo.Owner.Login, Name: raw.Head.Repo.Name},
		ChangedFiles:   raw.ChangedFiles,
		Commits:        raw.Commits,
		Draft:          raw.Draft,
		Merged:         raw.Merged || mergedAt != nil,
		MergedAt:       mergedAt,
		MergeCommitSHA: mergeCommit,
		CreatedAt:      parsePullTime(raw.CreatedAt),
		UpdatedAt:      parsePullTime(raw.UpdatedAt),
	}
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
	return PullResult{Pull: pullFromRaw(raw), Rate: resp.Rate}, nil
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
			all = append(all, pullFromRaw(rp))
		}
		if !hasNextLink(resp.Header.Get("Link")) {
			break
		}
	}
	return OpenPullsResult{Pulls: all, ETag: firstETag, Rate: lastRate}, nil
}

// MergedPulls limits and pagination bounds for ListMergedPulls.
const (
	// MaxMergedPulls is the largest ListMergedPulls limit accepted.
	MaxMergedPulls = 500
	// MergedPullsMaxPages bounds how many closed-PR pages a listing scans.
	MergedPullsMaxPages = 10
	mergedPullsPerPage  = 100
)

// MergedPullsResult is a bounded list of merged PRs into one base branch.
// Partial is true when the scan could not prove the list complete: the page
// bound stopped it with a next page remaining, or a PR number repeated while
// paging (the list shifted between page reads), so an entry may have been
// missed.
type MergedPullsResult struct {
	Pulls   []Pull
	Partial bool
	Rate    Rate
}

func decodeListedPull(data []byte) (Pull, error) {
	var raw rawPull
	if err := json.Unmarshal(data, &raw); err != nil {
		return Pull{}, fmt.Errorf("github: decode pull: %w", err)
	}
	if raw.Number <= 0 {
		return Pull{}, errors.New("github: listed pull has no number")
	}
	updated := parsePullTime(raw.UpdatedAt)
	if raw.UpdatedAt == "" || updated.IsZero() {
		return Pull{}, fmt.Errorf("github: listed pull #%d has invalid updated_at", raw.Number)
	}
	p := pullFromRaw(raw)
	p.UpdatedAt = updated
	// The list response has no merged field, so any non-null merged_at is a
	// merged claim: an empty or malformed value must fail closed instead of
	// silently turning the PR into an unmerged row.
	p.Merged = false
	p.MergedAt = nil
	if raw.MergedAt != nil {
		if *raw.MergedAt == "" {
			return Pull{}, fmt.Errorf("github: merged pull #%d has invalid merged_at", p.Number)
		}
		mergedAt := parsePullTime(*raw.MergedAt)
		if mergedAt.IsZero() {
			return Pull{}, fmt.Errorf("github: merged pull #%d has invalid merged_at", p.Number)
		}
		p.Merged = true
		p.MergedAt = &mergedAt
	} else if raw.Merged {
		return Pull{}, fmt.Errorf("github: merged pull #%d has no merged_at", p.Number)
	}
	if p.Merged {
		if p.Base.Ref == "" || p.Base.SHA == "" || p.Head.SHA == "" {
			return Pull{}, fmt.Errorf("github: merged pull #%d is missing base ref, base sha or head sha", p.Number)
		}
	}
	return p, nil
}

func sortMergedPulls(pulls []Pull) {
	sort.Slice(pulls, func(i, j int) bool {
		mi, mj := pulls[i].MergedAt, pulls[j].MergedAt
		if (mi == nil) != (mj == nil) {
			return mi != nil
		}
		if mi != nil && !mi.Equal(*mj) {
			return mi.After(*mj)
		}
		return pulls[i].Number > pulls[j].Number
	})
}

// ListMergedPulls reads up to limit most recently merged pull requests into
// defaultBranch, newest merge first. It scans closed PRs sorted by updated_at
// descending, follows same-base Link rel=next pages only (no redirects), and
// stops once no later page can contain a newer merge or after
// MergedPullsMaxPages pages (Partial is then true when more pages remain).
// Callers clear the installation token with Clear when done.
func (c *InstallationClient) ListMergedPulls(ctx context.Context, owner, repo, defaultBranch string, limit int) (MergedPullsResult, error) {
	if owner == "" || repo == "" || defaultBranch == "" {
		return MergedPullsResult{}, errors.New("github: owner, repo and default branch are required")
	}
	if limit <= 0 || limit > MaxMergedPulls {
		return MergedPullsResult{}, fmt.Errorf("github: limit must be between 1 and %d", MaxMergedPulls)
	}
	if c == nil || c.client == nil || len(c.token) == 0 {
		return MergedPullsResult{}, errors.New("github: nil installation client")
	}
	base, err := url.Parse(c.client.baseURL)
	if err != nil {
		return MergedPullsResult{}, errors.New("github: bad base URL")
	}
	path := fmt.Sprintf("repos/%s/%s/pulls", queryEscape(owner), queryEscape(repo))
	current := fmt.Sprintf("%s%s?direction=desc&per_page=%d&sort=updated&state=closed", c.client.baseURL, path, mergedPullsPerPage)
	visited := map[string]bool{}
	seen := map[int64]bool{}
	candidatesByNumber := map[int64]Pull{}
	var lastRate Rate
	partial := false
	for page := 0; page < MergedPullsMaxPages; page++ {
		if visited[current] {
			return MergedPullsResult{Rate: lastRate}, errors.New("github: pagination loop detected")
		}
		visited[current] = true
		resp, err := c.client.doRawURL(ctx, c.token, http.MethodGet, current, nil, "")
		if err != nil {
			return MergedPullsResult{Rate: respRate(resp)}, err
		}
		lastRate = resp.Rate
		var raws []json.RawMessage
		if err := json.Unmarshal(resp.Body, &raws); err != nil {
			return MergedPullsResult{Rate: lastRate}, fmt.Errorf("github: decode pulls: %w", err)
		}
		var oldestUpdated time.Time
		saw := false
		for _, raw := range raws {
			p, err := decodeListedPull(raw)
			if err != nil {
				return MergedPullsResult{Rate: lastRate}, err
			}
			if !saw || p.UpdatedAt.Before(oldestUpdated) {
				oldestUpdated = p.UpdatedAt
				saw = true
			}
			if seen[p.Number] {
				// Offset pagination shifted between page reads; keep one row
				// per PR and tell the caller the scan may have missed one.
				partial = true
				continue
			}
			seen[p.Number] = true
			if p.Merged && p.Base.Ref == defaultBranch {
				candidatesByNumber[p.Number] = p
			}
		}
		candidates := uniqueMergedPulls(candidatesByNumber)
		if len(candidates) >= limit && saw {
			cutoff := candidates[limit-1].MergedAt
			if cutoff != nil && oldestUpdated.Before(*cutoff) {
				break
			}
		}
		next, ok := nextLinkURL(resp.Header.Get("Link"))
		if !ok {
			break
		}
		resolved, err := resolveNextOnBase(base, current, next)
		if err != nil {
			return MergedPullsResult{Rate: lastRate}, err
		}
		if page == MergedPullsMaxPages-1 {
			partial = true
			break
		}
		current = resolved
	}
	candidates := uniqueMergedPulls(candidatesByNumber)
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}
	if candidates == nil {
		candidates = []Pull{}
	}
	return MergedPullsResult{Pulls: candidates, Partial: partial, Rate: lastRate}, nil
}

func uniqueMergedPulls(byNumber map[int64]Pull) []Pull {
	if len(byNumber) == 0 {
		return nil
	}
	out := make([]Pull, 0, len(byNumber))
	for _, p := range byNumber {
		out = append(out, p)
	}
	sortMergedPulls(out)
	return out
}

func respRate(resp *rawResponse) Rate {
	if resp == nil {
		return Rate{}
	}
	return resp.Rate
}
