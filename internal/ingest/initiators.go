package ingest

import (
	"context"
	"fmt"
	"sort"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

func (s *Service) fetchInitiators(ctx context.Context, ic *gh.InstallationClient, owner, name string, pr gh.Pull) ([]int64, bool, error) {
	set := map[int64]bool{}
	if pr.UserID > 0 {
		set[pr.UserID] = true
	}
	truncated := false

	// Commits: fetch up to MaxCommits; more than the cap is recorded as
	// initiators_truncated.
	if pr.Commits > s.limits.MaxCommits || pr.Commits > 250 {
		truncated = true
	}
	collected := 0
	for page := 1; page <= 100; page++ {
		res, err := ic.ListPullCommits(ctx, owner, name, pr.Number, 100, page)
		s.observe(owner, res.Rate)
		if err != nil {
			if isRetryableAPIError(err) {
				return nil, false, err
			}
			return nil, false, fmt.Errorf("ingest: list pull commits: %w", err)
		}
		for _, c := range res.Commits {
			if collected >= s.limits.MaxCommits {
				truncated = true
				break
			}
			if c.AuthorID > 0 {
				set[c.AuthorID] = true
			}
			if c.CommitterID > 0 {
				set[c.CommitterID] = true
			}
			collected++
		}
		if collected >= s.limits.MaxCommits {
			if res.NextPage {
				truncated = true
			}
			break
		}
		if !res.NextPage {
			break
		}
	}

	// Reviews: the latest review per reviewer decides whether that reviewer is
	// an approver initiator.
	latest := map[string]gh.Review{}
	for page := 1; page <= 100; page++ {
		res, err := ic.ListReviews(ctx, owner, name, pr.Number, 100, page)
		s.observe(owner, res.Rate)
		if err != nil {
			if isRetryableAPIError(err) {
				return nil, false, err
			}
			return nil, false, fmt.Errorf("ingest: list pull reviews: %w", err)
		}
		for _, r := range res.Reviews {
			key := fmt.Sprintf("%d:%s", r.UserID, r.UserLogin)
			latest[key] = r
		}
		if !res.NextPage {
			break
		}
	}
	for _, r := range latest {
		if r.State == "APPROVED" && r.UserID > 0 {
			set[r.UserID] = true
		}
	}

	out := make([]int64, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	if out == nil {
		out = []int64{}
	}
	return out, truncated, nil
}
