package ingest

import (
	"context"
	"fmt"
	"sort"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// initiatorPageLimit bounds each initiator list's pagination. Leaving a page
// unread marks the initiator list incomplete.
const initiatorPageLimit = 100

// fetchInitiators returns the PR's authors, pushers and approvers and whether
// every commit and review page was read in full. complete is false when the
// PR has more than MaxCommits or 250 commits, a commit page is left over, or
// commit or review pagination stops at initiatorPageLimit with more pages
// pending.
func (s *Service) fetchInitiators(ctx context.Context, ic *gh.InstallationClient, owner, name string, pr gh.Pull) ([]int64, bool, error) {
	set := map[int64]bool{}
	if pr.UserID > 0 {
		set[pr.UserID] = true
	}
	complete := true

	// Commits: fetch up to MaxCommits; more than the cap marks the list
	// incomplete.
	if pr.Commits > s.limits.MaxCommits || pr.Commits > 250 {
		complete = false
	}
	collected := 0
	for page := 1; page <= initiatorPageLimit; page++ {
		res, err := ic.ListPullCommits(ctx, owner, name, pr.Number, 100, page)
		s.observe(owner, res.Rate)
		if err != nil {
			if isRetryableAPIError(err) {
				return nil, false, err
			}
			return nil, false, fmt.Errorf("ingest: list pull commits: %w", err)
		}
		capped := false
		for _, c := range res.Commits {
			if collected >= s.limits.MaxCommits {
				complete = false
				capped = true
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
		if capped || collected >= s.limits.MaxCommits {
			if res.NextPage {
				complete = false
			}
			break
		}
		if !res.NextPage {
			break
		}
		if page == initiatorPageLimit {
			complete = false
		}
	}

	// Reviews: the latest review per reviewer decides whether that reviewer is
	// an approver initiator.
	latest := map[string]gh.Review{}
	for page := 1; page <= initiatorPageLimit; page++ {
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
		if page == initiatorPageLimit {
			complete = false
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
	return out, complete, nil
}
