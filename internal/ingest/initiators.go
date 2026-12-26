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

// fetchInitiators returns the PR's authors, pushers and anyone who ever
// submitted an APPROVED review, and whether every commit and review page was
// read in full. complete is false when the PR has more than MaxCommits or 250
// commits, a commit page is left over, or commit or review pagination stops at
// initiatorPageLimit with more pages pending.
func (b *Builder) fetchInitiators(ctx context.Context, ic *gh.InstallationClient, owner, name string, pr gh.Pull) ([]int64, bool, error) {
	set := map[int64]bool{}
	if pr.UserID > 0 {
		set[pr.UserID] = true
	}
	complete := true

	// Commits: fetch up to MaxCommits; more than the cap marks the list
	// incomplete.
	if pr.Commits > b.Limits.MaxCommits || pr.Commits > 250 {
		complete = false
	}
	collected := 0
	for page := 1; page <= initiatorPageLimit; page++ {
		res, err := ic.ListPullCommits(ctx, owner, name, pr.Number, 100, page)
		b.observe(owner, res.Rate)
		if err != nil {
			if isRetryableAPIError(err) {
				return nil, false, err
			}
			return nil, false, fmt.Errorf("ingest: list pull commits: %w", err)
		}
		capped := false
		for _, c := range res.Commits {
			if collected >= b.Limits.MaxCommits {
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
		if capped || collected >= b.Limits.MaxCommits {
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

	// Reviews: anyone who ever submitted an APPROVED review is an approver
	// initiator. A later COMMENTED or CHANGES_REQUESTED review does not erase
	// an earlier approval. GitHub reports a dismissed review only as
	// DISMISSED without its prior state, so count DISMISSED conservatively
	// (it may have been an approval); extra initiators only exclude more
	// people from releasing, never fewer.
	for page := 1; page <= initiatorPageLimit; page++ {
		res, err := ic.ListReviews(ctx, owner, name, pr.Number, 100, page)
		b.observe(owner, res.Rate)
		if err != nil {
			if isRetryableAPIError(err) {
				return nil, false, err
			}
			return nil, false, fmt.Errorf("ingest: list pull reviews: %w", err)
		}
		for _, r := range res.Reviews {
			if r.UserID > 0 && (r.State == "APPROVED" || r.State == "DISMISSED") {
				set[r.UserID] = true
			}
		}
		if !res.NextPage {
			break
		}
		if page == initiatorPageLimit {
			complete = false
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
