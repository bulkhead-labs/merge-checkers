package ingest

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

// basePathFor returns the base-side path of an entry, or "" when the entry has
// no base side (added).
func basePathFor(e facts.SnapshotEntry) string {
	switch e.Status {
	case "added":
		return ""
	case "renamed", "copied":
		if e.PreviousPath != "" {
			return e.PreviousPath
		}
		return e.Path
	default:
		return e.Path
	}
}

type baseSpec struct {
	Path string
}

func expectedBasePaths(entries []facts.SnapshotEntry) []baseSpec {
	seen := map[string]bool{}
	var out []baseSpec
	for _, e := range entries {
		p := basePathFor(e)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, baseSpec{Path: p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (s *Service) listFiles(ctx context.Context, ic *gh.InstallationClient, owner, name string, pr int64, changed int) (entries []facts.SnapshotEntry, complete bool, reasons []string, err error) {
	complete = true
	truncated := false
	page := 1
	for page <= 10000 {
		var pageRes gh.PullFilesPage
		var listErr error
		for _, perPage := range []int{100, 10, 1} {
			pageRes, listErr = ic.ListPullFiles(ctx, owner, name, pr, perPage, page)
			s.observe(owner, pageRes.Rate)
			if listErr == nil {
				break
			}
			if !errors.Is(listErr, gh.ErrResponseTooLarge) {
				return nil, false, nil, fmt.Errorf("ingest: list pull files page %d: %w", page, listErr)
			}
		}
		if listErr != nil {
			if errors.Is(listErr, gh.ErrResponseTooLarge) {
				truncated = true
				break
			}
			return nil, false, nil, fmt.Errorf("ingest: list pull files page %d: %w", page, listErr)
		}
		for _, f := range pageRes.Files {
			entries = append(entries, facts.SnapshotEntry{
				Status:       f.Status,
				Path:         f.Filename,
				PreviousPath: f.PreviousFilename,
			})
		}
		if !pageRes.NextPage {
			break
		}
		page++
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		if entries[i].PreviousPath != entries[j].PreviousPath {
			return entries[i].PreviousPath < entries[j].PreviousPath
		}
		return entries[i].Status < entries[j].Status
	})
	invalidPath := false
	for _, e := range entries {
		if strings.ContainsRune(e.Path, '\uFFFD') || strings.ContainsRune(e.PreviousPath, '\uFFFD') {
			invalidPath = true
		}
	}
	if truncated {
		complete = false
		reasons = append(reasons, facts.ReasonFilesTruncated)
	}
	if len(entries) != changed || changed > s.limits.MaxFiles {
		complete = false
		reasons = append(reasons, facts.ReasonFilesTruncated)
	}
	if invalidPath {
		complete = false
		reasons = append(reasons, facts.ReasonInvalidPath)
	}
	if entries == nil {
		entries = []facts.SnapshotEntry{}
	}
	return entries, complete, reasons, nil
}
