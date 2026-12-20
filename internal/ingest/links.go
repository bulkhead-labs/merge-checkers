package ingest

import (
	"context"
	"errors"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

var errTreeTruncated = errors.New("ingest: tree truncated")

type treeFetcher struct {
	svc       *Service
	ic        *gh.InstallationClient
	owner     string
	name      string
	cache     map[string][]gh.TreeEntry
	truncated map[string]bool
}

func newTreeFetcher(svc *Service, ic *gh.InstallationClient, owner, name string) *treeFetcher {
	return &treeFetcher{
		svc:       svc,
		ic:        ic,
		owner:     owner,
		name:      name,
		cache:     map[string][]gh.TreeEntry{},
		truncated: map[string]bool{},
	}
}

func (f *treeFetcher) get(ctx context.Context, sha string, recursive bool) ([]gh.TreeEntry, error) {
	key := sha + "|" + strconv.FormatBool(recursive)
	if entries, ok := f.cache[key]; ok {
		return entries, nil
	}
	if f.truncated[key] {
		return nil, errTreeTruncated
	}
	res, err := f.ic.GetTree(ctx, f.owner, f.name, sha, recursive)
	f.svc.observe(f.owner, res.Rate)
	if err != nil {
		if errors.Is(err, gh.ErrResponseTooLarge) {
			f.truncated[key] = true
			return nil, errTreeTruncated
		}
		if isRetryableAPIError(err) {
			return nil, err
		}
		f.truncated[key] = true
		return nil, errTreeTruncated
	}
	if res.Truncated {
		f.truncated[key] = true
		return nil, errTreeTruncated
	}
	f.cache[key] = res.Entries
	return res.Entries, nil
}

// lookup walks exact raw path components from rootTree.
func (f *treeFetcher) lookup(ctx context.Context, rootTree, repoPath string) (gh.TreeEntry, bool, bool, error) {
	if repoPath == "" {
		return gh.TreeEntry{Type: "tree", SHA: rootTree}, true, false, nil
	}
	segs := strings.Split(repoPath, "/")
	cur := rootTree
	for i, seg := range segs {
		if seg == "" {
			return gh.TreeEntry{}, false, false, nil
		}
		entries, err := f.get(ctx, cur, false)
		if errors.Is(err, errTreeTruncated) {
			return gh.TreeEntry{}, false, true, nil
		}
		if err != nil {
			return gh.TreeEntry{}, false, false, err
		}
		found := false
		var hit gh.TreeEntry
		for _, e := range entries {
			if e.Path == seg {
				hit = e
				found = true
				break
			}
		}
		if !found {
			return gh.TreeEntry{}, false, false, nil
		}
		if i == len(segs)-1 {
			return hit, true, false, nil
		}
		if hit.Type != "tree" {
			return gh.TreeEntry{}, false, false, nil
		}
		cur = hit.SHA
	}
	return gh.TreeEntry{}, false, false, nil
}

type linkBudget struct {
	count int
	max   int
}

type linkWalker struct {
	svc      *Service
	ic       *gh.InstallationClient
	owner    string
	name     string
	fetcher  *treeFetcher
	rootTree string
	side     string
	budget   *linkBudget
	maxHops  int
	links    []facts.SnapshotLink
	trunc    bool
	loop     bool
}

func joinRepoPath(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "/" + b
}

func resolveSymlinkPath(linkPath, target string) (string, bool) {
	if target == "" || strings.IndexByte(target, 0) >= 0 {
		return "", false
	}
	if strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\") {
		return "", false
	}
	if len(target) >= 3 && target[1] == ':' && (target[2] == '/' || target[2] == '\\') {
		return "", false
	}
	joined := path.Join(path.Dir(linkPath), target)
	if joined == "." || joined == ".." || strings.HasPrefix(joined, "../") || strings.HasPrefix(joined, "/") {
		return "", false
	}
	return joined, true
}

func (w *linkWalker) readTarget(ctx context.Context, sha string) (string, error) {
	res, err := w.ic.GetBlob(ctx, w.owner, w.name, sha)
	w.svc.observe(w.owner, res.Rate)
	if err != nil {
		if errors.Is(err, gh.ErrResponseTooLarge) {
			w.trunc = true
			return "", nil
		}
		if isRetryableAPIError(err) {
			return "", err
		}
		w.trunc = true
		return "", nil
	}
	if !utf8.Valid(res.Data) {
		w.trunc = true
		return "", nil
	}
	return string(res.Data), nil
}

func (w *linkWalker) record(p, target string) {
	if w.budget.count >= w.budget.max {
		w.trunc = true
		return
	}
	w.budget.count++
	w.links = append(w.links, facts.SnapshotLink{Side: w.side, Path: p, Target: target})
}

func (w *linkWalker) subtree(ctx context.Context, physical, treeSHA string, depth int) error {
	if depth > w.maxHops {
		w.trunc = true
		return nil
	}
	entries, err := w.fetcher.get(ctx, treeSHA, true)
	if errors.Is(err, errTreeTruncated) {
		w.trunc = true
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Mode != "120000" {
			continue
		}
		if w.budget.count >= w.budget.max {
			w.trunc = true
			return nil
		}
		target, err := w.readTarget(ctx, e.SHA)
		if err != nil {
			return err
		}
		if w.trunc {
			return nil
		}
		w.record(joinRepoPath(physical, e.Path), target)
	}
	return nil
}

type linkWalkContext struct {
	rootTree string
	comps    []string
	index    int
	treeSHA  string
	physical string
	depth    int
	chain    map[string]bool
}

func (w *linkWalker) walkPrefix(ctx context.Context, prefix string) error {
	comps := strings.Split(prefix, "/")
	return w.walkAt(ctx, linkWalkContext{
		rootTree: w.rootTree,
		comps:    comps,
		index:    0,
		treeSHA:  w.rootTree,
		chain:    map[string]bool{},
	})
}

func (w *linkWalker) walkAt(ctx context.Context, c linkWalkContext) error {
	if c.index >= len(c.comps) {
		return w.subtree(ctx, c.physical, c.treeSHA, c.depth)
	}
	if c.depth > w.maxHops {
		w.trunc = true
		return nil
	}
	entries, err := w.fetcher.get(ctx, c.treeSHA, false)
	if errors.Is(err, errTreeTruncated) {
		w.trunc = true
		return nil
	}
	if err != nil {
		return err
	}
	key := pathrule.SegmentKey(c.comps[c.index])
	for _, e := range entries {
		if pathrule.SegmentKey(e.Path) != key {
			continue
		}
		ep := joinRepoPath(c.physical, e.Path)
		if e.Mode == "120000" {
			if w.budget.count >= w.budget.max {
				w.trunc = true
				return nil
			}
			target, err := w.readTarget(ctx, e.SHA)
			if err != nil {
				return err
			}
			if w.trunc {
				return nil
			}
			w.record(ep, target)
			if c.depth+1 > w.maxHops {
				w.trunc = true
				continue
			}
			chain2 := make(map[string]bool, len(c.chain)+1)
			for k, v := range c.chain {
				chain2[k] = v
			}
			chain2[ep] = true
			curPath := ep
			curTarget := target
			resolved := ""
			hops := 0
			for {
				nextPath, ok := resolveSymlinkPath(curPath, curTarget)
				if !ok {
					break
				}
				if nextPath == curPath || chain2[nextPath] {
					w.loop = true
					break
				}
				chain2[nextPath] = true
				te, found, trunc, err := w.fetcher.lookup(ctx, c.rootTree, nextPath)
				if err != nil {
					return err
				}
				if trunc {
					w.trunc = true
					break
				}
				if !found {
					break
				}
				if te.Mode == "120000" {
					hops++
					if hops > w.maxHops || c.depth+hops > w.maxHops {
						w.trunc = true
						break
					}
					nextTarget, err := w.readTarget(ctx, te.SHA)
					if err != nil {
						return err
					}
					if w.trunc {
						return nil
					}
					curPath = nextPath
					curTarget = nextTarget
					continue
				}
				if te.Type == "tree" {
					resolved = nextPath
				}
				break
			}
			if w.loop || resolved == "" {
				continue
			}
			te, found, trunc, err := w.fetcher.lookup(ctx, c.rootTree, resolved)
			if err != nil {
				return err
			}
			if trunc {
				w.trunc = true
				continue
			}
			if !found || te.Type != "tree" {
				continue
			}
			if c.index == len(c.comps)-1 {
				if err := w.subtree(ctx, resolved, te.SHA, c.depth+hops+1); err != nil {
					return err
				}
			} else {
				next := c
				next.index = c.index + 1
				next.treeSHA = te.SHA
				next.physical = resolved
				next.depth = c.depth + hops + 1
				next.chain = chain2
				if err := w.walkAt(ctx, next); err != nil {
					return err
				}
			}
			continue
		}
		if e.Type != "tree" {
			continue
		}
		if c.index == len(c.comps)-1 {
			if err := w.subtree(ctx, ep, e.SHA, c.depth); err != nil {
				return err
			}
		} else {
			next := c
			next.index = c.index + 1
			next.treeSHA = e.SHA
			next.physical = ep
			if err := w.walkAt(ctx, next); err != nil {
				return err
			}
		}
	}
	return nil
}

// protectedPrefixes returns the sorted union of the default workflow prefix
// and every policy class_path prefix.
func protectedPrefixes(classPaths map[string][]string) []string {
	set := map[string]bool{}
	for _, p := range pathrule.Workflows().Protected {
		if p != "" {
			set[p] = true
		}
	}
	for _, paths := range classPaths {
		for _, p := range paths {
			if p != "" {
				set[p] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (s *Service) walkLinks(ctx context.Context, fetcher *treeFetcher, ic *gh.InstallationClient, owner, name, baseTree, headTree string, prefixes []string) ([]facts.SnapshotLink, bool, bool, error) {
	budget := &linkBudget{max: s.limits.MaxLinks}
	var all []facts.SnapshotLink
	truncated := false
	looped := false
	for _, side := range []struct {
		name string
		tree string
	}{{"base", baseTree}, {"head", headTree}} {
		if side.tree == "" {
			truncated = true
			continue
		}
		w := &linkWalker{
			svc:      s,
			ic:       ic,
			owner:    owner,
			name:     name,
			fetcher:  fetcher,
			rootTree: side.tree,
			side:     side.name,
			budget:   budget,
			maxHops:  s.limits.MaxLinkHops,
		}
		for _, prefix := range prefixes {
			if budget.count >= budget.max {
				truncated = true
				break
			}
			if err := w.walkPrefix(ctx, prefix); err != nil {
				return nil, false, false, err
			}
		}
		all = append(all, w.links...)
		truncated = truncated || w.trunc
		looped = looped || w.loop
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Side != all[j].Side {
			return all[i].Side < all[j].Side
		}
		if all[i].Path != all[j].Path {
			return all[i].Path < all[j].Path
		}
		return all[i].Target < all[j].Target
	})
	out := all[:0]
	for _, l := range all {
		if len(out) > 0 && out[len(out)-1] == l {
			continue
		}
		out = append(out, l)
	}
	if out == nil {
		out = []facts.SnapshotLink{}
	}
	return out, truncated, looped, nil
}
