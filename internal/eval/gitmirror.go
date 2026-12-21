package eval

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/checks/pathrule"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

const (
	maxGitOutput      = int64(64 << 20)
	maxGitStderr      = int64(4 << 10)
	maxSymlinkTarget  = int64(64 << 10)
	maxGitBlobFetch   = MaxFileBytes + 1
	linkModeSymlink   = "120000"
	linkModeSubmodule = "160000"
)

var replayBinaryDiffMarkers = []*regexp.Regexp{
	regexp.MustCompile(`(?m)^Binary files .* differ$`),
	regexp.MustCompile(`(?m)^GIT binary patch$`),
}

func hasReplayBinaryMarker(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, re := range replayBinaryDiffMarkers {
		if re.Match(data) {
			return true
		}
	}
	return false
}

type limitedWriter struct {
	buf      bytes.Buffer
	max      int64
	overflow bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	if w.max <= 0 {
		w.overflow = true
		return len(p), nil
	}
	remain := w.max - int64(w.buf.Len())
	if w.overflow || remain <= 0 {
		w.overflow = true
		return len(p), nil
	}
	if int64(len(p)) > remain {
		w.buf.Write(p[:remain])
		w.overflow = true
		return len(p), nil
	}
	return w.buf.Write(p)
}

type gitMirror struct {
	dir     string
	gitPath string
	env     []string
}

// newGitMirror prepares read-only local git commands with an allowlisted
// environment: no user/system config, no prompts, no protocol/network access,
// no optional locks, no pager and no hooks. It never reads os.Environ.
func newGitMirror(dir string) (*gitMirror, error) {
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return nil, fmt.Errorf("git is not available: %w", err)
	}
	pathEnv := filepath.Dir(gitPath) + ":/usr/bin:/bin"
	absDir := dir
	if a, err := filepath.Abs(dir); err == nil {
		absDir = a
	}
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = resolved
	}
	// Never let git repository discovery climb into an ancestor checkout
	// (for example the invoking worktree above .mc/eval/repos).
	ceiling := filepath.Dir(absDir)
	if resolved, err := filepath.EvalSymlinks(ceiling); err == nil {
		ceiling = resolved
	}
	return &gitMirror{
		dir:     dir,
		gitPath: gitPath,
		env: []string{
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_OPTIONAL_LOCKS=0",
			"GIT_PAGER=cat",
			"PAGER=cat",
			"GIT_ASKPASS=/bin/false",
			"GIT_ALLOW_PROTOCOL=",
			"GIT_PROTOCOL_FROM_USER=0",
			"GIT_CEILING_DIRECTORIES=" + ceiling,
			"LC_ALL=C",
			"LANG=C",
			"HOME=/nonexistent",
			"PATH=" + pathEnv,
		},
	}, nil
}

func (g *gitMirror) run(ctx context.Context, stdin []byte, outLimit int64, args ...string) ([]byte, bool, error) {
	if outLimit <= 0 {
		outLimit = maxGitOutput
	}
	base := []string{
		"--no-pager",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "core.untrackedCache=false",
		"-c", "core.quotepath=false",
		"-c", "diff.noprefix=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "protocol.allow=never",
		"-C", g.dir,
	}
	full := append(base, args...)
	cmd := exec.CommandContext(ctx, g.gitPath, full...)
	cmd.Env = g.env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out limitedWriter
	out.max = outLimit
	var errOut limitedWriter
	errOut.max = maxGitStderr
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	err := cmd.Run()
	if err != nil {
		detail := strings.TrimSpace(errOut.buf.String())
		if detail != "" {
			return out.buf.Bytes(), out.overflow, fmt.Errorf("git %s failed: %v: %s", firstGitCommand(args), err, detail)
		}
		return out.buf.Bytes(), out.overflow, fmt.Errorf("git %s failed: %v", firstGitCommand(args), err)
	}
	return out.buf.Bytes(), out.overflow, nil
}

func firstGitCommand(args []string) string {
	if len(args) == 0 {
		return "command"
	}
	return args[0]
}

func canonicalExistingPath(p string) string {
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	return p
}

func (g *gitMirror) checkRepo(ctx context.Context) error {
	// The mirror directory itself must be the root of a git repository (bare)
	// or contain its .git directory (non-bare). A .git file/pointer or
	// ancestor repository must never be accepted as this mirror.
	out, _, err := g.run(ctx, nil, 4096, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return fmt.Errorf("mirror is not a readable git repository")
	}
	got := strings.TrimSpace(string(out))
	if got == "" || !filepath.IsAbs(got) {
		return fmt.Errorf("mirror is not a readable git repository")
	}
	mirror, err := filepath.Abs(g.dir)
	if err != nil {
		return fmt.Errorf("mirror is not a readable git repository")
	}
	mirror = canonicalExistingPath(mirror)
	got = canonicalExistingPath(got)
	if got == mirror || got == filepath.Join(mirror, ".git") {
		return nil
	}
	return fmt.Errorf("mirror is not a readable git repository")
}

func (g *gitMirror) verifyCommit(ctx context.Context, sha string) (string, error) {
	if !validHexLen(sha, 40) {
		return "", fmt.Errorf("pinned commit must be 40 lowercase hex")
	}
	out, _, err := g.run(ctx, nil, 4096, "rev-parse", "--verify", "--end-of-options", sha+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("commit %s is not present in the local mirror", sha)
	}
	got := strings.TrimSpace(string(out))
	if got != sha {
		return "", fmt.Errorf("commit %s did not resolve to the pinned commit", sha)
	}
	return got, nil
}

func (g *gitMirror) mergeBase(ctx context.Context, base, head string) (string, error) {
	out, _, err := g.run(ctx, nil, 4096, "merge-base", "--end-of-options", base, head)
	if err != nil {
		return "", fmt.Errorf("no merge base for pinned base and head")
	}
	mb := strings.TrimSpace(string(out))
	if !validHexLen(mb, 40) {
		return "", fmt.Errorf("merge-base returned a malformed commit")
	}
	return mb, nil
}

type replayTreeEntry struct {
	Mode   string
	Type   string
	SHA    string
	Path   string
	Name   string
	Parent string
}

type replayTree struct {
	byPath    map[string]replayTreeEntry
	children  map[string][]replayTreeEntry
	sortedPth []string
}

func (t *replayTree) lookup(p string) (replayTreeEntry, bool) {
	if t == nil {
		return replayTreeEntry{}, false
	}
	e, ok := t.byPath[p]
	return e, ok
}

func (t *replayTree) directChildren(dir string) []replayTreeEntry {
	if t == nil {
		return nil
	}
	return t.children[dir]
}

func (t *replayTree) symlinksUnder(dir string) []replayTreeEntry {
	var out []replayTreeEntry
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	for _, p := range t.sortedPth {
		if prefix != "" && !strings.HasPrefix(p, prefix) {
			continue
		}
		e := t.byPath[p]
		if e.Mode == linkModeSymlink {
			out = append(out, e)
		}
	}
	return out
}

func (g *gitMirror) loadTree(ctx context.Context, commit string) (*replayTree, error) {
	if !validHexLen(commit, 40) && !validHexLen(commit, 64) {
		return nil, fmt.Errorf("invalid tree commit")
	}
	out, overflow, err := g.run(ctx, nil, maxGitOutput, "ls-tree", "-r", "-t", "-z", commit, "--")
	if err != nil {
		return nil, err
	}
	if overflow {
		return nil, fmt.Errorf("tree listing exceeds the size limit")
	}
	t := &replayTree{byPath: map[string]replayTreeEntry{}, children: map[string][]replayTreeEntry{}}
	for _, tok := range bytes.Split(out, []byte{0}) {
		if len(tok) == 0 {
			continue
		}
		metaRaw, pRaw, ok := strings.Cut(string(tok), "\t")
		if !ok {
			return nil, fmt.Errorf("malformed tree entry")
		}
		fields := strings.Fields(metaRaw)
		if len(fields) < 3 {
			return nil, fmt.Errorf("malformed tree entry metadata")
		}
		p := toValidReplayPath(pRaw)
		if err := validRelativeSnapshotPath(p); err != nil {
			return nil, fmt.Errorf("malformed tree path: %w", err)
		}
		if p == "" {
			continue
		}
		name := p
		parent := ""
		if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
			name = p[idx+1:]
			parent = p[:idx]
		}
		e := replayTreeEntry{Mode: fields[0], Type: fields[1], SHA: fields[2], Path: p, Name: name, Parent: parent}
		t.byPath[p] = e
		t.children[parent] = append(t.children[parent], e)
	}
	for k := range t.children {
		sort.Slice(t.children[k], func(i, j int) bool { return t.children[k][i].Path < t.children[k][j].Path })
	}
	t.sortedPth = make([]string, 0, len(t.byPath))
	for p := range t.byPath {
		t.sortedPth = append(t.sortedPth, p)
	}
	sort.Strings(t.sortedPth)
	return t, nil
}

func toValidReplayPath(p string) string {
	if utf8.ValidString(p) {
		return p
	}
	return strings.ToValidUTF8(p, "\uFFFD")
}

// validRelativeSnapshotPath rejects paths that cannot be safely used as
// repository paths; unusual but valid git paths (backslashes, control bytes,
// quotes) are kept as hostile data for the path rule to judge.
func validRelativeSnapshotPath(p string) error {
	if p == "" {
		return fmt.Errorf("empty path")
	}
	if len(p) > 64*1024 {
		return fmt.Errorf("path too long")
	}
	if !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return fmt.Errorf("path is not valid UTF-8")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return fmt.Errorf("absolute path")
	}
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return fmt.Errorf("absolute path")
	}
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return fmt.Errorf("dot path")
	}
	return nil
}

func (g *gitMirror) readSymlinkTarget(ctx context.Context, sha string) (string, bool, error) {
	out, overflow, err := g.run(ctx, nil, maxSymlinkTarget, "cat-file", "-p", sha)
	if err != nil {
		return "", false, err
	}
	if overflow || !utf8.Valid(out) || bytes.IndexByte(out, 0) >= 0 {
		return "", false, nil
	}
	return string(out), true, nil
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

type replayLinkBudget struct {
	count int
	max   int
}

type replayLinkWalker struct {
	ctx     context.Context
	gm      *gitMirror
	tree    *replayTree
	side    string
	budget  *replayLinkBudget
	maxHops int
	links   []facts.SnapshotLink
	trunc   bool
	loop    bool
}

func (w *replayLinkWalker) record(p, target string) {
	if w.budget.count >= w.budget.max {
		w.trunc = true
		return
	}
	w.budget.count++
	w.links = append(w.links, facts.SnapshotLink{Side: w.side, Path: p, Target: target})
}

func (w *replayLinkWalker) subtree(physical, dirPath string, depth int) error {
	if depth > w.maxHops {
		w.trunc = true
		return nil
	}
	for _, e := range w.tree.symlinksUnder(dirPath) {
		if w.budget.count >= w.budget.max {
			w.trunc = true
			return nil
		}
		target, ok, err := w.gm.readSymlinkTarget(w.ctx, e.SHA)
		if err != nil {
			return err
		}
		if !ok {
			w.trunc = true
			return nil
		}
		rel := e.Path
		if dirPath != "" {
			rel = strings.TrimPrefix(e.Path, dirPath+"/")
		}
		w.record(joinRepoPath(physical, rel), target)
	}
	return nil
}

type replayLinkContext struct {
	dirPath  string
	comps    []string
	index    int
	physical string
	depth    int
	chain    map[string]bool
}

func (w *replayLinkWalker) walkPrefix(prefix string) error {
	return w.walkAt(replayLinkContext{comps: strings.Split(prefix, "/"), chain: map[string]bool{}})
}

func (w *replayLinkWalker) walkAt(c replayLinkContext) error {
	if c.index >= len(c.comps) {
		return w.subtree(c.physical, c.dirPath, c.depth)
	}
	if c.depth > w.maxHops {
		w.trunc = true
		return nil
	}
	key := pathrule.SegmentKey(c.comps[c.index])
	for _, e := range w.tree.directChildren(c.dirPath) {
		if pathrule.SegmentKey(e.Name) != key {
			continue
		}
		ep := joinRepoPath(c.physical, e.Name)
		if e.Mode == linkModeSymlink {
			if w.budget.count >= w.budget.max {
				w.trunc = true
				return nil
			}
			target, ok, err := w.gm.readSymlinkTarget(w.ctx, e.SHA)
			if err != nil {
				return err
			}
			if !ok {
				w.trunc = true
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
				te, found := w.tree.lookup(nextPath)
				if !found {
					break
				}
				if te.Mode == linkModeSymlink {
					hops++
					if hops > w.maxHops || c.depth+hops > w.maxHops {
						w.trunc = true
						break
					}
					nextTarget, ok, err := w.gm.readSymlinkTarget(w.ctx, te.SHA)
					if err != nil {
						return err
					}
					if !ok {
						w.trunc = true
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
			te, found := w.tree.lookup(resolved)
			if !found || te.Type != "tree" {
				continue
			}
			if c.index == len(c.comps)-1 {
				if err := w.subtree(resolved, resolved, c.depth+hops+1); err != nil {
					return err
				}
			} else {
				next := c
				next.index = c.index + 1
				next.dirPath = resolved
				next.physical = resolved
				next.depth = c.depth + hops + 1
				next.chain = chain2
				if err := w.walkAt(next); err != nil {
					return err
				}
			}
			continue
		}
		if e.Type != "tree" {
			continue
		}
		if c.index == len(c.comps)-1 {
			if err := w.subtree(ep, e.Path, c.depth); err != nil {
				return err
			}
		} else {
			next := c
			next.index = c.index + 1
			next.dirPath = e.Path
			next.physical = ep
			if err := w.walkAt(next); err != nil {
				return err
			}
		}
	}
	return nil
}

func walkReplayLinks(ctx context.Context, gm *gitMirror, baseTree, headTree *replayTree, prefixes []string) ([]facts.SnapshotLink, bool, bool, error) {
	budget := &replayLinkBudget{max: MaxLinks}
	var all []facts.SnapshotLink
	truncated := false
	looped := false
	for _, side := range []struct {
		name string
		tree *replayTree
	}{{"base", baseTree}, {"head", headTree}} {
		if side.tree == nil {
			truncated = true
			continue
		}
		w := &replayLinkWalker{
			ctx:     ctx,
			gm:      gm,
			tree:    side.tree,
			side:    side.name,
			budget:  budget,
			maxHops: MaxLinkHops,
		}
		for _, prefix := range prefixes {
			if budget.count >= budget.max {
				truncated = true
				break
			}
			if err := w.walkPrefix(prefix); err != nil {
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

func (g *gitMirror) diffEntries(ctx context.Context, base, head string) ([]facts.SnapshotEntry, bool, bool, bool, error) {
	out, overflow, err := g.run(ctx, nil, maxGitOutput, "diff", "--name-status", "-z", "-M", "--no-color", "--no-ext-diff", "--no-textconv", base, head, "--")
	if err != nil {
		return nil, false, false, false, err
	}
	if overflow {
		return nil, false, false, false, fmt.Errorf("change list exceeds the size limit")
	}
	tokens := bytes.Split(out, []byte{0})
	entries := []facts.SnapshotEntry{}
	invalidPath := false
	filesComplete := true
	truncated := false
	for i := 0; i < len(tokens); {
		if len(tokens[i]) == 0 {
			i++
			continue
		}
		status := string(tokens[i])
		i++
		if len(status) == 0 {
			return nil, false, false, false, fmt.Errorf("malformed change status")
		}
		switch status[0] {
		case 'A', 'M', 'D', 'T':
			if i >= len(tokens) {
				return nil, false, false, false, fmt.Errorf("truncated change list")
			}
			pRaw := string(tokens[i])
			i++
			p := normalizeReplayDiffPath(pRaw, &invalidPath)
			st := "modified"
			switch status[0] {
			case 'A':
				st = "added"
			case 'D':
				st = "removed"
			case 'T':
				st = "changed"
			}
			entries = append(entries, facts.SnapshotEntry{Status: st, Path: p})
		case 'R', 'C':
			if i+1 >= len(tokens) {
				return nil, false, false, false, fmt.Errorf("truncated rename change list")
			}
			oldRaw := string(tokens[i])
			newRaw := string(tokens[i+1])
			i += 2
			oldP := normalizeReplayDiffPath(oldRaw, &invalidPath)
			newP := normalizeReplayDiffPath(newRaw, &invalidPath)
			st := "renamed"
			if status[0] == 'C' {
				st = "copied"
			}
			entries = append(entries, facts.SnapshotEntry{Status: st, Path: newP, PreviousPath: oldP})
		default:
			return nil, false, false, false, fmt.Errorf("unsupported git change status %q", status)
		}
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
	if len(entries) > MaxFiles {
		entries = entries[:MaxFiles]
		filesComplete = false
		truncated = true
	}
	if invalidPath {
		filesComplete = false
	}
	return entries, filesComplete, invalidPath, truncated, nil
}

func normalizeReplayDiffPath(raw string, invalid *bool) string {
	if !utf8.ValidString(raw) {
		*invalid = true
		return strings.ToValidUTF8(raw, "\uFFFD")
	}
	if strings.ContainsRune(raw, '\uFFFD') {
		*invalid = true
	}
	return raw
}

type replayDiffResult struct {
	State string
	Data  []byte
}

func (g *gitMirror) replayDiff(ctx context.Context, mergeBase, head string) (replayDiffResult, error) {
	out, overflow, err := g.run(ctx, nil, MaxDiffBytes+1,
		"diff", "--no-color", "--no-ext-diff", "--no-textconv", "-M",
		"--src-prefix=a/", "--dst-prefix=b/", mergeBase, head, "--")
	if err != nil {
		return replayDiffResult{}, err
	}
	if overflow || int64(len(out)) > MaxDiffBytes {
		return replayDiffResult{State: prinput.DiffStateTooLarge}, nil
	}
	data := append([]byte(nil), out...)
	if hasReplayBinaryMarker(data) || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return replayDiffResult{State: prinput.DiffStateBinary, Data: data}, nil
	}
	return replayDiffResult{State: prinput.DiffStateOK, Data: data}, nil
}

func (g *gitMirror) blobSizes(ctx context.Context, shas []string) (map[string]int64, error) {
	sizes := map[string]int64{}
	if len(shas) == 0 {
		return sizes, nil
	}
	seen := map[string]bool{}
	var in strings.Builder
	for _, sha := range shas {
		if seen[sha] || !validHexLen(sha, 40) {
			continue
		}
		seen[sha] = true
		in.WriteString(sha)
		in.WriteByte('\n')
	}
	out, overflow, err := g.run(ctx, []byte(in.String()), maxGitOutput, "cat-file", "--batch-check=%(objectname) %(objectsize)")
	if err != nil {
		return nil, err
	}
	if overflow {
		return nil, fmt.Errorf("blob size query exceeds the size limit")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		var n int64
		if _, err := fmt.Sscanf(fields[1], "%d", &n); err != nil || n < 0 {
			continue
		}
		sizes[fields[0]] = n
	}
	return sizes, nil
}

func replayBlobIsBinary(data []byte) bool {
	if !utf8.Valid(data) {
		return true
	}
	return bytes.IndexByte(data, 0) >= 0
}

func collectReplayBaseFiles(ctx context.Context, gm *gitMirror, mergeTree *replayTree, entries []facts.SnapshotEntry) ([]ReplayBaseFile, bool, error) {
	specs := expectedBasePathsEntries(entries)
	type foundBlob struct {
		path string
		e    replayTreeEntry
	}
	var blobs []foundBlob
	shas := make([]string, 0, len(specs))
	refs := make([]ReplayBaseFile, len(specs))
	byPath := map[string]int{}
	for i, p := range specs {
		byPath[p] = i
		refs[i] = ReplayBaseFile{Path: p, State: prinput.FileStateMissing}
		e, found := mergeTree.lookup(p)
		if !found {
			continue
		}
		if e.Type == "commit" || e.Mode == linkModeSubmodule {
			refs[i].State = prinput.FileStateSubmodule
			continue
		}
		if e.Mode == linkModeSymlink {
			refs[i].State = prinput.FileStateSymlink
			continue
		}
		if e.Type != "blob" {
			continue
		}
		blobs = append(blobs, foundBlob{path: p, e: e})
		shas = append(shas, e.SHA)
	}
	sizes, err := gm.blobSizes(ctx, shas)
	if err != nil {
		return nil, false, err
	}
	readable := true
	fetchedFiles := 0
	var fetchedBytes int64
	for _, fb := range blobs {
		idx := byPath[fb.path]
		size, ok := sizes[fb.e.SHA]
		if !ok {
			continue
		}
		if size > MaxFileBytes {
			refs[idx].State = prinput.FileStateTooLarge
			readable = false
			continue
		}
		if fetchedFiles >= MaxBaseFiles || fetchedBytes+size > MaxBaseBytes {
			refs[idx].State = prinput.FileStateBudget
			readable = false
			continue
		}
		data, overflow, err := gm.run(ctx, nil, maxGitBlobFetch, "cat-file", "-p", fb.e.SHA)
		if err != nil {
			return nil, false, err
		}
		if overflow || int64(len(data)) > MaxFileBytes {
			refs[idx].State = prinput.FileStateTooLarge
			readable = false
			continue
		}
		digest := sha256Hex(data)
		refs[idx].Blob = digest
		refs[idx].Bytes = int64(len(data))
		refs[idx].Data = append([]byte(nil), data...)
		if replayBlobIsBinary(data) {
			refs[idx].State = prinput.FileStateBinary
			readable = false
		} else {
			refs[idx].State = prinput.FileStateOK
		}
		fetchedFiles++
		fetchedBytes += int64(len(data))
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	return refs, readable, nil
}

func addReplayReasons(reasons map[string]bool, refs []ReplayBaseFile) {
	for _, f := range refs {
		switch f.State {
		case prinput.FileStateTooLarge:
			reasons[facts.ReasonTooLarge] = true
		case prinput.FileStateBudget:
			reasons[facts.ReasonBudget] = true
		case prinput.FileStateBinary:
			reasons[facts.ReasonBinary] = true
		}
	}
}

func sortedReplayReasons(reasons map[string]bool) []string {
	out := make([]string, 0, len(reasons))
	for r := range reasons {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func loadReplayTreeCached(ctx context.Context, gm *gitMirror, cache map[string]*replayTree, commit string) (*replayTree, error) {
	if t, ok := cache[commit]; ok {
		return t, nil
	}
	t, err := gm.loadTree(ctx, commit)
	if err != nil {
		return nil, err
	}
	cache[commit] = t
	return t, nil
}

func buildReplayFacts(ctx context.Context, gm *gitMirror, rc ReplayCase, policy engine.Policy) (*ReplayFacts, error) {
	base, err := gm.verifyCommit(ctx, rc.Base)
	if err != nil {
		return nil, err
	}
	head, err := gm.verifyCommit(ctx, rc.Head)
	if err != nil {
		return nil, err
	}
	mergeBase, err := gm.mergeBase(ctx, base, head)
	if err != nil {
		return nil, err
	}
	trees := map[string]*replayTree{}
	baseTree, err := loadReplayTreeCached(ctx, gm, trees, base)
	if err != nil {
		return nil, err
	}
	headTree, err := loadReplayTreeCached(ctx, gm, trees, head)
	if err != nil {
		return nil, err
	}
	mergeTree, err := loadReplayTreeCached(ctx, gm, trees, mergeBase)
	if err != nil {
		return nil, err
	}

	entries, filesComplete, invalidPath, filesTruncated, err := gm.diffEntries(ctx, mergeBase, head)
	if err != nil {
		return nil, err
	}
	prefixes := protectedPrefixes(policy.ClassPaths)
	if prefixes == nil {
		prefixes = []string{}
	}
	links, linksTruncated, linkLoop, err := walkReplayLinks(ctx, gm, baseTree, headTree, prefixes)
	if err != nil {
		return nil, err
	}
	baseFiles, filesReadable, err := collectReplayBaseFiles(ctx, gm, mergeTree, entries)
	if err != nil {
		return nil, err
	}

	reasons := map[string]bool{}
	if filesTruncated {
		reasons[facts.ReasonFilesTruncated] = true
	}
	if invalidPath {
		reasons[facts.ReasonInvalidPath] = true
	}
	if linksTruncated {
		reasons[facts.ReasonLinksTruncated] = true
	}
	if linkLoop {
		reasons[facts.ReasonLinkLoop] = true
	}
	addReplayReasons(reasons, baseFiles)

	diffRes, err := gm.replayDiff(ctx, mergeBase, head)
	if err != nil {
		return nil, err
	}
	switch diffRes.State {
	case prinput.DiffStateOK:
	case prinput.DiffStateBinary:
		reasons[facts.ReasonBinary] = true
	case prinput.DiffStateTooLarge:
		reasons[facts.ReasonDiffTooLarge] = true
	case prinput.DiffStateUnavailable:
		reasons[facts.ReasonDiffUnavailable] = true
	}
	complete := filesComplete && !linksTruncated && !linkLoop
	readable := complete && filesReadable && diffRes.State == prinput.DiffStateOK
	rf := &ReplayFacts{
		Repo:      rc.Repo,
		PR:        rc.PR,
		Base:      base,
		Head:      head,
		MergeBase: mergeBase,
		Entries:   entries,
		Links:     links,
		Complete:  complete,
		Readable:  readable,
		Reasons:   sortedReplayReasons(reasons),
		DiffState: diffRes.State,
		Text:      prinput.PRText{Title: rc.Title, Body: rc.Body},
		BaseFiles: baseFiles,
	}
	if diffRes.State == prinput.DiffStateOK || diffRes.State == prinput.DiffStateBinary {
		rf.DiffData = append([]byte(nil), diffRes.Data...)
		rf.DiffDigest = sha256Hex(diffRes.Data)
		rf.DiffBytes = int64(len(diffRes.Data))
	}
	return rf, nil
}
