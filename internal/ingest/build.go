package ingest

import (
	"context"
	"errors"
	"fmt"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/checkname"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

// NormalizeLimits applies the documented ingest defaults and the GitHub
// response cap. Zero caps take their default values.
func NormalizeLimits(limits Limits) Limits {
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = 3000
	}
	if limits.MaxDiffBytes <= 0 {
		limits.MaxDiffBytes = 1 << 20
	}
	if limits.MaxDiffBytes > gh.MaxResponseBytes {
		limits.MaxDiffBytes = gh.MaxResponseBytes
	}
	if limits.MaxFileBytes <= 0 {
		limits.MaxFileBytes = 1 << 20
	}
	if limits.MaxBaseFiles <= 0 {
		limits.MaxBaseFiles = 300
	}
	if limits.MaxBaseBytes <= 0 {
		limits.MaxBaseBytes = 8 << 20
	}
	if limits.MaxLinks <= 0 {
		limits.MaxLinks = 10000
	}
	if limits.MaxLinkHops <= 0 {
		limits.MaxLinkHops = 40
	}
	if limits.MaxCommits <= 0 {
		limits.MaxCommits = 250
	}
	return limits
}

// Builder builds one PR's snapshot, manifest and pending blobs from GitHub API
// truth without database or event writes. Live ingest and the backtest
// importer share it so both build identical PR input.
type Builder struct {
	// Limits bounds the snapshot; zero caps take NormalizeLimits defaults.
	Limits Limits
	// Observe receives every response's rate headers when set.
	Observe func(owner string, rate gh.Rate)
	// Policy supplies the policy hash recorded in the manifest and the
	// verified policy used for protected-path symlink walking.
	Policy func(ctx context.Context) (policyHash string, policy engine.Policy, err error)
	// Reuse, when set, may return previously built diff/files for an identical
	// head, base, merge base and changed-file list. Live ingest uses its
	// latest-input cache here; backtest import may leave it nil.
	Reuse func(ctx context.Context, repo string, pr int64, head, base, mergeBase string, entries []facts.SnapshotEntry) (DiffRef, []FileRef, bool, error)
	// AllowClosed permits building closed/merged PRs (backtest import). Live
	// ingest leaves it false so closed PRs remain a no-op.
	AllowClosed bool
}

// BuildResult is one PR's built snapshot, input manifest and pending blobs.
// The caller decides whether and where to store Pending and append facts.
type BuildResult struct {
	Owner      string
	Name       string
	RepoID     int64
	PR         int64
	Head       string
	Base       string
	Changed    int
	Snapshot   facts.PRSnapshot
	Input      facts.PRInput
	Manifest   Manifest
	ManifestJS []byte
	Pending    map[string][]byte
}

func (b *Builder) observe(owner string, rate gh.Rate) {
	if b != nil && b.Observe != nil {
		b.Observe(owner, rate)
	}
}

// emptyDiffWithChangedFiles reports whether GitHub returned an empty diff for
// a PR that reports changed files. An empty diff cannot account for those
// changes (for example a merged PR whose base moved), so it is treated as
// unavailable and the input as unreadable rather than "no changes".
func emptyDiffWithChangedFiles(state string, diffBytes int64, changedFiles int) bool {
	return state == DiffStateOK && changedFiles > 0 && diffBytes == 0
}

// Build reads pull request, changed files, diff, base files, protected-path
// symlinks, initiators and PR text from GitHub and returns the canonical
// snapshot, manifest and blobs. It writes nothing.
func (b *Builder) Build(ctx context.Context, ic *gh.InstallationClient, initOwner, initName string, pr int64) (*BuildResult, error) {
	if b == nil {
		return nil, errors.New("ingest: builder is required")
	}
	if ic == nil {
		return nil, errors.New("ingest: installation client is required")
	}
	if b.Policy == nil {
		return nil, errors.New("ingest: policy source is required")
	}
	if pr <= 0 {
		return nil, errors.New("ingest: pull number must be positive")
	}
	limits := NormalizeLimits(b.Limits)
	lb := *b
	lb.Limits = limits
	b = &lb

	pullRes, err := ic.GetPull(ctx, initOwner, initName, pr)
	b.observe(initOwner, pullRes.Rate)
	if err != nil {
		return nil, fmt.Errorf("ingest: get pull: %w", err)
	}
	p := pullRes.Pull
	if p.State != "open" && !b.AllowClosed {
		return nil, nil
	}
	owner, name := p.BaseRepo.Owner, p.BaseRepo.Name
	if owner == "" || name == "" {
		owner, name = initOwner, initName
	}
	if p.BaseRepo.ID <= 0 {
		return nil, errors.New("ingest: pull response is missing base repo id")
	}
	head, base, baseRef := p.Head.SHA, p.Base.SHA, p.Base.Ref
	if head == "" || base == "" {
		return nil, errors.New("ingest: pull response is missing head or base sha")
	}
	if !checkname.ValidBaseRef(baseRef) {
		return nil, errors.New("ingest: pull response is missing or invalid base ref")
	}

	policyHash, policy, err := b.Policy(ctx)
	if err != nil {
		return nil, err
	}
	prefixes := protectedPrefixes(policy)

	entries, filesComplete, reasons, err := b.listFiles(ctx, ic, owner, name, pr, p.ChangedFiles)
	if err != nil {
		return nil, err
	}

	mergeBase, mergeTree := "", ""
	mergeUnavailable := false
	meta, metaErr := ic.CompareMeta(ctx, owner, name, base, head)
	b.observe(owner, meta.Rate)
	if metaErr != nil {
		if isRetryableAPIError(metaErr) {
			return nil, fmt.Errorf("ingest: compare meta: %w", metaErr)
		}
		mergeUnavailable = true
		reasons = append(reasons, facts.ReasonMergeBaseUnavailable)
	} else {
		mergeBase = meta.MergeBaseSHA
		mergeTree = meta.MergeBaseTreeSHA
		if mergeBase == "" {
			mergeUnavailable = true
			reasons = append(reasons, facts.ReasonMergeBaseUnavailable)
		} else if mergeTree == "" {
			tree, ok, treeErr := b.commitTree(ctx, ic, owner, name, mergeBase)
			if treeErr != nil {
				return nil, treeErr
			}
			if !ok {
				mergeUnavailable = true
				reasons = append(reasons, facts.ReasonMergeBaseUnavailable)
			} else {
				mergeTree = tree
			}
		}
	}

	fetcher := newTreeFetcher(b, ic, owner, name)
	pending := map[string][]byte{}
	var diffRef DiffRef
	var files []FileRef
	reused := false
	if !mergeUnavailable && mergeBase != "" && b.Reuse != nil {
		oldDiff, oldFiles, ok, err := b.Reuse(ctx, name, pr, head, base, mergeBase, entries)
		if err != nil {
			return nil, err
		}
		if ok {
			reused = true
			diffRef = oldDiff
			files = oldFiles
		}
	}
	if mergeUnavailable {
		specs := expectedBasePaths(entries)
		files = make([]FileRef, 0, len(specs))
		for _, sp := range specs {
			files = append(files, FileRef{Path: sp.Path, State: FileStateMissing})
		}
		diffRef = DiffRef{State: DiffStateUnavailable}
	} else if !reused {
		state, data, reason, err := b.fetchDiff(ctx, ic, owner, name, base, head)
		if err != nil {
			return nil, fmt.Errorf("ingest: compare diff: %w", err)
		}
		if emptyDiffWithChangedFiles(state, int64(len(data)), p.ChangedFiles) {
			state = DiffStateUnavailable
			data = nil
			reason = facts.ReasonDiffUnavailable
		}
		diffRef = DiffRef{State: state}
		if reason != "" {
			reasons = append(reasons, reason)
		}
		if len(data) > 0 || state == DiffStateOK || state == DiffStateBinary {
			d := blob.DigestOf(data)
			hexDigest := d.Hex()
			diffRef.Blob = &hexDigest
			diffRef.Bytes = int64(len(data))
			pending[hexDigest] = data
		}
		fetched, filePending, err := b.fetchBaseFiles(ctx, ic, fetcher, owner, name, mergeTree, entries)
		if err != nil {
			return nil, fmt.Errorf("ingest: base files: %w", err)
		}
		files = fetched
		for k, v := range filePending {
			pending[k] = v
		}
	} else {
		if emptyDiffWithChangedFiles(diffRef.State, diffRef.Bytes, p.ChangedFiles) {
			diffRef = DiffRef{State: DiffStateUnavailable}
		}
		switch diffRef.State {
		case DiffStateOK:
		case DiffStateBinary:
			reasons = append(reasons, facts.ReasonBinary)
		case DiffStateTooLarge:
			reasons = append(reasons, facts.ReasonDiffTooLarge)
		case DiffStateUnavailable:
			reasons = append(reasons, facts.ReasonDiffUnavailable)
		}
	}
	for _, f := range files {
		switch f.State {
		case FileStateTooLarge:
			reasons = append(reasons, facts.ReasonTooLarge)
		case FileStateBudget:
			reasons = append(reasons, facts.ReasonBudget)
		case FileStateBinary:
			reasons = append(reasons, facts.ReasonBinary)
		}
	}

	// Symlinks under protected prefixes in the base and head trees.
	baseTree, baseOK, err := b.commitTree(ctx, ic, owner, name, base)
	if err != nil {
		return nil, err
	}
	if !baseOK && meta.BaseTreeSHA != "" {
		baseTree = meta.BaseTreeSHA
		baseOK = true
	}
	headTree, headOK, err := b.commitTree(ctx, ic, owner, name, head)
	if err != nil {
		return nil, err
	}
	linksTruncated := !baseOK || !headOK || baseTree == "" || headTree == ""
	if linksTruncated {
		// commitTree returns ok false for retryable? no; only missing tree.
		if baseTree == "" {
			baseTree = ""
		}
	}
	var links []facts.SnapshotLink
	linkLoop := false
	if baseTree != "" && headTree != "" {
		walked, trunc, loop, err := b.walkLinks(ctx, fetcher, ic, owner, name, baseTree, headTree, prefixes)
		if err != nil {
			return nil, fmt.Errorf("ingest: link walk: %w", err)
		}
		links = walked
		linksTruncated = linksTruncated || trunc
		linkLoop = loop
	} else {
		links = []facts.SnapshotLink{}
	}
	if linksTruncated {
		reasons = append(reasons, facts.ReasonLinksTruncated)
	}
	if linkLoop {
		reasons = append(reasons, facts.ReasonLinkLoop)
	}

	initiators, initiatorsComplete, err := b.fetchInitiators(ctx, ic, owner, name, p)
	if err != nil {
		return nil, err
	}
	if !initiatorsComplete {
		reasons = append(reasons, facts.ReasonInitiatorsTruncated)
	}

	// PR title and body are one labelled-untrusted blob for M3; no rule or
	// snapshot field reads it.
	textRaw, err := jcs.Marshal(struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}{Title: p.Title, Body: p.Body})
	if err != nil {
		return nil, fmt.Errorf("ingest: marshal PR text: %w", err)
	}
	textDigest := blob.DigestOf(textRaw).Hex()
	pending[textDigest] = textRaw

	complete := filesComplete && !linksTruncated && !linkLoop
	readable := complete && !mergeUnavailable && diffRef.State == DiffStateOK
	for _, f := range files {
		switch f.State {
		case FileStateTooLarge, FileStateBudget, FileStateBinary:
			readable = false
		}
	}
	reasons = sortedUniqueReasons(reasons)
	if reasonsContain(reasons, facts.ReasonInitiatorsTruncated) == initiatorsComplete {
		return nil, errors.New("ingest: initiators_complete and initiators_truncated disagree")
	}

	snap := facts.PRSnapshot{
		Repo:               name,
		PR:                 pr,
		Head:               head,
		Base:               base,
		BaseRef:            baseRef,
		Entries:            entries,
		Links:              links,
		Complete:           complete,
		Initiators:         initiators,
		InitiatorsComplete: initiatorsComplete,
	}
	snapDigest, err := snapshotDigestHex(snap)
	if err != nil {
		return nil, fmt.Errorf("ingest: digest snapshot: %w", err)
	}
	files = sortFileRefs(files)
	if files == nil {
		files = []FileRef{}
	}
	manifest := Manifest{
		V:             ManifestV,
		Repo:          name,
		PR:            pr,
		Head:          head,
		Base:          base,
		MergeBase:     mergeBase,
		PolicyHash:    policyHash,
		Snapshot:      snapDigest,
		Diff:          diffRef,
		Text:          TextRef{Blob: textDigest, Untrusted: true},
		Files:         files,
		LinksPrefixes: prefixes,
		Limits:        b.Limits,
		Complete:      complete,
		Readable:      readable,
		Reasons:       reasons,
	}
	if manifest.LinksPrefixes == nil {
		manifest.LinksPrefixes = []string{}
	}
	manifestJS, err := jcs.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("ingest: marshal manifest: %w", err)
	}
	inputHash := blob.DigestOf(manifestJS).Hex()
	input := facts.PRInput{
		Repo:      name,
		PR:        pr,
		Head:      head,
		Base:      base,
		BaseRef:   baseRef,
		InputHash: inputHash,
		Complete:  complete,
		Readable:  readable,
		Reasons:   reasons,
	}
	if err := facts.ValidatePRInput(input); err != nil {
		return nil, fmt.Errorf("ingest: invalid pr.input: %w", err)
	}
	return &BuildResult{
		Owner:      owner,
		Name:       name,
		RepoID:     p.BaseRepo.ID,
		PR:         pr,
		Head:       head,
		Base:       base,
		Changed:    p.ChangedFiles,
		Snapshot:   snap,
		Input:      input,
		Manifest:   manifest,
		ManifestJS: manifestJS,
		Pending:    pending,
	}, nil
}

func (s *Service) buildAttempt(ctx context.Context, initOwner, initName string, pr int64) (*BuildResult, error) {
	ic, err := s.installation(ctx, initOwner, initName)
	if err != nil {
		return nil, err
	}
	b := &Builder{
		Limits:  s.limits,
		Observe: s.observe,
		Policy:  s.latestPolicy,
		Reuse:   s.loadReuse,
	}
	return b.Build(ctx, ic, initOwner, initName, pr)
}

func reasonsContain(reasons []string, want string) bool {
	for _, r := range reasons {
		if r == want {
			return true
		}
	}
	return false
}

func sortFileRefs(files []FileRef) []FileRef {
	out := append([]FileRef(nil), files...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Path < out[j-1].Path; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (b *Builder) commitTree(ctx context.Context, ic *gh.InstallationClient, owner, name, sha string) (string, bool, error) {
	if sha == "" {
		return "", false, nil
	}
	res, err := ic.GetCommit(ctx, owner, name, sha)
	b.observe(owner, res.Rate)
	if err != nil {
		if isRetryableAPIError(err) {
			return "", false, fmt.Errorf("ingest: get commit %s: %w", sha, err)
		}
		return "", false, nil
	}
	if res.TreeSHA == "" {
		return "", false, nil
	}
	return res.TreeSHA, true, nil
}

func (s *Service) loadReuse(ctx context.Context, repo string, pr int64, head, base, mergeBase string, entries []facts.SnapshotEntry) (DiffRef, []FileRef, bool, error) {
	in, found, err := s.latestInput(ctx, repo, pr)
	if err != nil {
		return DiffRef{}, nil, false, err
	}
	if !found || in.Head != head || in.Base != base {
		return DiffRef{}, nil, false, nil
	}
	d, err := blob.ParseDigest(in.InputHash)
	if err != nil {
		return DiffRef{}, nil, false, nil
	}
	manifestJS, err := s.blobs.Get(ctx, s.org, d)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) {
			return DiffRef{}, nil, false, nil
		}
		return DiffRef{}, nil, false, err
	}
	m, err := prinput.DecodeManifest(manifestJS)
	if err != nil {
		return DiffRef{}, nil, false, nil
	}
	if m.V != ManifestV || m.Repo != repo || m.PR != pr || m.Head != head || m.Base != base || m.MergeBase != mergeBase || m.Limits != s.limits {
		return DiffRef{}, nil, false, nil
	}
	specs := expectedBasePaths(entries)
	if len(m.Files) != len(specs) {
		return DiffRef{}, nil, false, nil
	}
	for i, sp := range specs {
		if m.Files[i].Path != sp.Path {
			return DiffRef{}, nil, false, nil
		}
	}
	switch m.Diff.State {
	case DiffStateOK, DiffStateBinary:
		if m.Diff.Blob == nil {
			return DiffRef{}, nil, false, nil
		}
	case DiffStateTooLarge, DiffStateUnavailable:
		if m.Diff.Blob != nil {
			return DiffRef{}, nil, false, nil
		}
	default:
		return DiffRef{}, nil, false, nil
	}
	if m.Diff.Blob != nil {
		ok, err := s.blobExists(ctx, *m.Diff.Blob)
		if err != nil {
			return DiffRef{}, nil, false, err
		}
		if !ok {
			return DiffRef{}, nil, false, nil
		}
	}
	for _, f := range m.Files {
		switch f.State {
		case FileStateOK, FileStateBinary:
			if f.Blob == nil {
				return DiffRef{}, nil, false, nil
			}
		}
		if f.Blob != nil {
			ok, err := s.blobExists(ctx, *f.Blob)
			if err != nil {
				return DiffRef{}, nil, false, err
			}
			if !ok {
				return DiffRef{}, nil, false, nil
			}
		}
	}
	return m.Diff, append([]FileRef(nil), m.Files...), true, nil
}

func (s *Service) blobExists(ctx context.Context, hexDigest string) (bool, error) {
	d, err := blob.ParseDigest(hexDigest)
	if err != nil {
		return false, nil
	}
	if _, err := s.blobs.Get(ctx, s.org, d); err != nil {
		if errors.Is(err, blob.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
