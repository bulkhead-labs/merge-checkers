// Package ingest snapshots GitHub pull requests into content-addressed blobs
// and the event log, verifies and routes webhook deliveries as triggers, and
// reconciles open PRs with ETags and rate-limit-aware backoff.
package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/jcs"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
)

// ActorIngest is the actor recorded on ingest facts.
const ActorIngest = "ingest"

// ErrRetryable marks an ingest failure the reconciler should retry.
var ErrRetryable = errors.New("ingest: retryable")

// Options configures a Service. Zero caps take the documented defaults.
type Options struct {
	Org    string
	Github *gh.Client
	Tokens TokenSource
	Blobs  blob.Store
	Pool   *pgxpool.Pool
	Log    *events.Log
	Clock  func() time.Time
	OnRate func(owner string, rate gh.Rate)

	MaxDiffBytes int64
	MaxFileBytes int64
	MaxBaseFiles int
	MaxBaseBytes int64
	MaxLinks     int
	MaxLinkHops  int
	MaxFiles     int
	MaxCommits   int
}

// Service ingests PRs for one org.
type Service struct {
	org    string
	github *gh.Client
	tokens TokenSource
	blobs  blob.Store
	pool   *pgxpool.Pool
	log    *events.Log
	clock  func() time.Time
	limits Limits
	locks  lockSet

	tokenMu    sync.Mutex
	tokenCache map[string]Token

	rateMu sync.Mutex
	onRate func(owner string, rate gh.Rate)
}

type lockSet struct {
	mu    sync.Mutex
	items map[string]*lockEntry
}

type lockEntry struct {
	mu   sync.Mutex
	refs int
}

func (l *lockSet) lock(key string) func() {
	l.mu.Lock()
	if l.items == nil {
		l.items = map[string]*lockEntry{}
	}
	e := l.items[key]
	if e == nil {
		e = &lockEntry{}
		l.items[key] = e
	}
	e.refs++
	l.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		l.mu.Lock()
		e.refs--
		if e.refs == 0 {
			delete(l.items, key)
		}
		l.mu.Unlock()
	}
}

func logHasProjector(log *events.Log, typ string) bool {
	if log == nil {
		return false
	}
	for _, p := range log.Projectors {
		if p == nil {
			continue
		}
		for _, t := range p.Types() {
			if t == typ {
				return true
			}
		}
	}
	return false
}

// New constructs a Service.
func New(opts Options) (*Service, error) {
	if opts.Org == "" {
		return nil, errors.New("ingest: org is required")
	}
	if opts.Github == nil {
		return nil, errors.New("ingest: GitHub client is required")
	}
	if opts.Tokens == nil {
		return nil, errors.New("ingest: token source is required")
	}
	if opts.Blobs == nil {
		return nil, errors.New("ingest: blob store is required")
	}
	if opts.Pool == nil {
		return nil, errors.New("ingest: database pool is required")
	}
	clock := opts.Clock
	if clock == nil {
		clock = time.Now
	}
	log := opts.Log
	if log == nil {
		log = keys.NewLog()
	}
	if !logHasProjector(log, facts.TypeRepoIdentified) {
		return nil, errors.New("ingest: event log has no projector for " + facts.TypeRepoIdentified)
	}
	limits := NormalizeLimits(Limits{
		MaxFiles:     opts.MaxFiles,
		MaxDiffBytes: opts.MaxDiffBytes,
		MaxFileBytes: opts.MaxFileBytes,
		MaxBaseFiles: opts.MaxBaseFiles,
		MaxBaseBytes: opts.MaxBaseBytes,
		MaxLinks:     opts.MaxLinks,
		MaxLinkHops:  opts.MaxLinkHops,
		MaxCommits:   opts.MaxCommits,
	})
	s := &Service{
		org:        opts.Org,
		github:     opts.Github,
		tokens:     opts.Tokens,
		blobs:      opts.Blobs,
		pool:       opts.Pool,
		log:        log,
		clock:      clock,
		limits:     limits,
		tokenCache: map[string]Token{},
		onRate:     opts.OnRate,
	}
	return s, nil
}

func (s *Service) now() time.Time { return s.clock() }

// SetRateObserver installs a callback for every response rate header bucket.
func (s *Service) SetRateObserver(fn func(owner string, rate gh.Rate)) {
	s.rateMu.Lock()
	s.onRate = fn
	s.rateMu.Unlock()
}

func (s *Service) observe(owner string, rate gh.Rate) {
	if rate.Limit == 0 && !rate.HasRemaining && rate.Reset.IsZero() && !rate.HasRetryAfter {
		return
	}
	s.rateMu.Lock()
	fn := s.onRate
	s.rateMu.Unlock()
	if fn != nil {
		fn(owner, rate)
	}
}

func splitRepo(full string) (owner, name string, err error) {
	if strings.Count(full, "/") != 1 {
		return "", "", fmt.Errorf("ingest: repo %q must be owner/name", full)
	}
	owner, name, _ = strings.Cut(full, "/")
	if owner == "" || name == "" || owner == "." || owner == ".." || name == "." || name == ".." {
		return "", "", fmt.Errorf("ingest: repo %q must be owner/name", full)
	}
	return owner, name, nil
}

func repoKey(owner, name string) string {
	return strings.ToLower(owner) + "/" + strings.ToLower(name)
}

func subjectOf(repo string, pr int64) string {
	return fmt.Sprintf("%s#%d", repo, pr)
}

func digestOfBytes(data []byte) blob.Digest { return blob.DigestOf(data) }

func (s *Service) token(ctx context.Context, owner, name string) (string, error) {
	key := repoKey(owner, name)
	s.tokenMu.Lock()
	if tok, ok := s.tokenCache[key]; ok && s.now().Before(tok.ExpiresAt.Add(-5*time.Minute)) {
		s.tokenMu.Unlock()
		return tok.Token, nil
	}
	s.tokenMu.Unlock()
	tok, err := s.tokens.Mint(ctx, owner+"/"+name)
	if err != nil {
		return "", err
	}
	s.tokenMu.Lock()
	s.tokenCache[key] = tok
	s.tokenMu.Unlock()
	return tok.Token, nil
}

func (s *Service) installation(ctx context.Context, owner, name string) (*gh.InstallationClient, error) {
	tok, err := s.token(ctx, owner, name)
	if err != nil {
		return nil, err
	}
	return s.github.InstallationClient(tok)
}

func (s *Service) latestPolicy(ctx context.Context) (policyHash string, policy engine.Policy, err error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", engine.Policy{}, fmt.Errorf("ingest: begin policy read: %w", err)
	}
	defer tx.Rollback(context.Background())
	policy, hash, err := facts.LatestPolicy(ctx, tx, s.org)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return "", engine.Policy{}, nil
		}
		return "", engine.Policy{}, err
	}
	return hash, policy, nil
}

func (s *Service) latestInput(ctx context.Context, repo string, pr int64) (facts.PRInput, bool, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts.PRInput{}, false, fmt.Errorf("ingest: begin input read: %w", err)
	}
	defer tx.Rollback(context.Background())
	in, err := facts.LatestInput(ctx, tx, s.org, repo, pr)
	if err != nil {
		if errors.Is(err, facts.ErrNotFound) {
			return facts.PRInput{}, false, nil
		}
		return facts.PRInput{}, false, err
	}
	return in, true, nil
}

// IngestPR ingests one PR from API truth. Passes are serialized per PR in
// process. A closed or merged PR is a no-op.
func (s *Service) IngestPR(ctx context.Context, repo string, pr int64) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	if pr <= 0 {
		return errors.New("ingest: pull number must be positive")
	}
	unlock := s.locks.lock(repoKey(owner, name) + "#" + fmt.Sprintf("%d", pr))
	defer unlock()

	for attempt := 0; attempt < 4; attempt++ {
		res, err := s.buildAttempt(ctx, owner, name, pr)
		if err != nil {
			return err
		}
		if res == nil {
			return nil
		}
		ic, err := s.installation(ctx, res.Owner, res.Name)
		if err != nil {
			return err
		}
		fresh, err := ic.GetPull(ctx, res.Owner, res.Name, pr)
		s.observe(res.Owner, fresh.Rate)
		if err != nil {
			return fmt.Errorf("ingest: re-read pull: %w", err)
		}
		if fresh.Pull.State != "open" {
			return nil
		}
		if fresh.Pull.Head.SHA != res.Snapshot.Head ||
			fresh.Pull.Base.SHA != res.Snapshot.Base ||
			fresh.Pull.Base.Ref != res.Snapshot.BaseRef ||
			fresh.Pull.ChangedFiles != res.Changed ||
			fresh.Pull.BaseRepo.ID != res.RepoID {
			continue
		}
		return s.persist(ctx, res)
	}
	return fmt.Errorf("%w: head, base or file count moved during ingest", ErrRetryable)
}

func (s *Service) persist(ctx context.Context, res *BuildResult) error {
	digests := make([]string, 0, len(res.Pending))
	for k := range res.Pending {
		digests = append(digests, k)
	}
	sort.Strings(digests)
	for _, hexDigest := range digests {
		d, err := blob.ParseDigest(hexDigest)
		if err != nil {
			return err
		}
		if got, err := s.blobs.Put(ctx, s.org, res.Pending[hexDigest]); err != nil {
			return fmt.Errorf("ingest: store blob %s: %w", hexDigest, err)
		} else if got != d {
			return errors.New("ingest: blob digest changed while storing")
		}
	}
	manifestDigest, err := s.blobs.Put(ctx, s.org, res.ManifestJS)
	if err != nil {
		return fmt.Errorf("ingest: store manifest: %w", err)
	}
	if manifestDigest.Hex() != res.Input.InputHash {
		return errors.New("ingest: manifest digest does not match input hash")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("ingest: begin append: %w", err)
	}
	defer tx.Rollback(context.Background())
	// Lock the org head before reading the latest facts so concurrent passes
	// serialize and duplicate deliveries append nothing.
	var headSeq int64
	var headHash []byte
	var writer string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, s.org).
		Scan(&headSeq, &headHash, &writer); err != nil {
		return fmt.Errorf("ingest: lock head: %w", err)
	}
	sameSnap := false
	if prev, err := facts.LatestSnapshot(ctx, tx, s.org, res.Snapshot.Repo, res.Snapshot.PR); err == nil {
		a, e1 := jcs.Marshal(prev)
		b, e2 := jcs.Marshal(res.Snapshot)
		sameSnap = e1 == nil && e2 == nil && bytes.Equal(a, b)
	} else if !errors.Is(err, facts.ErrNotFound) {
		return err
	}
	sameInput := false
	if prev, err := facts.LatestInput(ctx, tx, s.org, res.Input.Repo, res.Input.PR); err == nil {
		a, e1 := jcs.Marshal(prev)
		b, e2 := jcs.Marshal(res.Input)
		sameInput = e1 == nil && e2 == nil && bytes.Equal(a, b)
	} else if !errors.Is(err, facts.ErrNotFound) {
		return err
	}
	if res.RepoID <= 0 {
		return errors.New("ingest: missing base repo id")
	}
	identityCurrent, err := facts.RepoIdentityCurrent(ctx, tx, s.org, res.Name, res.RepoID)
	if err != nil {
		return fmt.Errorf("ingest: load repo identity: %w", err)
	}
	identityNeeded := !identityCurrent
	if sameSnap && sameInput && !identityNeeded {
		return nil
	}
	drafts := make([]events.Draft, 0, 3)
	if identityNeeded {
		d, err := keys.DraftRepoIdentified(ActorIngest, facts.RepoIdentified{ID: res.RepoID, Name: res.Name})
		if err != nil {
			return fmt.Errorf("ingest: repo.identified: %w", err)
		}
		drafts = append(drafts, d)
	}
	if !sameSnap || !sameInput {
		drafts = append(drafts, snapshotDraft(res.Snapshot), inputDraft(res.Input))
	}
	if _, err := s.log.Append(ctx, tx, s.org, drafts...); err != nil {
		return fmt.Errorf("ingest: append facts: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("ingest: commit facts: %w", err)
	}
	return nil
}

// repoIdentityCurrent reports whether the latest verified repo.identified
// event for name (case-insensitive) names id and the latest verified
// repo.identified event for id names name (case-insensitive).
func (s *Service) repoIdentityCurrent(ctx context.Context, name string, id int64) (bool, error) {
	if id <= 0 {
		return false, nil
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return false, fmt.Errorf("ingest: begin repo identity read: %w", err)
	}
	defer tx.Rollback(context.Background())
	return facts.RepoIdentityCurrent(ctx, tx, s.org, name, id)
}

// readLatestSnapshot reads the latest snapshot for reconcile comparisons.
func (s *Service) readLatestFacts(ctx context.Context, repo string, pr int64) (facts.PRSnapshot, facts.PRInput, string, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts.PRSnapshot{}, facts.PRInput{}, "", err
	}
	defer tx.Rollback(context.Background())
	snap, snapErr := facts.LatestSnapshot(ctx, tx, s.org, repo, pr)
	if snapErr != nil && !errors.Is(snapErr, facts.ErrNotFound) {
		return facts.PRSnapshot{}, facts.PRInput{}, "", snapErr
	}
	in, inErr := facts.LatestInput(ctx, tx, s.org, repo, pr)
	if inErr != nil && !errors.Is(inErr, facts.ErrNotFound) {
		return facts.PRSnapshot{}, facts.PRInput{}, "", inErr
	}
	_, policyHash, err := facts.LatestPolicy(ctx, tx, s.org)
	if err != nil && !errors.Is(err, facts.ErrNotFound) {
		return facts.PRSnapshot{}, facts.PRInput{}, "", err
	}
	if errors.Is(snapErr, facts.ErrNotFound) {
		snap = facts.PRSnapshot{}
	}
	if errors.Is(inErr, facts.ErrNotFound) {
		in = facts.PRInput{}
	}
	return snap, in, policyHash, nil
}
