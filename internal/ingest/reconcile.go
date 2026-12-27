package ingest

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
)

// ReconcilerOptions configures the PR reconciler.
type ReconcilerOptions struct {
	Service   *Service
	Repos     []string
	Clock     func() time.Time
	Interval  time.Duration
	RateFloor int
}

type cachedPulls struct {
	etag  string
	pulls []gh.Pull
}

// Reconciler lists open PRs with ETags and ingests any missing, moved or
// policy-stale PR. It respects rate-limit headers and backs off on 5xx.
type Reconciler struct {
	svc      *Service
	repos    []string
	clock    func() time.Time
	interval time.Duration
	gate     *rateGate

	mu     sync.Mutex
	cache  map[string]cachedPulls
	failed map[string]bool
}

// NewReconciler builds a Reconciler.
func NewReconciler(opts ReconcilerOptions) (*Reconciler, error) {
	if opts.Service == nil {
		return nil, errors.New("ingest: service is required")
	}
	if opts.Service.clock == nil {
		return nil, errors.New("ingest: service clock is required")
	}
	repos := make([]string, 0, len(opts.Repos))
	for _, full := range opts.Repos {
		owner, name, err := splitRepo(full)
		if err != nil {
			return nil, err
		}
		repos = append(repos, owner+"/"+name)
	}
	clock := opts.Clock
	if clock == nil {
		clock = opts.Service.clock
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = 60 * time.Second
	}
	r := &Reconciler{
		svc:      opts.Service,
		repos:    repos,
		clock:    clock,
		interval: interval,
		gate:     newRateGate(clock, opts.RateFloor),
		cache:    map[string]cachedPulls{},
		failed:   map[string]bool{},
	}
	opts.Service.SetRateObserver(func(owner string, rate gh.Rate) {
		r.gate.observe(owner, rate)
	})
	return r, nil
}

// Run ticks the reconciler until ctx is cancelled.
func (r *Reconciler) Run(ctx context.Context) error {
	ticker := time.NewTicker(r.interval)
	defer ticker.Stop()
	for {
		_ = r.Tick(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// Tick reconciles every configured repo once.
func (r *Reconciler) Tick(ctx context.Context) error {
	var errs []error
	for _, repo := range r.repos {
		if err := r.tickRepo(ctx, repo); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", repo, err))
		}
	}
	return errors.Join(errs...)
}

// TickRepo reconciles one configured repo once (used by push triggers).
func (r *Reconciler) TickRepo(ctx context.Context, repo string) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	want := repoKey(owner, name)
	for _, configured := range r.repos {
		co, cn, _ := splitRepo(configured)
		if repoKey(co, cn) == want {
			return r.tickRepo(ctx, configured)
		}
	}
	return nil
}

func (r *Reconciler) tickRepo(ctx context.Context, repo string) error {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return err
	}
	if r.gate.isPaused(owner) {
		return nil
	}
	if r.gate.repoPaused(repo) {
		return nil
	}
	ic, err := r.svc.installation(ctx, owner, name)
	if err != nil {
		if isBackoffError(err) {
			r.gate.noteBackoff(repo)
		}
		return fmt.Errorf("ingest: reconcile client: %w", err)
	}
	r.mu.Lock()
	cached := r.cache[repoKey(owner, name)]
	r.mu.Unlock()

	res, listErr := ic.ListOpenPulls(ctx, owner, name, cached.etag)
	r.svc.observe(owner, res.Rate)
	if listErr != nil {
		var rl *gh.RateLimitError
		if errors.As(listErr, &rl) {
			r.gate.observeError(owner, listErr)
			return nil
		}
		if isBackoffError(listErr) {
			r.gate.noteBackoff(repo)
		}
		return fmt.Errorf("ingest: list open pulls: %w", listErr)
	}
	r.gate.resetBackoff(repo)
	if r.gate.isPaused(owner) {
		return nil
	}
	pulls := res.Pulls
	if res.NotModified {
		if cached.pulls == nil && len(pulls) == 0 {
			// A 304 without a cache has nothing to reuse.
			return nil
		}
		pulls = cached.pulls
	} else {
		r.mu.Lock()
		r.cache[repoKey(owner, name)] = cachedPulls{etag: res.ETag, pulls: res.Pulls}
		r.mu.Unlock()
	}
	for _, pull := range pulls {
		if r.gate.isPaused(owner) {
			break
		}
		pullOwner, pullName := pull.BaseRepo.Owner, pull.BaseRepo.Name
		if pullOwner == "" || pullName == "" {
			pullOwner, pullName = owner, name
		}
		full := pullOwner + "/" + pullName
		failKey := repoKey(pullOwner, pullName) + "#" + fmtInt(pull.Number)

		snap, in, policyHash, err := r.svc.readLatestFacts(ctx, pullName, pull.Number)
		if err != nil {
			r.mu.Lock()
			r.failed[failKey] = true
			r.mu.Unlock()
			return fmt.Errorf("ingest: read facts for %s#%d: %w", pullName, pull.Number, err)
		}
		identityCurrent, err := r.svc.repoIdentityCurrent(ctx, pullName, pull.BaseRepo.ID)
		if err != nil {
			r.mu.Lock()
			r.failed[failKey] = true
			r.mu.Unlock()
			return fmt.Errorf("ingest: repo identity for %s#%d: %w", pullName, pull.Number, err)
		}
		r.mu.Lock()
		failedBefore := r.failed[failKey]
		r.mu.Unlock()
		needs := failedBefore || !identityCurrent ||
			snap.Repo == "" || snap.Head != pull.Head.SHA || snap.Base != pull.Base.SHA || snap.BaseRef != pull.Base.Ref ||
			in.Repo == "" || in.Head != pull.Head.SHA || in.Base != pull.Base.SHA || in.BaseRef != pull.Base.Ref || in.InputHash == ""
		if !needs && in.InputHash != "" {
			manifestPolicy, ok, err := r.manifestPolicyHash(ctx, in.InputHash)
			if err != nil {
				return err
			}
			if !ok || manifestPolicy != policyHash {
				needs = true
			}
		}
		if !needs {
			continue
		}
		if err := r.svc.IngestPR(ctx, full, pull.Number); err != nil {
			r.mu.Lock()
			r.failed[failKey] = true
			r.mu.Unlock()
			// One failing PR must not block the others; the failed flag makes
			// the next tick retry it.
			continue
		}
		r.mu.Lock()
		delete(r.failed, failKey)
		r.mu.Unlock()
	}
	return nil
}

func (r *Reconciler) manifestPolicyHash(ctx context.Context, inputHash string) (string, bool, error) {
	d, err := blob.ParseDigest(inputHash)
	if err != nil {
		return "", false, nil
	}
	raw, err := r.svc.blobs.Get(ctx, r.svc.org, d)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) {
			return "", false, nil
		}
		return "", false, err
	}
	m, err := prinput.DecodeManifest(raw)
	if err != nil {
		return "", false, nil
	}
	return m.PolicyHash, true, nil
}
