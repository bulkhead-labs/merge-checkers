package ingest

import (
	"errors"
	"math/rand"
	"strings"
	"sync"
	"time"

	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
)

type rateGate struct {
	mu      sync.Mutex
	clock   func() time.Time
	floor   int
	paused  map[string]time.Time // owner bucket -> paused until
	backoff map[string]*repoBackoff
}

type repoBackoff struct {
	attempts int
	paused   time.Time
}

func newRateGate(clock func() time.Time, floor int) *rateGate {
	if clock == nil {
		clock = time.Now
	}
	if floor <= 0 {
		floor = 50
	}
	return &rateGate{
		clock:   clock,
		floor:   floor,
		paused:  map[string]time.Time{},
		backoff: map[string]*repoBackoff{},
	}
}

func ownerKey(owner string) string { return strings.ToLower(owner) }

func clampPause(now, until time.Time) time.Time {
	max := now.Add(time.Hour)
	if until.After(max) {
		return max
	}
	if until.Before(now) {
		return now
	}
	return until
}

func (g *rateGate) observe(owner string, r gh.Rate) {
	if g == nil {
		return
	}
	now := g.clock()
	until := now
	if r.HasRemaining && r.Remaining < g.floor && !r.Reset.IsZero() {
		if t := clampPause(now, r.Reset); t.After(until) {
			until = t
		}
	}
	if r.HasRetryAfter && r.RetryAfter > 0 {
		if t := clampPause(now, now.Add(r.RetryAfter)); t.After(until) {
			until = t
		}
	}
	if until.After(now) {
		g.mu.Lock()
		key := ownerKey(owner)
		if until.After(g.paused[key]) {
			g.paused[key] = until
		}
		g.mu.Unlock()
	}
}

func (g *rateGate) observeError(owner string, err error) {
	if g == nil {
		return
	}
	var rl *gh.RateLimitError
	if !errors.As(err, &rl) {
		return
	}
	now := g.clock()
	until := now.Add(time.Minute)
	if rl.HasRetryAfter && rl.RetryAfter > 0 {
		if t := now.Add(rl.RetryAfter); t.After(until) {
			until = t
		}
	}
	if !rl.Rate.Reset.IsZero() && rl.Rate.Reset.After(now) {
		if rl.Rate.Reset.After(until) {
			until = rl.Rate.Reset
		}
	}
	until = clampPause(now, until)
	g.mu.Lock()
	key := ownerKey(owner)
	if until.After(g.paused[key]) {
		g.paused[key] = until
	}
	g.mu.Unlock()
}

func (g *rateGate) isPaused(owner string) bool {
	if g == nil {
		return false
	}
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.paused[ownerKey(owner)].After(now)
}

func (g *rateGate) repoPaused(repo string) bool {
	if g == nil {
		return false
	}
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	b := g.backoff[strings.ToLower(repo)]
	return b != nil && b.paused.After(now)
}

func (g *rateGate) noteBackoff(repo string) {
	if g == nil {
		return
	}
	now := g.clock()
	g.mu.Lock()
	defer g.mu.Unlock()
	key := strings.ToLower(repo)
	b := g.backoff[key]
	if b == nil {
		b = &repoBackoff{}
		g.backoff[key] = b
	}
	b.attempts++
	base := time.Second << uint(minInt(b.attempts-1, 9))
	if base > 5*time.Minute {
		base = 5 * time.Minute
	}
	jitter := time.Duration(0)
	if base > 0 {
		jitter = time.Duration(rand.Int63n(int64(base/2) + 1))
	}
	b.paused = now.Add(base + jitter)
}

func (g *rateGate) resetBackoff(repo string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	delete(g.backoff, strings.ToLower(repo))
	g.mu.Unlock()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func isBackoffError(err error) bool {
	if err == nil {
		return false
	}
	var rl *gh.RateLimitError
	if errors.As(err, &rl) {
		return false
	}
	var se *gh.StatusError
	if errors.As(err, &se) {
		return se.Status >= 500
	}
	return true
}
