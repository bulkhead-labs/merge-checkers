package play

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// safetyNet only stops a test whose condition never comes true. No assertion
// depends on it, so it is far longer than any machine needs.
const safetyNet = 60 * time.Second

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), safetyNet)
	t.Cleanup(cancel)
	return ctx
}

func waitForCondition(t *testing.T, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(safetyNet)
	for !fn() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// waitOutput waits until the runner behind done has printed want.
func waitOutput(t *testing.T, out *syncBuffer, done <-chan error, want string) {
	t.Helper()
	waitForCondition(t, "output "+want, func() bool {
		if strings.Contains(out.String(), want) {
			return true
		}
		wantRunning(t, out, done)
		return false
	})
}

func wantRunning(t *testing.T, out *syncBuffer, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		t.Fatalf("runner ended early: %v\n%s", err, out.String())
	default:
	}
}

// syncBuffer is runner output a test can read while the runner still writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitCountCtx counts how often waitEvents looked at the log and went back to
// waiting. It only means that for a stage that makes no requests.
type waitCountCtx struct {
	context.Context
	waits atomic.Int64
}

func (c *waitCountCtx) Done() <-chan struct{} {
	c.waits.Add(1)
	return c.Context.Done()
}

// waitForWaits waits until the stage behind done went back to waiting n times.
func (c *waitCountCtx) waitForWaits(t *testing.T, done <-chan error, n int64) {
	t.Helper()
	waitForCondition(t, "the stage to wait", func() bool {
		select {
		case err := <-done:
			t.Fatalf("stage ended instead of waiting: %v", err)
		default:
		}
		return c.waits.Load() >= n
	})
}

// githubLog records the requests to ghfake that tests wait on.
type githubLog struct {
	mu        sync.Mutex
	merges    []time.Time
	runsReads int
}

func (l *githubLog) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		switch {
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/merge"):
			l.merges = append(l.merges, time.Now())
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/check-runs"):
			l.runsReads++
		}
		l.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// mergeAttempts returns when each merge request arrived.
func (l *githubLog) mergeAttempts() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.merges...)
}

func (l *githubLog) checkRunReads() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.runsReads
}
