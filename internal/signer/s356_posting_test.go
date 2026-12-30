package signer

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

// s356Lossy is an s356Env whose GitHub creates the check run but whose answer
// never arrives while lose is set.
type s356Lossy struct {
	*s356Env
	lose atomic.Bool
}

func newS356Lossy(t *testing.T) *s356Lossy {
	l := &s356Lossy{}
	l.s356Env = newS356Env(t, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if l.lose.Load() && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/check-runs") {
				next.ServeHTTP(httptest.NewRecorder(), r)
				http.Error(w, `{"message":"lost"}`, http.StatusBadGateway)
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	return l
}

// loseSuccess settles req so that GitHub shows a success the signer never
// recorded. With restart the signer then forgets everything it had in memory, as
// it does when it stops between posting and recording.
func (l *s356Lossy) loseSuccess(req SettleRequest, title string, restart bool) {
	l.t.Helper()
	l.lose.Store(true)
	if apiErr := l.settle(req); apiErr == nil || apiErr.Status < 500 {
		l.t.Fatalf("settle with a lost answer = %v, want an error the job retries", apiErr)
	}
	l.lose.Store(false)
	l.wantLatest(l.head, "success", title)
	for _, f := range l.signerSettledFacts() {
		if f["conclusion"] == "success" {
			l.t.Fatal("the lost success was recorded")
		}
	}
	if restart {
		service, err := NewService(l.signerPool, l.appClient, nil)
		if err != nil {
			l.t.Fatal(err)
		}
		l.service = service
	}
}

// moveOn makes every decision on the commit out of date.
func (e *s356Env) moveOn() {
	e.t.Helper()
	e.seedSnapshot(defaultSnapshot("app", 1, strings.Repeat("7", 40), e.base))
}

// staleSettles settles an out-of-date decision three times and wants one failure
// posted: it must end.
func (e *s356Env) staleSettles(req SettleRequest, title string) {
	e.t.Helper()
	before := len(e.runs(e.head, true))
	for range 3 {
		if apiErr := e.settle(req); apiErr == nil || apiErr.Status != 409 {
			e.t.Fatalf("stale settle = %v, want 409", apiErr)
		}
	}
	e.wantLatest(e.head, "failure", title)
	if n := len(e.runs(e.head, true)) - before; n != 1 {
		e.t.Errorf("three stale settles posted %d check runs, want 1", n)
	}
}

func (e *s356Env) types() []string {
	e.t.Helper()
	rows, err := e.adminPool.Query(context.Background(), `SELECT type FROM public.events WHERE writer='mc_signer' ORDER BY seq`)
	if err != nil {
		e.t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// GitHub got a success, but the answer was lost or the signer stopped before it
// recorded it. Whatever the log said about the check before, a deny takes the
// success away after the PR moved on.
func TestS356_17_UnrecordedSuccessNeverSurvivesADeny(t *testing.T) {
	for _, restart := range []bool{false, true} {
		name := "lost answer"
		if restart {
			name = "restart"
		}
		t.Run(name+", nothing recorded before", func(t *testing.T) {
			l := newS356Lossy(t)
			req := l.decide(1, l.head, l.base, engine.VerdictPass)
			l.loseSuccess(req, "Approved", restart)
			l.deny(req)
			l.moveOn()
			l.staleSettles(req, "Denied")
		})
		t.Run(name+", a failure recorded before", func(t *testing.T) {
			l := newS356Lossy(t)
			req := l.decide(1, l.head, l.base, engine.VerdictDeny)
			if apiErr := l.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			now := s57Time(time.Now().Unix())
			l.release(req, "", now, now.Unix()+600)
			l.loseSuccess(req, "Released", restart)
			l.deny(req)
			l.moveOn()
			l.staleSettles(req, "Denied")
		})
		// The failure recorded after the deny says nothing about a success that
		// came after it. The app hasn't recorded that pass either.
		t.Run(name+", released after the deny", func(t *testing.T) {
			l := newS356Lossy(t)
			req := l.decide(1, l.head, l.base, engine.VerdictPass)
			id := l.deny(req)
			if apiErr := l.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			now := s57Time(time.Now().Unix())
			l.release(req, id, now, now.Unix()+600)
			l.loseSuccess(req, "Released, overrules a deny", restart)
			l.moveOn()
			// The release still counts, so its success may stay.
			if apiErr := l.settle(req); apiErr == nil || apiErr.Status != 409 {
				t.Fatalf("stale settle = %v, want 409", apiErr)
			}
			l.wantLatest(l.head, "success", "Released, overrules a deny")
			l.revokeKey()
			l.staleSettles(req, "Error")
		})
		// The decision is still current and comes out exactly as it did before
		// the release, which has expired.
		t.Run(name+", same failure as before", func(t *testing.T) {
			l := newS356Lossy(t)
			req := l.decide(1, l.head, l.base, engine.VerdictPass)
			id := l.deny(req)
			if apiErr := l.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			now := s57Time(time.Now().Unix())
			l.release(req, id, now, now.Unix()+2)
			l.loseSuccess(req, "Released, overrules a deny", restart)
			time.Sleep(time.Until(now.Add(3100 * time.Millisecond)))
			for range 2 {
				if apiErr := l.settle(req); apiErr != nil {
					t.Fatal(apiErr)
				}
			}
			l.wantLatest(l.head, "failure", "Denied")
			if n := len(l.runs(l.head, true)); n != 3 {
				t.Errorf("check runs = %d, want 3", n)
			}
		})
	}
}

// A release overrules the deny, but the PR moves on before the signer posts it.
// The success from before the deny can't be told from it, so it goes.
func TestS356_6_ReleaseNeverPostedKeepsNoOlderSuccess(t *testing.T) {
	e := newS356Env(t, nil)
	req := e.decide(1, e.head, e.base, engine.VerdictPass)
	if apiErr := e.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	id := e.deny(req)
	now := s57Time(time.Now().Unix())
	e.release(req, id, now, now.Unix()+600)
	e.moveOn()
	e.staleSettles(req, "Denied")
}

// The signer writes down that it is about to post a success, once per post, and
// only when the org has a deny.
func TestS356_17_SuccessIsWrittenDownBeforeItIsPosted(t *testing.T) {
	l := newS356Lossy(t)
	req := l.decide(1, l.head, l.base, engine.VerdictPass)
	if apiErr := l.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	want := []string{facts.TypeSignerSettled}
	if got := l.types(); !slices.Equal(got, want) {
		t.Fatalf("without a deny the signer wrote %v, want %v", got, want)
	}
	id := l.deny(req)
	if apiErr := l.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	now := s57Time(time.Now().Unix())
	l.release(req, id, now, now.Unix()+600)
	l.lose.Store(true)
	for range 3 {
		if apiErr := l.settle(req); apiErr == nil {
			t.Fatal("settle with a lost answer succeeded")
		}
	}
	want = append(want, facts.TypeSignerSettled, facts.TypeSignerPosting)
	if got := l.types(); !slices.Equal(got, want) {
		t.Errorf("after three lost answers the signer wrote %v, want %v", got, want)
	}
	l.lose.Store(false)
	for range 2 {
		if apiErr := l.settle(req); apiErr != nil {
			t.Fatal(apiErr)
		}
	}
	want = append(want, facts.TypeSignerSettled)
	if got := l.types(); !slices.Equal(got, want) {
		t.Errorf("after the answer arrived the signer wrote %v, want %v", got, want)
	}
}

// s356DuringSettle runs fn once after a settle has read the log.
type s356DuringSettle struct {
	WebAuthnVerifier
	fn func()
}

func (v *s356DuringSettle) VerifyReleases(ctx context.Context, tx pgx.Tx, org, id string, records []facts.ReleaseRecord) ([]engine.Release, error) {
	if fn := v.fn; fn != nil {
		v.fn = nil
		fn()
	}
	return v.WebAuthnVerifier.VerifyReleases(ctx, tx, org, id, records)
}

// A deny lands after a settle has read the log and before it is about to post.
func TestS356_12_DenyWhileASettleIsRunning(t *testing.T) {
	during := func(e *s356Env, fn func()) {
		service, err := NewService(e.signerPool, e.appClient, &s356DuringSettle{fn: fn})
		if err != nil {
			e.t.Fatal(err)
		}
		e.service = service
	}
	for name, covers := range map[string]func(e *s356Env, req SettleRequest, other SettleRequest){
		"the org's first deny": func(e *s356Env, req, _ SettleRequest) { e.deny(req) },
		"a later deny":         func(e *s356Env, req, _ SettleRequest) { e.deny(req) },
		"a denied PR moves to the commit": func(e *s356Env, req, _ SettleRequest) {
			e.seedSnapshot(defaultSnapshot("app", 2, req.Head, req.Base))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newS356Env(t, nil)
			other := e.decide(2, strings.Repeat("5", 40), e.base, engine.VerdictPass)
			if name != "the org's first deny" {
				e.deny(other)
			}
			req := e.decide(1, e.head, e.base, engine.VerdictPass)
			during(e, func() { covers(e, req, other) })
			if apiErr := e.settle(req); apiErr == nil || apiErr.Status != 500 {
				t.Fatalf("settle = %v, want an error the job retries", apiErr)
			}
			if got := e.types(); len(got) != 0 {
				t.Errorf("the signer wrote %v", got)
			}
			if apiErr := e.settle(req); apiErr != nil {
				t.Fatal(apiErr)
			}
			e.wantLatest(e.head, "failure", "Denied")
			e.assertNoSuccessEver(e.head)
		})
	}
}

// A deny lands when the success is already on its way to GitHub. Whether or not
// its answer arrives, the next settle takes it away.
func TestS356_12_DenyWhileASuccessIsOnItsWay(t *testing.T) {
	for _, first := range []bool{true, false} {
		for _, lost := range []bool{true, false} {
			t.Run(fmt.Sprintf("first deny %v, answer lost %v", first, lost), func(t *testing.T) {
				var onPost func()
				e := newS356Env(t, func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if onPost == nil || r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/check-runs") {
							next.ServeHTTP(w, r)
							return
						}
						onPost()
						onPost = nil
						if lost {
							next.ServeHTTP(httptest.NewRecorder(), r)
							http.Error(w, `{"message":"lost"}`, http.StatusBadGateway)
							return
						}
						next.ServeHTTP(w, r)
					})
				})
				if !first {
					e.deny(e.decide(2, strings.Repeat("5", 40), e.base, engine.VerdictPass))
				}
				req := e.decide(1, e.head, e.base, engine.VerdictPass)
				onPost = func() { e.deny(req) }
				if apiErr := e.settle(req); (apiErr != nil) != lost {
					t.Fatalf("settle = %v", apiErr)
				}
				e.wantLatest(e.head, "success", "Approved")
				e.moveOn()
				e.staleSettles(req, "Denied")
			})
		}
	}
}

// A lost answer is remembered without a deny too, for as long as the signer runs.
func TestS356_17_LostAnswerIsPostedOverWithoutADeny(t *testing.T) {
	l := newS356Lossy(t)
	req := l.decide(1, l.head, l.base, engine.VerdictDeny)
	if apiErr := l.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	now := s57Time(time.Now().Unix())
	l.release(req, "", now, now.Unix()+2)
	l.loseSuccess(req, "Released", false)
	time.Sleep(time.Until(now.Add(3100 * time.Millisecond)))
	if apiErr := l.settle(req); apiErr != nil {
		t.Fatal(apiErr)
	}
	l.wantLatest(l.head, "failure", "Held")
}

// Settles for one check run one at a time however the repository is spelled,
// because GitHub has one check for all spellings.
func TestS356_12_OneSettleAtATimeForEverySpelling(t *testing.T) {
	e := newS356Env(t, nil)
	k, id := decisionFor(e.policy, "App", 1, e.head, e.base)
	unlock := e.service.locks.lock("acme\x00app\x00" + e.head + "\x00main")
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.service.Settle(context.Background(), settleReq(k, id, 1))
	}()
	select {
	case <-done:
		t.Error("a settle ran while another one held the check")
	case <-time.After(300 * time.Millisecond):
	}
	unlock()
	<-done
}
