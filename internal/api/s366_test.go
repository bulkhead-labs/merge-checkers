package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
)

func s366Item(t *testing.T, e *s256Env, pr int64) apigen.PRSummary {
	t.Helper()
	list := e.list(api.ListPRsParams{Limit: 100})
	for _, item := range list.Items {
		if item.Number == pr {
			return item
		}
	}
	t.Fatalf("PR %d is not listed", pr)
	return apigen.PRSummary{}
}

func s366Outdated(item apigen.PRSummary) string {
	if item.OutdatedBy == nil {
		return "<nil>"
	}
	return string(*item.OutdatedBy)
}

func s366Released(item apigen.PRSummary) string {
	if item.ReleasedBy == nil {
		return "<nil>"
	}
	return strings.Join(*item.ReleasedBy, ",")
}

func s366Denied(item apigen.PRSummary) string {
	if item.DeniedBy == nil {
		return "<nil>"
	}
	reason := "<nil>"
	if item.DeniedBy.Reason != nil {
		reason = *item.DeniedBy.Reason
	}
	return fmt.Sprintf("%s|%d|%s", strings.Join(item.DeniedBy.People, ","), item.DeniedBy.Needed, reason)
}

func s366CheckOutdatedAgrees(t *testing.T, e *s256Env, pr int64, item apigen.PRSummary) {
	t.Helper()
	detail := e.detail(pr)
	if detail.Current != (item.OutdatedBy == nil) {
		t.Errorf("PR %d: getPR current=%v, outdated_by=%s", pr, detail.Current, s366Outdated(item))
	}
}

type s366Want struct {
	outdated, released, denied, passes, denyState, status string
}

func s366WantRow(e *s256Env, released []string, deniedPeople []string, needed int, reason *string, passes, denyState, status string) s366Want {
	w := s366Want{
		outdated:  "<nil>",
		released:  "<nil>",
		denied:    "<nil>",
		passes:    passes,
		denyState: denyState,
		status:    status,
	}
	if released != nil {
		w.released = strings.Join(released, ",")
	}
	if deniedPeople != nil {
		r := "<nil>"
		if reason != nil {
			r = *reason
		}
		w.denied = fmt.Sprintf("%s|%d|%s", strings.Join(deniedPeople, ","), needed, r)
	}
	return w
}

func s366Str(s string) *string { return &s }

// TestS_366_1_ListFields checks outdated_by, released_by and denied_by in each
// state the list can show.
func TestS_366_1_ListFields(t *testing.T) {
	cases := []struct {
		name string
		env  func(t *testing.T) (*s256Env, int64, s366Want)
	}{
		{
			name: "held",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{})
				e.seed(1, decisionSeed{})
				return e, 1, s366WantRow(e, nil, nil, 0, nil, "false", "none", "held")
			},
		},
		{
			name: "pending",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{})
				e.seed(1, decisionSeed{Outcome: engine.OutcomePending, VerdictKind: engine.VerdictGrey})
				return e, 1, s366WantRow(e, nil, nil, 0, nil, "false", "none", "pending")
			},
		},
		{
			name: "checks running",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{})
				e.seed(1, decisionSeed{SkipVerdict: true, SkipRecorded: true})
				return e, 1, s366WantRow(e, nil, nil, 0, nil, "null", "none", "deciding")
			},
		},
		{
			name: "released by one",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{})
				id := e.seed(1, decisionSeed{InitiatorsComplete: true})
				if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
					t.Fatal(err)
				}
				e.combine(id)
				return e, 1, s366WantRow(e, []string{e.alice.personID}, nil, 0, nil, "true", "none", "held")
			},
		},
		{
			name: "released by two",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{policy: func(p *engine.Policy, _, _ string) {
					p.Release.Required = 2
				}})
				id := e.seed(1, decisionSeed{InitiatorsComplete: true})
				req := e.request(id)
				if _, err := e.approve(e.aliceP, e.alice, req); err != nil {
					t.Fatal(err)
				}
				if _, err := e.approve(e.session(e.bob), e.bob, req); err != nil {
					t.Fatal(err)
				}
				e.combine(id)
				people := []string{e.alice.personID, e.bob.personID}
				slices.Sort(people)
				return e, 1, s366WantRow(e, people, nil, 0, nil, "true", "none", "held")
			},
		},
		{
			name: "released, then the releaser becomes an author",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{})
				id := e.seed(1, decisionSeed{InitiatorsComplete: true})
				if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
					t.Fatal(err)
				}
				e.combine(id)
				e.snapshot(1, func(s *facts.PRSnapshot) { s.Initiators = append(s.Initiators, s256Alice) })
				return e, 1, s366WantRow(e, []string{e.alice.personID}, nil, 0, nil, "true", "none", "held")
			},
		},
		{
			name: "overruled",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS386Env(t, 1, nil)
				id := e.seed(1, decisionSeed{InitiatorsComplete: true})
				e.deny(e.alice, id, s386Deny{reason: "wait for legal"})
				req := e.request(id)
				if _, err := e.approve(e.session(e.bob), e.bob, req); err != nil {
					t.Fatal(err)
				}
				// Before combine the record still says not passing, but the
				// judgement denyViews made already has the counted release.
				item := s366Item(t, e, 1)
				if item.Decision.DenyState != apigen.DenyStateOverruled || s366Released(item) != e.bob.personID {
					t.Errorf("overruled before combine: deny_state=%s released_by=%s", item.Decision.DenyState, s366Released(item))
				}
				e.combine(id)
				return e, 1, s366WantRow(e, []string{e.bob.personID}, []string{e.alice.personID}, 1, s366Str("wait for legal"), "true", "overruled", "held")
			},
		},
		{
			name: "denied by one with a reason",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS386Env(t, 1, nil)
				id := e.passed(1)
				e.deny(e.alice, id, s386Deny{reason: "wait for legal"})
				// The record follows the deny a moment later: passes is still
				// true while deny_state stops it, and released_by stays null.
				item := s366Item(t, e, 1)
				if item.Passes == nil || !*item.Passes || item.Decision.DenyState != apigen.DenyStateStops || item.ReleasedBy != nil {
					t.Errorf("denied before combine: passes=%s deny_state=%s released_by=%s",
						boolText(item.Passes), item.Decision.DenyState, s366Released(item))
				}
				e.combine(id)
				return e, 1, s366WantRow(e, nil, []string{e.alice.personID}, 1, s366Str("wait for legal"), "false", "stops", "approved")
			},
		},
		{
			name: "denied by two",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS386Env(t, 2, nil)
				id := e.passed(1)
				e.deny(e.alice, id, s386Deny{reason: "one"})
				e.deny(e.bob, id, s386Deny{reason: "two"})
				e.combine(id)
				people := []string{e.alice.personID, e.bob.personID}
				slices.Sort(people)
				return e, 1, s366WantRow(e, nil, people, 2, nil, "false", "stops", "approved")
			},
		},
		{
			name: "below",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS386Env(t, 2, nil)
				id := e.passed(1)
				e.deny(e.alice, id, s386Deny{reason: "only one"})
				return e, 1, s366WantRow(e, nil, []string{e.alice.personID}, 2, s366Str("only one"), "true", "below", "approved")
			},
		},
		{
			name: "held early with a later verdict",
			env: func(t *testing.T) (*s256Env, int64, s366Want) {
				e := newS256Env(t, s256Opts{policy: s256TwoChecks})
				id := e.seed(1, decisionSeed{InitiatorsComplete: true, SkipRecorded: true, VerdictKind: engine.VerdictDeny})
				e.combine(id)
				item := s366Item(t, e, 1)
				if item.Decision.Status != apigen.DecisionSummaryStatusHeld || item.Passes == nil || *item.Passes || item.ReleasedBy != nil {
					t.Errorf("held early: status=%s passes=%s released_by=%s", item.Decision.Status, boolText(item.Passes), s366Released(item))
				}
				e.verdict(id, "second", engine.VerdictPass)
				e.combine(id)
				if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
					t.Fatal(err)
				}
				e.combine(id)
				return e, 1, s366WantRow(e, []string{e.alice.personID}, nil, 0, nil, "true", "none", "held")
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, pr, want := tc.env(t)
			item := s366Item(t, e, pr)
			got := s366Want{
				outdated:  s366Outdated(item),
				released:  s366Released(item),
				denied:    s366Denied(item),
				passes:    boolText(item.Passes),
				denyState: string(item.Decision.DenyState),
				status:    string(item.Decision.Status),
			}
			if got != want {
				t.Errorf("row = %+v, want %+v", got, want)
			}
			s366CheckOutdatedAgrees(t, e, pr, item)
		})
	}
}

func TestS_366_1_OutdatedBy(t *testing.T) {
	cases := []struct {
		name string
		set  func(t *testing.T, e *s256Env)
		want string
	}{
		{"newer head", func(t *testing.T, e *s256Env) {
			e.snapshot(1, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("e", 40) })
		}, "pull_request"},
		{"newer base only", func(t *testing.T, e *s256Env) {
			e.snapshot(1, func(s *facts.PRSnapshot) { s.Base = strings.Repeat("c", 40) })
		}, "pull_request"},
		{"newer base ref only", func(t *testing.T, e *s256Env) {
			e.snapshot(1, func(s *facts.PRSnapshot) { s.BaseRef = "release" })
		}, "pull_request"},
		{"new rules", func(t *testing.T, e *s256Env) {
			e.newPolicy()
		}, "rules"},
		{"both changed, pull_request wins", func(t *testing.T, e *s256Env) {
			e.newPolicy()
			e.snapshot(1, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("e", 40) })
		}, "pull_request"},
		{"push away and back to the same commit", func(t *testing.T, e *s256Env) {
			e.snapshot(1, func(s *facts.PRSnapshot) { s.Head = strings.Repeat("e", 40) })
			if got := s366Outdated(s366Item(t, e, 1)); got != "pull_request" {
				t.Errorf("after pushing away outdated_by = %s, want pull_request", got)
			}
			e.snapshot(1, func(s *facts.PRSnapshot) {})
		}, "<nil>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newS256Env(t, s256Opts{})
			e.seed(1, decisionSeed{InitiatorsComplete: true})
			if got := s366Outdated(s366Item(t, e, 1)); got != "<nil>" {
				t.Fatalf("before the change outdated_by = %s, want <nil>", got)
			}
			tc.set(t, e)
			item := s366Item(t, e, 1)
			if got := s366Outdated(item); got != tc.want {
				t.Errorf("outdated_by = %s, want %s", got, tc.want)
			}
			s366CheckOutdatedAgrees(t, e, 1, item)
		})
	}
}

func TestS_366_1_AlteredReleaseChainInvalid(t *testing.T) {
	e := newS256Env(t, s256Opts{})
	id := e.seed(1, decisionSeed{InitiatorsComplete: true})
	if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
		t.Fatal(err)
	}
	e.combine(id)
	if item := s366Item(t, e, 1); s366Released(item) != e.alice.personID {
		t.Fatalf("released_by = %s, want %s", s366Released(item), e.alice.personID)
	}
	e.tamper("events", `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type=$1 AND subject=$2`, facts.TypeReleaseRecorded, id)
	for _, status := range []string{"", "held"} {
		_, err := e.svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 50, Status: status})
		if !errors.Is(err, api.ErrChainInvalid) {
			t.Errorf("listPRs %q after an altered release = %v, want ErrChainInvalid", status, err)
		}
	}
}

// s366QueryCounter counts every SQL statement the service runs.
type s366QueryCounter struct {
	mu    sync.Mutex
	count int
}

func (c *s366QueryCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	c.mu.Lock()
	c.count++
	c.mu.Unlock()
	return ctx
}

func (*s366QueryCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestS_366_1_QueryCountPerRow(t *testing.T) {
	const rows = 10
	e := newS256Env(t, s256Opts{limit: 2 * time.Minute})
	for pr := int64(1); pr <= rows; pr++ {
		id := e.seed(pr, decisionSeed{InitiatorsComplete: true})
		if _, err := e.approve(e.aliceP, e.alice, e.request(id)); err != nil {
			t.Fatal(err)
		}
		e.combine(id)
	}
	counter := &s366QueryCounter{}
	cfg := e.app.Config()
	cfg.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(e.ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	svc := api.NewServiceWithOptions(pool, api.Options{Now: e.clock.Now, Blobs: testBlobs(t, e.app)})
	list, err := svc.ListPRs(e.ctx, e.readP, api.ListPRsParams{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != rows {
		t.Fatalf("items = %d, want %d", len(list.Items), rows)
	}
	// Fixed: the page reads each row's verdicts, snapshot, input and recorded
	// facts (plus its release records), and never its findings, diff or content.
	// The fixed overhead covers the transaction, token check, policy and denies.
	const overhead, perRow = 30, 20
	if max := overhead + rows*perRow; counter.count > max {
		t.Errorf("ListPRs ran %d queries for %d released rows, want at most %d (%d per row + %d)", counter.count, rows, max, perRow, overhead)
	}
	t.Logf("ListPRs ran %d queries for %d released rows", counter.count, rows)
}

func s366Get(t *testing.T, ctx context.Context, url, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

// TestS_366_1_HTTPJSON checks the new fields on the wire, nulls included.
func TestS_366_1_HTTPJSON(t *testing.T) {
	e := newS256Env(t, s256Opts{})
	e.seed(1, decisionSeed{InitiatorsComplete: true})
	released := e.seed(2, decisionSeed{InitiatorsComplete: true})
	if _, err := e.approve(e.aliceP, e.alice, e.request(released)); err != nil {
		t.Fatal(err)
	}
	e.combine(released)
	token, err := apitest.IssueToken(e.ctx, e.app, "acme", api.ScopeRead, "s366", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv := apitest.NewServer(t, e.app, httpapi.Options{Now: e.clock.Now, Blobs: testBlobs(t, e.app)})
	defer srv.Close()
	code, body := s366Get(t, e.ctx, srv.URL+"/v1/prs", token)
	if code != http.StatusOK {
		t.Fatalf("GET /v1/prs = %d %s", code, body)
	}
	var raw struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(raw.Items))
	}
	for _, item := range raw.Items {
		for _, field := range []string{"outdated_by", "decided_in_pr", "released_by", "denied_by"} {
			if _, ok := item[field]; !ok {
				t.Errorf("item %v lacks explicit %s: %v", item["number"], field, item)
			}
		}
	}
	var list apigen.PRList
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatal(err)
	}
	for _, item := range list.Items {
		switch item.Number {
		case 1:
			if item.OutdatedBy != nil || item.ReleasedBy != nil || item.DeniedBy != nil {
				t.Errorf("held item = outdated %v released %v denied %v, want all null", item.OutdatedBy, item.ReleasedBy, item.DeniedBy)
			}
		case 2:
			if item.OutdatedBy != nil || item.DeniedBy != nil {
				t.Errorf("released item = outdated %v denied %v, want null", item.OutdatedBy, item.DeniedBy)
			}
			if item.ReleasedBy == nil || !slices.Equal(*item.ReleasedBy, []string{e.alice.personID}) {
				t.Errorf("released_by = %v, want [%s]", item.ReleasedBy, e.alice.personID)
			}
		}
	}

	// A denied row sends the object with its reason as untrusted text.
	deniedEnv := newS386Env(t, 1, nil)
	id := deniedEnv.passed(3)
	deniedEnv.deny(deniedEnv.alice, id, s386Deny{reason: "wait for legal"})
	deniedEnv.combine(id)
	deniedToken, err := apitest.IssueToken(deniedEnv.ctx, deniedEnv.app, "acme", api.ScopeRead, "s366", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	deniedSrv := apitest.NewServer(t, deniedEnv.app, httpapi.Options{Now: deniedEnv.clock.Now, Blobs: testBlobs(t, deniedEnv.app)})
	defer deniedSrv.Close()
	code, dbody := s366Get(t, deniedEnv.ctx, deniedSrv.URL+"/v1/prs?status=needs_release", deniedToken)
	if code != http.StatusOK {
		t.Fatalf("denied GET /v1/prs = %d %s", code, dbody)
	}
	var dlist apigen.PRList
	if err := json.Unmarshal(dbody, &dlist); err != nil {
		t.Fatal(err)
	}
	if len(dlist.Items) != 1 || dlist.Items[0].DeniedBy == nil {
		t.Fatalf("denied list = %s", dbody)
	}
	d := dlist.Items[0].DeniedBy
	if !slices.Equal(d.People, []string{deniedEnv.alice.personID}) || d.Needed != 1 || d.Reason == nil || *d.Reason != "wait for legal" {
		t.Errorf("denied_by = %+v", d)
	}
}
