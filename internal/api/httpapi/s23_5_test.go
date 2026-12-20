package httpapi_test

import (
	"bufio"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
)

func checkProblem(t *testing.T, resp *http.Response, wantStatus int, wantCode apigen.ProblemCode) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		resp.Body.Close()
		t.Fatalf("status = %d, want %d", resp.StatusCode, wantStatus)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q", ct)
	}
	p := readProblemResponse(t, resp)
	if p.Type != "about:blank" || p.Title == "" || p.Status != wantStatus || p.Code != wantCode {
		t.Errorf("problem = %+v, want status %d code %s", p, wantStatus, wantCode)
	}
}

func TestS_23_5_ProblemErrors(t *testing.T) {
	admin, app, ctx := testDB(t)
	_ = admin
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	appendFixture(t, ctx, app, "acme", 1)
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})

	do := func(method, path, tokenValue string, header http.Header) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tokenValue != "" {
			req.Header.Set("Authorization", "Bearer "+tokenValue)
		}
		for k, vs := range header {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	t.Run("invalid query parameter from generated binder", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/events?after=abc", token, nil)
		checkProblem(t, resp, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	})
	t.Run("negative after", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/events?after=-1", token, nil)
		checkProblem(t, resp, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	})
	t.Run("non-decimal Last-Event-ID", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/events", token, http.Header{"Last-Event-ID": {"abc"}})
		checkProblem(t, resp, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	})
	t.Run("unacceptable Accept", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/events", token, http.Header{"Accept": {"text/plain"}})
		checkProblem(t, resp, http.StatusNotAcceptable, apigen.ProblemCodeNotAcceptable)
	})
	t.Run("cursor beyond head", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/events?after=999", token, nil)
		checkProblem(t, resp, http.StatusBadRequest, apigen.ProblemCodeInvalidCursor)
	})
	t.Run("not found", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/nope", token, nil)
		checkProblem(t, resp, http.StatusNotFound, apigen.ProblemCodeNotFound)
	})
	t.Run("method not allowed", func(t *testing.T) {
		resp := do(http.MethodPost, "/v1/events", token, nil)
		if got := resp.Header.Get("Allow"); got != http.MethodGet {
			t.Errorf("Allow = %q, want GET", got)
		}
		checkProblem(t, resp, http.StatusMethodNotAllowed, apigen.ProblemCodeMethodNotAllowed)
	})
	t.Run("unauthenticated", func(t *testing.T) {
		resp := do(http.MethodGet, "/v1/events", "", nil)
		if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
			t.Errorf("WWW-Authenticate = %q, want Bearer", got)
		}
		checkProblem(t, resp, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
	})

	t.Run("too many streams", func(t *testing.T) {
		limited := apitest.NewServer(t, app, httpapi.Options{
			PollInterval:      20 * time.Millisecond,
			KeepAliveInterval: time.Second,
			WriteTimeout:      2 * time.Second,
			MaxStreams:        1,
		})
		sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		first, err := openStream(sctx, limited.URL, token, "after=2", "")
		if err != nil {
			t.Fatalf("first stream: %v", err)
		}
		defer first.Body.Close()
		if first.StatusCode != http.StatusOK {
			t.Fatalf("first stream status = %d", first.StatusCode)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, limited.URL+"/v1/events", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if got := resp.Header.Get("Retry-After"); got == "" {
			t.Errorf("Retry-After missing on too_many_streams")
		}
		checkProblem(t, resp, http.StatusServiceUnavailable, apigen.ProblemCodeTooManyStreams)
	})

	t.Run("internal error on closed pool", func(t *testing.T) {
		closedDB := pgtest.NewDB(t)
		pool := closedDB.PoolAs(t, store.RoleApp)
		pool.Close()
		bad := apitest.NewServer(t, pool, httpapi.Options{})
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, bad.URL+"/v1/events", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		checkProblem(t, resp, http.StatusInternalServerError, apigen.ProblemCodeInternal)
	})
}

func TestS_23_5_SSEBodyIsSingleLineData(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.NewLog().Append(ctx, tx, "acme", events.Draft{
		Type: "fixture.added", Actor: "tester", Subject: "fixture",
		Payload: map[string]any{"text": "line1\nline2"},
	}); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{PollInterval: 20 * time.Millisecond})
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := openStream(sctx, srv.URL, token, "after=1", "")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	for {
		frame, err := readSSEFrame(r)
		if err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if !frame.HasData {
			continue
		}
		if strings.Contains(frame.Data, "\n") {
			t.Errorf("data field spans lines: %q", frame.Data)
		}
		rec := decodeRecord(t, frame.Data)
		if rec.Payload["text"] != "line1\nline2" {
			t.Errorf("payload text = %v", rec.Payload["text"])
		}
		return
	}
}
