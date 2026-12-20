package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
)

func eventsRequest(t *testing.T, ctx context.Context, baseURL, token, query, accept string, lastEventID string) *http.Response {
	t.Helper()
	u := baseURL + "/v1/events"
	if query != "" {
		u += "?" + query
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	return resp
}

func decodeEventsPage(t *testing.T, resp *http.Response) apigen.EventsPage {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events JSON status = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var page apigen.EventsPage
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatalf("decode EventsPage: %v", err)
	}
	return page
}

func TestS_36_4_JSONPageMatchesSSEAndCursors(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	for i := 1; i <= 5; i++ {
		appendFixture(t, ctx, app, "acme", i)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})

	// JSON page from seq 0 has all 6 events (token issue + 5 fixtures).
	page := decodeEventsPage(t, eventsRequest(t, ctx, srv.URL, token, "after=0&limit=500", "application/json", ""))
	if len(page.Events) != 6 || page.NextAfter != 6 || page.Head != 6 || page.More {
		t.Fatalf("page = len %d next %d head %d more %v", len(page.Events), page.NextAfter, page.Head, page.More)
	}

	// SSE for the same range matches record for record.
	streamCtx, streamCancel := context.WithTimeout(ctx, 5*time.Second)
	defer streamCancel()
	stream, err := openStream(streamCtx, srv.URL, token, "after=0", "")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	reader := bufio.NewReader(stream.Body)
	var sseRecords []apigen.EventRecord
	for len(sseRecords) < 6 {
		frame, err := readSSEFrame(reader)
		if err != nil {
			t.Fatalf("read SSE frame: %v", err)
		}
		if !frame.HasData {
			continue
		}
		sseRecords = append(sseRecords, decodeRecord(t, frame.Data))
	}
	stream.Body.Close()
	streamCancel()
	if !reflect.DeepEqual(sseRecords, page.Events) {
		t.Errorf("SSE records differ from JSON page\nSSE:  %+v\nJSON: %+v", sseRecords, page.Events)
	}

	// after and limit paging: next_after, more, head.
	p1 := decodeEventsPage(t, eventsRequest(t, ctx, srv.URL, token, "after=0&limit=2", "application/json", ""))
	if len(p1.Events) != 2 || p1.Events[0].Seq != 1 || p1.Events[1].Seq != 2 || p1.NextAfter != 2 || p1.Head != 6 || !p1.More {
		t.Errorf("page 1 = %+v", p1)
	}
	p2 := decodeEventsPage(t, eventsRequest(t, ctx, srv.URL, token, "after=2&limit=2", "application/json", ""))
	if len(p2.Events) != 2 || p2.Events[0].Seq != 3 || p2.Events[1].Seq != 4 || p2.NextAfter != 4 || p2.Head != 6 || !p2.More {
		t.Errorf("page 2 = %+v", p2)
	}
	p3 := decodeEventsPage(t, eventsRequest(t, ctx, srv.URL, token, "after=4&limit=2", "application/json", ""))
	if len(p3.Events) != 2 || p3.Events[0].Seq != 5 || p3.Events[1].Seq != 6 || p3.NextAfter != 6 || p3.Head != 6 || p3.More {
		t.Errorf("page 3 = %+v", p3)
	}
	emptyTail := decodeEventsPage(t, eventsRequest(t, ctx, srv.URL, token, "after=6", "application/json", ""))
	if len(emptyTail.Events) != 0 || emptyTail.NextAfter != 6 || emptyTail.Head != 6 || emptyTail.More {
		t.Errorf("tail = %+v", emptyTail)
	}

	// Last-Event-ID wins over after.
	afterHeader := decodeEventsPage(t, eventsRequest(t, ctx, srv.URL, token, "after=1", "application/json", "3"))
	if len(afterHeader.Events) != 3 || afterHeader.Events[0].Seq != 4 || afterHeader.Events[2].Seq != 6 {
		t.Errorf("Last-Event-ID page = %+v", afterHeader)
	}

	// Cursor and parameter errors.
	for _, tc := range []struct {
		query string
		code  apigen.ProblemCode
	}{
		{"after=7", apigen.ProblemCodeInvalidCursor},
		{"after=-1", apigen.ProblemCodeInvalidParameter},
		{"limit=0", apigen.ProblemCodeInvalidParameter},
		{"limit=501", apigen.ProblemCodeInvalidParameter},
		{"limit=abc", apigen.ProblemCodeInvalidParameter},
	} {
		resp := eventsRequest(t, ctx, srv.URL, token, tc.query, "application/json", "")
		checkProblem(t, resp, http.StatusBadRequest, tc.code)
	}

	// An empty org (token projection row but no events) pages as zeros.
	emptyPlain, emptyHash, err := api.GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	emptyID, err := api.NewTokenID()
	if err != nil {
		t.Fatal(err)
	}
	_ = emptyPlain
	now := time.Now().UTC()
	if _, err := app.Exec(ctx, `
		INSERT INTO public.api_tokens (org_id, token_id, hash, scope, owner, created_at, expires_at, revoked_at)
		VALUES ('fresh', $1, $2, 'read', 'fixture', $3, $4, NULL)`,
		emptyID, emptyHash[:], now, now.Add(time.Hour)); err != nil {
		t.Fatalf("insert fresh token row: %v", err)
	}
	emptyResp := eventsRequest(t, ctx, srv.URL, emptyPlain, "", "application/json", "")
	if emptyResp.StatusCode != http.StatusOK {
		t.Fatalf("empty org status = %d", emptyResp.StatusCode)
	}
	body, err := io.ReadAll(emptyResp.Body)
	emptyResp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"events":[]`) {
		t.Errorf("empty org body = %s, want events:[]", body)
	}
	var emptyPage apigen.EventsPage
	if err := json.Unmarshal(body, &emptyPage); err != nil {
		t.Fatal(err)
	}
	if len(emptyPage.Events) != 0 || emptyPage.NextAfter != 0 || emptyPage.Head != 0 || emptyPage.More {
		t.Errorf("empty org page = %+v", emptyPage)
	}
}

func TestS_36_4_NegotiationLimitRevocationAndNoStreamSlot(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	appendFixture(t, ctx, app, "acme", 1)
	appendFixture(t, ctx, app, "acme", 2)
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second,
	})

	// Negotiation table.
	negotiation := []struct {
		name       string
		accept     string
		hasAccept  bool
		wantJSON   bool
		wantSSE    bool
		wantStatus int
	}{
		{"missing Accept", "", false, false, true, http.StatusOK},
		{"star star", "*/*", true, false, true, http.StatusOK},
		{"event stream", "text/event-stream", true, false, true, http.StatusOK},
		{"json explicit", "application/json", true, true, false, http.StatusOK},
		{"equal q picks json", "application/json, text/event-stream", true, true, false, http.StatusOK},
		{"json higher", "application/json;q=0.9, text/event-stream;q=0.5", true, true, false, http.StatusOK},
		{"sse higher", "application/json;q=0.5, text/event-stream;q=0.9", true, false, true, http.StatusOK},
		{"json refused wildcard sse", "application/json;q=0, */*", true, false, true, http.StatusOK},
		{"sse refused json", "text/event-stream;q=0, application/json", true, true, false, http.StatusOK},
		{"neither allowed", "text/plain", true, false, false, http.StatusNotAcceptable},
		{"invalid json q", "application/json;q=abc", true, false, false, http.StatusNotAcceptable},
	}
	for _, tc := range negotiation {
		t.Run(tc.name, func(t *testing.T) {
			rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			accept := tc.accept
			if !tc.hasAccept {
				accept = ""
			}
			resp := eventsRequest(t, rctx, srv.URL, token, "after=0", accept, "")
			if tc.wantStatus != http.StatusOK {
				checkProblem(t, resp, tc.wantStatus, apigen.ProblemCodeNotAcceptable)
				return
			}
			if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			ct := resp.Header.Get("Content-Type")
			if tc.wantJSON && !strings.HasPrefix(ct, "application/json") {
				t.Errorf("Content-Type = %q, want JSON", ct)
			}
			if tc.wantSSE && !strings.HasPrefix(ct, "text/event-stream") {
				t.Errorf("Content-Type = %q, want SSE", ct)
			}
			resp.Body.Close()
			cancel()
		})
	}

	// limit with SSE is 400; JSON accepts it.
	resp := eventsRequest(t, ctx, srv.URL, token, "limit=10", "text/event-stream", "")
	checkProblem(t, resp, http.StatusBadRequest, apigen.ProblemCodeInvalidParameter)
	resp = eventsRequest(t, ctx, srv.URL, token, "after=0&limit=2", "application/json", "")
	page := decodeEventsPage(t, resp)
	if len(page.Events) != 2 || page.Head != 3 || !page.More {
		t.Errorf("limited JSON page = %+v", page)
	}

	// JSON form takes no stream slot.
	limited := apitest.NewServer(t, app, httpapi.Options{
		PollInterval: 20 * time.Millisecond, KeepAliveInterval: time.Second, WriteTimeout: 2 * time.Second, MaxStreams: 1,
	})
	streamCtx, streamCancel := context.WithTimeout(ctx, 5*time.Second)
	defer streamCancel()
	stream, err := openStream(streamCtx, limited.URL, token, "after=0", "")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	if stream.StatusCode != http.StatusOK {
		stream.Body.Close()
		t.Fatalf("stream status = %d", stream.StatusCode)
	}
	jsonResp := eventsRequest(t, ctx, limited.URL, token, "after=0", "application/json", "")
	if jsonResp.StatusCode != http.StatusOK {
		jsonResp.Body.Close()
		t.Fatalf("JSON while stream cap full status = %d, want 200", jsonResp.StatusCode)
	}
	jsonResp.Body.Close()
	stream.Body.Close()
	streamCancel()

	// A revoked token gets 401 on the JSON page.
	if err := apitest.RevokeToken(ctx, app, "acme", token); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	resp = eventsRequest(t, ctx, srv.URL, token, "", "application/json", "")
	checkProblem(t, resp, http.StatusUnauthorized, apigen.ProblemCodeUnauthenticated)
}

func TestS_36_4_JSONChainInvalidIs500Problem(t *testing.T) {
	admin, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	appendFixture(t, ctx, app, "acme", 1)
	srv := apitest.NewServer(t, app, httpapi.Options{})
	if _, err := admin.Exec(ctx, `ALTER TABLE public.events DISABLE TRIGGER ALL`); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = body || ' ' WHERE org_id='acme' AND type='fixture.added'`); err != nil {
		t.Fatal(err)
	}
	resp := eventsRequest(t, ctx, srv.URL, token, "after=0", "application/json", "")
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var p apigen.Problem
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("decode problem %q: %v", body, err)
	}
	if p.Code != apigen.ProblemCodeChainInvalid || p.Status != http.StatusInternalServerError {
		t.Errorf("problem = %+v, want 500 chain_invalid", p)
	}
	if strings.Contains(string(body), `"events"`) || strings.Contains(string(body), "fixture.added") {
		t.Errorf("chain_invalid body leaked event rows: %s", body)
	}
}
