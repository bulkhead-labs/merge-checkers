package httpapi_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/api/apitest"
	"github.com/bulkhead-labs/merge-checkers/internal/api/httpapi"
)

func TestS_23_1_StreamsAndResumes(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	for i := 1; i <= 4; i++ {
		appendFixture(t, ctx, app, "acme", i)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: 40 * time.Millisecond,
		WriteTimeout:      2 * time.Second,
	})

	t.Run("streams from zero with verifiable records", func(t *testing.T) {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		resp, err := openStream(sctx, srv.URL, token, "", "")
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Errorf("Content-Type = %q", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
			t.Errorf("Cache-Control = %q, want no-store", cc)
		}
		r := bufio.NewReader(resp.Body)
		var recs []apigen.EventRecord
		for len(recs) < 5 {
			frame, err := readSSEFrame(r)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if frame.Event == "error" {
				t.Fatalf("unexpected stream error: %s", frame.Data)
			}
			if !frame.HasData {
				continue
			}
			rec := decodeRecord(t, frame.Data)
			if frame.ID != strconv.FormatInt(rec.Seq, 10) {
				t.Errorf("frame id = %q, record seq = %d", frame.ID, rec.Seq)
			}
			recs = append(recs, rec)
		}
		for i, rec := range recs {
			wantSeq := int64(i + 1)
			if rec.Seq != wantSeq {
				t.Errorf("record %d seq = %d, want %d", i, rec.Seq, wantSeq)
			}
			if rec.Org != "acme" || rec.V != 1 || len(rec.Hash) != 64 || len(rec.PrevHash) != 64 {
				t.Errorf("bad record envelope: %+v", rec)
			}
			if i == 0 && rec.PrevHash != strings.Repeat("0", 64) {
				t.Errorf("genesis prev_hash = %q, want zeros", rec.PrevHash)
			}
			if i > 0 && rec.PrevHash != recs[i-1].Hash {
				t.Errorf("record %d prev_hash does not chain to previous hash", rec.Seq)
			}
			if rec.Payload == nil {
				t.Errorf("record %d payload is nil", rec.Seq)
			}
		}
	})

	t.Run("resume after cursor", func(t *testing.T) {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		resp, err := openStream(sctx, srv.URL, token, "after=3", "")
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		defer resp.Body.Close()
		r := bufio.NewReader(resp.Body)
		var seqs []int64
		for len(seqs) < 2 {
			frame, err := readSSEFrame(r)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if !frame.HasData {
				continue
			}
			seqs = append(seqs, decodeRecord(t, frame.Data).Seq)
		}
		if seqs[0] != 4 || seqs[1] != 5 {
			t.Errorf("resume seqs = %v, want [4 5]", seqs)
		}
	})

	appendFixture(t, ctx, app, "acme", 5)
	appendFixture(t, ctx, app, "acme", 6)

	t.Run("Last-Event-ID wins over after", func(t *testing.T) {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		resp, err := openStream(sctx, srv.URL, token, "after=1", "4")
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		defer resp.Body.Close()
		r := bufio.NewReader(resp.Body)
		var seqs []int64
		for len(seqs) < 3 {
			frame, err := readSSEFrame(r)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if !frame.HasData {
				continue
			}
			seqs = append(seqs, decodeRecord(t, frame.Data).Seq)
		}
		if fmt.Sprint(seqs) != "[5 6 7]" {
			t.Errorf("Last-Event-ID resume seqs = %v, want [5 6 7]", seqs)
		}
	})

	t.Run("generated client reads the stream", func(t *testing.T) {
		client, err := apigen.NewClient(srv.URL+"/v1", apigen.WithRequestEditorFn(func(ctx context.Context, req *http.Request) error {
			req.Header.Set("Authorization", "Bearer "+token)
			return nil
		}))
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		after := int64(1)
		resp, err := client.StreamEvents(sctx, &apigen.StreamEventsParams{After: &after})
		if err != nil {
			t.Fatalf("generated StreamEvents: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("generated client status = %d", resp.StatusCode)
		}
		r := bufio.NewReader(resp.Body)
		var seqs []int64
		for len(seqs) < 2 {
			frame, err := readSSEFrame(r)
			if err != nil {
				t.Fatalf("read frame: %v", err)
			}
			if !frame.HasData {
				continue
			}
			seqs = append(seqs, decodeRecord(t, frame.Data).Seq)
		}
		if seqs[0] != 2 || seqs[1] != 3 {
			t.Errorf("generated client seqs = %v, want [2 3]", seqs)
		}
	})

	t.Run("after beyond head is invalid_cursor", func(t *testing.T) {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		resp, err := openStream(sctx, srv.URL, token, "after=99", "")
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
			t.Errorf("Content-Type = %q", ct)
		}
		p := readProblemResponse(t, resp)
		if p.Code != apigen.ProblemCodeInvalidCursor || p.Status != 400 {
			t.Errorf("problem = %+v, want invalid_cursor 400", p)
		}
	})

	t.Run("keepalive comments while idle", func(t *testing.T) {
		sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		resp, err := openStream(sctx, srv.URL, token, "after=7", "")
		if err != nil {
			t.Fatalf("open stream: %v", err)
		}
		defer resp.Body.Close()
		r := bufio.NewReader(resp.Body)
		for {
			frame, err := readSSEFrame(r)
			if err != nil {
				t.Fatalf("read frame while idle: %v", err)
			}
			if frame.Comment == "keepalive" {
				return
			}
		}
	})
}

func TestS_23_1_NoGapsOrDuplicatesUnderConcurrentAppendAndResume(t *testing.T) {
	_, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	const total = 400
	const workers = 4
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      10 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})

	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for w := 0; w < workers; w++ {
		w := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < total/workers; i++ {
				if err := appendFixtureErr(ctx, app, "acme", w*1000+i); err != nil {
					errCh <- err
					return
				}
			}
		}()
	}

	seen := map[int64]int{}
	cursor := int64(1) // token issue is seq 1; read fixtures 2..401
	const disconnectAfter = 37
	deadline := time.Now().Add(40 * time.Second)
	for len(seen) < total {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %d/%d events", len(seen), total)
		}
		connCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		resp, err := openStream(connCtx, srv.URL, token, "", strconv.FormatInt(cursor, 10))
		if err != nil {
			cancel()
			t.Fatalf("open stream: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("stream status = %d", resp.StatusCode)
		}
		r := bufio.NewReader(resp.Body)
		onConn := 0
		for len(seen) < total {
			frame, err := readSSEFrame(r)
			if err != nil {
				if connCtx.Err() != nil {
					break
				}
				cancel()
				resp.Body.Close()
				t.Fatalf("read frame: %v", err)
			}
			if frame.Event == "error" {
				cancel()
				resp.Body.Close()
				t.Fatalf("stream error: %s", frame.Data)
			}
			if !frame.HasData {
				continue
			}
			rec := decodeRecord(t, frame.Data)
			if rec.Seq != cursor+1 {
				cancel()
				resp.Body.Close()
				t.Fatalf("seq gap: cursor %d, got seq %d", cursor, rec.Seq)
			}
			cursor = rec.Seq
			seen[rec.Seq]++
			onConn++
			if seen[rec.Seq] > 1 {
				t.Errorf("duplicate seq %d", rec.Seq)
			}
			if onConn >= disconnectAfter {
				cancel()
				_ = resp.Body.Close()
				break
			}
		}
		cancel()
		_ = resp.Body.Close()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("worker append: %v", err)
	}
	if len(seen) != total {
		t.Fatalf("collected %d distinct seqs, want %d", len(seen), total)
	}
	for seq := int64(2); seq <= int64(total+1); seq++ {
		if seen[seq] != 1 {
			t.Errorf("seq %d count = %d, want 1", seq, seen[seq])
		}
	}
}

func TestS_23_1_TamperedRowNotEmittedBeforeChainInvalid(t *testing.T) {
	admin, app, ctx := testDB(t)
	token := issueToken(t, ctx, app, "acme", api.ScopeRead, time.Hour)
	for i := 1; i <= 4; i++ {
		appendFixture(t, ctx, app, "acme", i)
	}
	if _, err := admin.Exec(ctx, `
		ALTER TABLE public.events DISABLE TRIGGER ALL;
		ALTER TABLE public.event_heads DISABLE TRIGGER ALL;
	`); err != nil {
		t.Fatalf("disable triggers: %v", err)
	}
	var body []byte
	if err := admin.QueryRow(ctx, `SELECT body FROM public.events WHERE org_id = 'acme' AND seq = 4`).Scan(&body); err != nil {
		t.Fatalf("read seq 4 body: %v", err)
	}
	body[len(body)-1] ^= 1
	if _, err := admin.Exec(ctx, `UPDATE public.events SET body = $1 WHERE org_id = 'acme' AND seq = 4`, body); err != nil {
		t.Fatalf("tamper seq 4: %v", err)
	}
	srv := apitest.NewServer(t, app, httpapi.Options{
		PollInterval:      20 * time.Millisecond,
		KeepAliveInterval: time.Second,
		WriteTimeout:      2 * time.Second,
	})
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := openStream(sctx, srv.URL, token, "after=2", "")
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	defer resp.Body.Close()
	r := bufio.NewReader(resp.Body)
	sawError := false
	for {
		frame, err := readSSEFrame(r)
		if err != nil {
			break
		}
		if frame.HasData && frame.Event != "error" {
			var rec apigen.EventRecord
			if jerr := json.Unmarshal([]byte(frame.Data), &rec); jerr == nil && rec.Seq == 4 {
				t.Errorf("tampered seq 4 was emitted")
			}
		}
		if frame.Event == "error" {
			var p apigen.Problem
			if err := json.Unmarshal([]byte(frame.Data), &p); err != nil {
				t.Fatalf("decode problem: %v", err)
			}
			if p.Code != apigen.ProblemCodeChainInvalid {
				t.Errorf("terminal code = %q, want chain_invalid", p.Code)
			}
			sawError = true
			break
		}
	}
	if !sawError {
		t.Fatal("stream did not end with a chain_invalid error event")
	}
}
