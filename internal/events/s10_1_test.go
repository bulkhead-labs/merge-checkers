package events_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/pgtest"
)

func TestS_10_1_GoldenVectors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors.json: %v", err)
	}
	var file struct {
		Vectors []struct {
			Name     string          `json:"name"`
			Envelope json.RawMessage `json:"envelope"`
			PrevHash string          `json:"prev_hash"`
			BodyHex  string          `json:"body_hex"`
			HashHex  string          `json:"hash_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("parse vectors.json: %v", err)
	}
	if len(file.Vectors) == 0 {
		t.Fatal("vectors.json has no vectors")
	}
	spec, err := os.ReadFile(filepath.Join("..", "..", "docs", "spec", "event-log.md"))
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	specText := string(spec)

	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			var wire struct {
				V       int    `json:"v"`
				Org     string `json:"org"`
				Seq     int64  `json:"seq"`
				At      string `json:"at"`
				Type    string `json:"type"`
				Actor   string `json:"actor"`
				Subject string `json:"subject"`
				Writer  string `json:"writer"`
				Payload any    `json:"payload"`
			}
			dec := json.NewDecoder(bytes.NewReader(v.Envelope))
			dec.UseNumber()
			if err := dec.Decode(&wire); err != nil {
				t.Fatalf("decode envelope: %v", err)
			}
			env := events.Envelope{
				V:       wire.V,
				Org:     wire.Org,
				Seq:     wire.Seq,
				At:      wire.At,
				Type:    wire.Type,
				Actor:   wire.Actor,
				Subject: wire.Subject,
				Writer:  wire.Writer,
				Payload: wire.Payload,
			}
			body, err := events.CanonicalBody(env)
			if err != nil {
				t.Fatalf("CanonicalBody: %v", err)
			}
			if got := hex.EncodeToString(body); got != v.BodyHex {
				t.Errorf("body hex =\n%s\nwant\n%s", got, v.BodyHex)
			}
			prevBytes, err := hex.DecodeString(v.PrevHash)
			if err != nil || len(prevBytes) != 32 {
				t.Fatalf("prev_hash %q is not 32 hex bytes", v.PrevHash)
			}
			var prev [32]byte
			copy(prev[:], prevBytes)
			gotHash := events.Hash(prev, body)
			if got := hex.EncodeToString(gotHash[:]); got != v.HashHex {
				t.Errorf("hash hex = %s, want %s", got, v.HashHex)
			}
			decoded, err := events.Decode(body)
			if err != nil {
				t.Fatalf("Decode(body): %v", err)
			}
			if decoded.V != env.V || decoded.Org != env.Org || decoded.Seq != env.Seq ||
				decoded.At != env.At || decoded.Type != env.Type || decoded.Actor != env.Actor ||
				decoded.Subject != env.Subject || decoded.Writer != env.Writer {
				t.Errorf("Decode returned different envelope fields: %+v", decoded)
			}
			for _, want := range []string{v.Name, v.BodyHex, v.HashHex} {
				if !strings.Contains(specText, want) {
					t.Errorf("docs/spec/event-log.md missing test vector value %q", want)
				}
			}
		})
	}
}

func TestS_10_1_ChainHashes(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	log := newLog()
	d1 := events.Draft{Type: "fixture.added", Actor: "alice", Subject: "s1", Payload: map[string]any{"i": 1}}
	d2 := events.Draft{Type: "fixture.added", Actor: "alice", Subject: "s1", Payload: map[string]any{"i": 2}}
	d3 := events.Draft{Type: "fixture.added", Actor: "bob", Subject: "s2", Payload: map[string]any{"i": 3}}
	d4 := events.Draft{Type: "fixture.added", Actor: "bob", Subject: "s2", Payload: map[string]any{"i": 4}}
	appendDrafts(t, ctx, app, log, "acme", d1, d2)
	appendDrafts(t, ctx, app, log, "acme", d3)
	evs := appendDrafts(t, ctx, app, log, "acme", d4)
	if len(evs) != 1 || evs[0].Seq != 4 {
		t.Fatalf("last append returned %+v, want seq 4", evs)
	}

	drafts := []events.Draft{d1, d2, d3, d4}
	rows, err := admin.Query(ctx, `
		SELECT org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash
		FROM public.events WHERE org_id = $1 ORDER BY seq`, "acme")
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	defer rows.Close()
	var prev [32]byte
	i := 0
	var lastHash [32]byte
	for rows.Next() {
		var r storedRow
		if err := rows.Scan(&r.OrgID, &r.Seq, &r.At, &r.Type, &r.Actor, &r.Subject, &r.Writer, &r.Body, &r.PrevHash, &r.Hash); err != nil {
			t.Fatalf("scan event: %v", err)
		}
		wantSeq := int64(i + 1)
		if r.Seq != wantSeq {
			t.Fatalf("row seq = %d, want %d", r.Seq, wantSeq)
		}
		d := drafts[i]
		env := events.Envelope{
			V:       events.Version,
			Org:     "acme",
			Seq:     wantSeq,
			At:      fixedTime.Format(events.AtLayout),
			Type:    d.Type,
			Actor:   d.Actor,
			Subject: d.Subject,
			Writer:  roleApp,
			Payload: d.Payload,
		}
		body, err := events.CanonicalBody(env)
		if err != nil {
			t.Fatalf("CanonicalBody(seq %d): %v", wantSeq, err)
		}
		if !bytes.Equal(r.Body, body) {
			t.Errorf("seq %d body differs from Go-built preimage", wantSeq)
		}
		wantHash := events.Hash(prev, body)
		if !bytes.Equal(r.PrevHash, prev[:]) {
			t.Errorf("seq %d prev_hash differs", wantSeq)
		}
		if !bytes.Equal(r.Hash, wantHash[:]) {
			t.Errorf("seq %d hash differs", wantSeq)
		}
		if r.Writer != roleApp || !r.At.Equal(fixedTime) {
			t.Errorf("seq %d writer=%q at=%v", wantSeq, r.Writer, r.At)
		}
		prev = wantHash
		lastHash = wantHash
		i++
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read events: %v", err)
	}
	if i != 4 {
		t.Fatalf("read %d events, want 4", i)
	}

	reports, err := events.Verify(ctx, app, "acme")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(reports) != 1 || !reports[0].OK() {
		t.Fatalf("Verify reports = %+v, want one OK report", reports)
	}
	if reports[0].Events != 4 || reports[0].Head != lastHash {
		t.Errorf("Verify report = %+v, want events=4 head=%x", reports[0], lastHash)
	}
}

func TestS_10_1_RefusesNonCanonicalInput(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	appendDrafts(t, ctx, app, newLog(), "acme", draftFixture(1))
	seqBefore, hashBefore, ok := headRow(t, ctx, admin, "acme")
	if !ok || seqBefore != 1 {
		t.Fatalf("head = %d %v, want seq 1", seqBefore, ok)
	}

	cases := []struct {
		name  string
		org   string
		draft events.Draft
	}{
		{"float", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: map[string]any{"x": 1.5}}},
		{"above 2^53", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: map[string]any{"x": int64(9007199254740993)}}},
		{"below -(2^53)", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: map[string]any{"x": int64(-9007199254740993)}}},
		{"invalid utf8", "acme", events.Draft{Type: "fixture.added", Actor: "\xff", Subject: "s", Payload: map[string]any{}}},
		{"duplicate key", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: json.RawMessage(`{"a":1,"a":2}`)}},
		{"lone high surrogate", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: json.RawMessage(`{"x":"\ud800"}`)}},
		{"lone low surrogate", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: json.RawMessage(`{"x":"\udc00"}`)}},
		{"non-object payload", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: []any{1}}},
		{"bad type", "acme", events.Draft{Type: "BadType", Actor: "a", Subject: "s", Payload: map[string]any{}}},
		{"empty org", "", draftFixture(2)},
		{"body over 1 MiB", "acme", events.Draft{Type: "fixture.added", Actor: "a", Subject: "s", Payload: map[string]any{"blob": strings.Repeat("a", events.MaxBodyBytes)}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := app.Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			_, err = newLog().Append(ctx, tx, tc.org, tc.draft)
			if err == nil {
				_ = tx.Rollback(ctx)
				t.Fatal("Append accepted invalid input")
			}
			_ = tx.Rollback(ctx)
			seq, hash, ok := headRow(t, ctx, admin, "acme")
			if !ok || seq != seqBefore || !bytes.Equal(hash, hashBefore) {
				t.Errorf("head changed after refused input: seq=%d ok=%v hash=%x", seq, ok, hash)
			}
			if n := eventCount(t, ctx, admin, "acme"); n != 1 {
				t.Errorf("event count = %d, want 1", n)
			}
		})
	}

	rawBody := []byte(`{"v":1,"org":"acme","seq":1,"at":"2026-12-19T12:00:00.000000Z","type":"fixture.added","actor":"a","subject":"s","writer":"mc_app","payload":{"x":"\ud800"}}`)
	if _, err := events.Decode(rawBody); err == nil {
		t.Error("Decode accepted a body with a lone surrogate escape")
	}
}

func TestS_10_1_ConcurrentAppendsNoForks(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app := rolePool(t, ctx, db.DSNAs(roleApp), roleApp, 32)

	const goroutines = 16
	const perGoroutine = 25
	type job struct {
		org string
		n   int
	}
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				run := func(org string, idx int) error {
					tx, err := app.Begin(ctx)
					if err != nil {
						return err
					}
					defer tx.Rollback(context.Background())
					_, err = newLog().Append(ctx, tx, org, events.Draft{
						Type:    "fixture.added",
						Actor:   "concurrent",
						Subject: "s",
						Payload: map[string]any{"g": g, "i": idx},
					})
					if err != nil {
						return err
					}
					return tx.Commit(ctx)
				}
				if err := run("acme", i); err != nil {
					errCh <- fmt.Errorf("acme g%d i%d: %w", g, i, err)
				}
			}
		}()
	}
	for g := 0; g < 4; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				tx, err := app.Begin(ctx)
				if err != nil {
					errCh <- err
					return
				}
				_, err = newLog().Append(ctx, tx, "other", events.Draft{
					Type:    "fixture.added",
					Actor:   "concurrent",
					Subject: "s",
					Payload: map[string]any{"g": g, "i": i},
				})
				if err != nil {
					_ = tx.Rollback(ctx)
					errCh <- fmt.Errorf("other g%d i%d: %w", g, i, err)
					continue
				}
				if err := tx.Commit(ctx); err != nil {
					errCh <- fmt.Errorf("other g%d i%d commit: %w", g, i, err)
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("append failed: %v", err)
	}
	if t.Failed() {
		return
	}

	checkOrg := func(org string, want int) {
		t.Helper()
		rows, err := admin.Query(ctx, `
			SELECT seq, prev_hash, hash FROM public.events
			WHERE org_id = $1 ORDER BY seq`, org)
		if err != nil {
			t.Fatalf("read %s events: %v", org, err)
		}
		defer rows.Close()
		var prev [32]byte
		seen := make(map[int64]bool)
		var lastHash [32]byte
		count := 0
		for rows.Next() {
			var seq int64
			var rowPrev, hash []byte
			if err := rows.Scan(&seq, &rowPrev, &hash); err != nil {
				t.Fatalf("scan %s event: %v", org, err)
			}
			wantSeq := int64(count + 1)
			if seq != wantSeq {
				t.Errorf("%s seq = %d, want %d", org, seq, wantSeq)
			}
			if seen[seq] {
				t.Errorf("%s duplicate seq %d", org, seq)
			}
			seen[seq] = true
			if !bytes.Equal(rowPrev, prev[:]) {
				t.Errorf("%s seq %d prev_hash does not match predecessor", org, seq)
			}
			var h [32]byte
			copy(h[:], hash)
			prev = h
			lastHash = h
			count++
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("read %s events: %v", org, err)
		}
		if count != want {
			t.Fatalf("%s has %d events, want %d", org, count, want)
		}
		reports, err := events.Verify(ctx, app, org)
		if err != nil {
			t.Fatalf("Verify(%s): %v", org, err)
		}
		if len(reports) != 1 || !reports[0].OK() || reports[0].Events != int64(want) || reports[0].Head != lastHash {
			t.Errorf("Verify(%s) = %+v, want OK events=%d head=%x", org, reports, want, lastHash)
		}
	}
	checkOrg("acme", goroutines*perGoroutine)
	checkOrg("other", 4*perGoroutine)
}

func TestS_10_1_DatabaseRefusesFork(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	appendN(t, ctx, app, "acme", 2)
	headSeq, headHash, ok := headRow(t, ctx, admin, "acme")
	if !ok || headSeq != 2 {
		t.Fatalf("head = %d %v, want seq 2", headSeq, ok)
	}
	const insertSQL = `
		INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`

	makeBody := func(seq int64, writer string) []byte {
		t.Helper()
		body, err := events.CanonicalBody(events.Envelope{
			V:       events.Version,
			Org:     "acme",
			Seq:     seq,
			At:      fixedTime.Format(events.AtLayout),
			Type:    "fixture.added",
			Actor:   "tester",
			Subject: "raw",
			Writer:  writer,
			Payload: map[string]any{"raw": true},
		})
		if err != nil {
			t.Fatalf("CanonicalBody: %v", err)
		}
		return body
	}
	zeroHash := make([]byte, 32)
	cases := []struct {
		name     string
		seq      int64
		writer   string
		colActor string
		prev     []byte
		hash     []byte
	}{
		{
			name: "stale seq", seq: 5, writer: roleApp, colActor: "tester",
			prev: headHash,
		},
		{
			name: "wrong prev_hash", seq: 3, writer: roleApp, colActor: "tester",
			prev: zeroHash,
		},
		{
			name: "wrong hash", seq: 3, writer: roleApp, colActor: "tester",
			prev: headHash, hash: zeroHash,
		},
		{
			name: "writer spoofed", seq: 3, writer: roleSigner, colActor: "tester",
			prev: headHash,
		},
		{
			name: "columns differ from body", seq: 3, writer: roleApp, colActor: "mallory",
			prev: headHash,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := makeBody(tc.seq, tc.writer)
			prev := tc.prev
			hash := tc.hash
			if hash == nil {
				var prevArr [32]byte
				copy(prevArr[:], prev)
				h := events.Hash(prevArr, body)
				hash = h[:]
			}
			tx, err := app.Begin(ctx)
			if err != nil {
				t.Fatalf("begin: %v", err)
			}
			_, err = tx.Exec(ctx, insertSQL,
				"acme", tc.seq, fixedTime, "fixture.added", tc.colActor, "raw", tc.writer, body, prev, hash)
			if err == nil {
				_ = tx.Rollback(ctx)
				t.Fatal("raw insert was accepted")
			}
			_ = tx.Rollback(ctx)
			seq, hash2, ok := headRow(t, ctx, admin, "acme")
			if !ok || seq != headSeq || !bytes.Equal(hash2, headHash) {
				t.Errorf("head changed after refused insert: seq=%d ok=%v", seq, ok)
			}
			if n := eventCount(t, ctx, admin, "acme"); n != 2 {
				t.Errorf("event count = %d, want 2", n)
			}
		})
	}
}

func TestS_10_1_RollbackLeavesNoTrace(t *testing.T) {
	db := pgtest.NewDB(t)
	admin := db.Pool(t)
	app := db.PoolAs(t, roleApp)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	appendDrafts(t, ctx, app, newLog(), "acme", draftFixture(1))
	seq1, hash1, ok := headRow(t, ctx, admin, "acme")
	if !ok || seq1 != 1 {
		t.Fatalf("head after seq1 = %d %v", seq1, ok)
	}

	tx, err := app.Begin(ctx)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	evs, err := newLog().Append(ctx, tx, "acme", draftFixture(2))
	if err != nil {
		t.Fatalf("append in rolled-back tx: %v", err)
	}
	if evs[0].Seq != 2 {
		t.Fatalf("seq in tx = %d, want 2", evs[0].Seq)
	}
	var inTxSeq int64
	if err := tx.QueryRow(ctx, `SELECT seq FROM public.event_heads WHERE org_id = $1`, "acme").Scan(&inTxSeq); err != nil {
		t.Fatalf("read head in tx: %v", err)
	}
	if inTxSeq != 2 {
		t.Errorf("head in tx = %d, want 2", inTxSeq)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	seqAfter, hashAfter, ok := headRow(t, ctx, admin, "acme")
	if !ok || seqAfter != 1 || !bytes.Equal(hashAfter, hash1) {
		t.Errorf("head after rollback = %d %v %x, want 1 %x", seqAfter, ok, hashAfter, hash1)
	}
	if n := eventCount(t, ctx, admin, "acme"); n != 1 {
		t.Errorf("event count after rollback = %d, want 1", n)
	}

	again := appendDrafts(t, ctx, app, newLog(), "acme", draftFixture(3))
	if again[0].Seq != 2 {
		t.Errorf("next append seq = %d, want 2 (reuse rolled-back seq)", again[0].Seq)
	}
	if !bytes.Equal(again[0].PrevHash[:], hash1) {
		t.Errorf("next append prev_hash = %x, want %x", again[0].PrevHash, hash1)
	}
	reports, err := events.Verify(ctx, app, "acme")
	if err != nil || len(reports) != 1 || !reports[0].OK() || reports[0].Events != 2 {
		t.Errorf("Verify after rollback+append = %+v err=%v", reports, err)
	}
}
