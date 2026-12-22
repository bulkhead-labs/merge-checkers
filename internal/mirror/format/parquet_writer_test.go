package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress"
	"github.com/parquet-go/parquet-go/compress/brotli"
	"github.com/parquet-go/parquet-go/compress/gzip"
	"github.com/parquet-go/parquet-go/compress/lz4"
	"github.com/parquet-go/parquet-go/compress/snappy"
	"github.com/parquet-go/parquet-go/compress/uncompressed"
	"github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/parquet-go/parquet-go/format"
)

var _ = strings.Contains

// makeEvent builds a valid canonical event at seq/at with the given payload.
func makeEvent(t *testing.T, org string, seq int64, at time.Time, typ, actor, subject, writer string, payload any, prev [32]byte) events.Event {
	t.Helper()
	atStr := at.UTC().Truncate(time.Microsecond).Format(AtLayout)
	env := events.Envelope{
		V:       1,
		Org:     org,
		Seq:     seq,
		At:      atStr,
		Type:    typ,
		Actor:   actor,
		Subject: subject,
		Writer:  writer,
		Payload: payload,
	}
	body, err := events.CanonicalBody(env)
	if err != nil {
		t.Fatalf("CanonicalBody: %v", err)
	}
	decoded, err := events.Decode(body)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	return events.Event{
		Envelope: decoded,
		Body:     body,
		PrevHash: prev,
		Hash:     events.Hash(prev, body),
	}
}

func makeChain(t *testing.T, org string, startSeq int64, n int, prev [32]byte, startAt time.Time) []events.Event {
	t.Helper()
	out := make([]events.Event, 0, n)
	for i := 0; i < n; i++ {
		seq := startSeq + int64(i)
		at := startAt.Add(time.Duration(i) * time.Microsecond)
		writer := "mc_app"
		actor, subject := "alice", "s-"+itoa(seq)
		typ := "fixture.added"
		var payload any = map[string]any{"i": seq}
		switch i % 5 {
		case 0:
			payload = map[string]any{
				"z":      []any{true, nil, int64(-42), int64(9007199254740992)},
				"a":      "café € 😀",
				"nested": map[string]any{"b": int64(2), "a": int64(1)},
			}
		case 1:
			writer = "mc_signer"
			actor, subject = "signer", "sf-"+itoa(seq)
			typ = "signer.fact"
			payload = map[string]any{"kind": "settled", "n": seq, "evidence": map[string]any{"sha256": "00ff", "lines": []any{int64(1), int64(2), int64(3)}}}
		case 2:
			actor, subject = "", ""
			payload = map[string]any{"empty": map[string]any{}}
		case 3:
			actor, subject = "", "subject-"+itoa(seq)
			payload = map[string]any{"text": "line\n\"quote\"\\"}
		}
		ev := makeEvent(t, org, seq, at, typ, actor, subject, writer, payload, prev)
		out = append(out, ev)
		prev = ev.Hash
	}
	return out
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var b [32]byte
	i := len(b)
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func writeSegment(t *testing.T, org, segID string, evs []events.Event, limits Limits) ([]byte, SegmentResult) {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewSegmentWriter(&buf, WriterOptions{Org: org, SegmentID: segID, Limits: limits})
	if err != nil {
		t.Fatalf("NewSegmentWriter: %v", err)
	}
	for _, ev := range evs {
		if err := w.WriteEvent(ev); err != nil {
			t.Fatalf("WriteEvent seq %d: %v", ev.Seq, err)
		}
	}
	res, err := w.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	return buf.Bytes(), res
}

func readAllSegment(t *testing.T, data []byte, limits Limits) ([]Row, Summary) {
	t.Helper()
	sr, err := OpenSegment(bytes.NewReader(data), int64(len(data)), limits)
	if err != nil {
		t.Fatalf("OpenSegment: %v", err)
	}
	defer sr.Close()
	var rows []Row
	for {
		row, err := sr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		rows = append(rows, row)
	}
	return rows, sr.Summary()
}

func TestS_72_1_RoundTripMultiRowGroup(t *testing.T) {
	org := "acme-org-ü"
	segID := "00112233445566778899aabbccddeeff"
	start := time.Date(2026, 12, 22, 23, 59, 59, 999990000, time.UTC)
	evs := makeChain(t, org, 1, 13, [32]byte{}, start)
	limits := DefaultLimits()
	limits.RowGroupMaxRows = 4

	data, res := writeSegment(t, org, segID, evs, limits)
	if res.Org != org || res.SegmentID != segID || res.FirstSeq != 1 || res.LastSeq != 13 || res.Count != 13 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.FirstAt != start.Truncate(time.Microsecond) || res.LastAt != start.Add(12*time.Microsecond).Truncate(time.Microsecond) {
		t.Fatalf("unexpected result times: %+v", res)
	}
	if res.ObjectBytes != int64(len(data)) || res.ObjectSHA256 != sha256Hex(data) {
		t.Fatalf("result object facts = %d/%s, data %d/%s", res.ObjectBytes, res.ObjectSHA256, len(data), sha256Hex(data))
	}

	// Same events produce byte-identical segments.
	data2, res2 := writeSegment(t, org, segID, evs, limits)
	if !bytes.Equal(data, data2) || res2 != res {
		t.Fatal("writer output is not deterministic")
	}

	// Row groups respect the row limit and zstd compression in footer metadata.
	pf, err := parquet.OpenFile(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := len(pf.Metadata().RowGroups), 4; got != want {
		t.Fatalf("row groups = %d, want %d", got, want)
	}
	for gi, rg := range pf.Metadata().RowGroups {
		if rg.NumRows > 4 {
			t.Fatalf("row group %d has %d rows, want <= 4", gi, rg.NumRows)
		}
		for ci, col := range rg.Columns {
			if col.MetaData.Codec != format.Zstd {
				t.Fatalf("row group %d col %d codec = %v, want ZSTD", gi, ci, col.MetaData.Codec)
			}
		}
	}

	rows, sum := readAllSegment(t, data, limits)
	if len(rows) != 13 {
		t.Fatalf("rows = %d, want 13", len(rows))
	}
	if sum != res.Summary {
		t.Fatalf("summary = %+v, want %+v", sum, res.Summary)
	}
	for i, row := range rows {
		ev := evs[i]
		if row.Org != ev.Org || row.Seq != ev.Seq || row.Type != ev.Type || row.Actor != ev.Actor ||
			row.Subject != ev.Subject || row.Writer != ev.Writer || row.PrevHash != hex.EncodeToString(ev.PrevHash[:]) ||
			row.Hash != hex.EncodeToString(ev.Hash[:]) || !bytes.Equal(row.Body, ev.Body) ||
			row.At.Format(AtLayout) != ev.At {
			t.Fatalf("row %d mismatch: %+v", i, row)
		}
	}
	// The multi-row-group segment also satisfies VerifySegment.
	vs, err := VerifySegment(bytes.NewReader(data), int64(len(data)), limits)
	if err != nil || vs != res.Summary {
		t.Fatalf("VerifySegment = %+v, %v; want %+v", vs, err, res.Summary)
	}
}

func TestS_72_1_RoundTripRowGroupBytesLimit(t *testing.T) {
	org := "acme"
	segID := strings.Repeat("ab", 16)
	evs := make([]events.Event, 0, 10)
	var prev [32]byte
	start := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	payload := map[string]any{"blob": strings.Repeat("x", 1800)}
	for i := int64(1); i <= 10; i++ {
		ev := makeEvent(t, org, i, start.Add(time.Duration(i)*time.Microsecond), "fixture.added", "alice", "s", "mc_app", payload, prev)
		evs = append(evs, ev)
		prev = ev.Hash
	}
	limits := DefaultLimits()
	limits.RowGroupMaxBytes = 16384
	data, res := writeSegment(t, org, segID, evs, limits)
	pf, err := parquet.OpenFile(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if len(pf.Metadata().RowGroups) < 2 {
		t.Fatalf("expected multiple row groups, got %d", len(pf.Metadata().RowGroups))
	}
	for gi, rg := range pf.Metadata().RowGroups {
		if rg.TotalByteSize > limits.RowGroupMaxBytes {
			t.Fatalf("row group %d TotalByteSize %d exceeds limit %d", gi, rg.TotalByteSize, limits.RowGroupMaxBytes)
		}
	}
	rows, sum := readAllSegment(t, data, limits)
	if len(rows) != 10 || sum != res.Summary {
		t.Fatalf("roundtrip failed: rows=%d sum=%+v", len(rows), sum)
	}
}

func TestS_72_1_MidChainSegment(t *testing.T) {
	org := "org-1"
	segID := strings.Repeat("cd", 16)
	prev := sha256.Sum256([]byte("earlier segment head"))
	start := time.Date(2026, 12, 19, 23, 59, 59, 999999000, time.UTC)
	evs := makeChain(t, org, 10, 3, prev, start)
	data, res := writeSegment(t, org, segID, evs, Limits{})
	if res.FirstSeq != 10 || res.LastSeq != 12 || res.FirstPrevHash != hex.EncodeToString(prev[:]) {
		t.Fatalf("unexpected mid-chain result: %+v", res)
	}
	rows, sum := readAllSegment(t, data, Limits{})
	if len(rows) != 3 || sum.FirstSeq != 10 || sum.FirstPrevHash != hex.EncodeToString(prev[:]) {
		t.Fatalf("mid-chain roundtrip failed: %+v", sum)
	}
	if rows[0].PrevHash != hex.EncodeToString(prev[:]) {
		t.Fatal("first row prev_hash mismatch")
	}
}

func TestS_72_1_WriterValidationFailures(t *testing.T) {
	valid := makeEvent(t, "acme", 1, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), "fixture.added", "alice", "s1", "mc_app", map[string]any{"a": int64(1)}, [32]byte{})
	org := "acme"
	segID := strings.Repeat("0f", 16)

	if _, err := NewSegmentWriter(nil, WriterOptions{Org: org, SegmentID: segID}); err == nil {
		t.Fatal("nil writer accepted")
	} else {
		assertErr(t, err, ErrInvalidArgument)
	}
	for _, opts := range []WriterOptions{
		{Org: "", SegmentID: segID},
		{Org: "a\x01", SegmentID: segID},
		{Org: org, SegmentID: "abc"},
		{Org: org, SegmentID: strings.ToUpper(segID)},
		{Org: org, SegmentID: segID, Limits: Limits{RowGroupMaxRows: -1}},
	} {
		if _, err := NewSegmentWriter(io.Discard, opts); err == nil {
			t.Fatalf("bad options accepted: %+v", opts)
		}
	}

	// Empty segment never writes.
	var emptyBuf bytes.Buffer
	ew, err := NewSegmentWriter(&emptyBuf, WriterOptions{Org: org, SegmentID: segID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Close(); err == nil {
		t.Fatal("empty Close accepted")
	} else {
		assertErr(t, err, ErrEmptySegment)
	}
	if emptyBuf.Len() != 0 {
		t.Fatalf("empty segment wrote %d bytes", emptyBuf.Len())
	}

	base := func() events.Event { return cloneEvent(valid) }

	// Rewriting envelope seq requires a new body; rebuild so columns match.
	ev2 := makeEvent(t, org, 2, time.Date(2026, 12, 19, 12, 0, 0, 1000, time.UTC), "fixture.added", "alice", "s1", "mc_app", map[string]any{"a": int64(1)}, [32]byte{})
	writerCases := []struct {
		name string
		evs  []events.Event
		want error
	}{
		{"genesis nonzero prev", []events.Event{func() events.Event {
			e := base()
			e.PrevHash[0] = 1
			e.Hash = events.Hash(e.PrevHash, e.Body)
			return e
		}()}, ErrChain},
		{"nonzero seq zero prev", []events.Event{ev2}, ErrChain},
		{"seq gap", []events.Event{base(), func() events.Event {
			e := makeEvent(t, org, 3, time.Date(2026, 12, 19, 12, 0, 1, 0, time.UTC), "fixture.added", "alice", "s1", "mc_app", map[string]any{}, valid.Hash)
			return e
		}()}, ErrChain},
		{"prev mismatch", []events.Event{base(), func() events.Event {
			var wrong [32]byte
			wrong[0] = 9
			e := makeEvent(t, org, 2, time.Date(2026, 12, 19, 12, 0, 1, 0, time.UTC), "fixture.added", "alice", "s1", "mc_app", map[string]any{}, wrong)
			return e
		}()}, ErrChain},
		{"org mismatch", []events.Event{makeEvent(t, "beta", 1, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), "fixture.added", "alice", "s1", "mc_app", map[string]any{}, [32]byte{})}, ErrChain},
		{"hash mismatch", []events.Event{func() events.Event {
			e := base()
			e.Hash[0] ^= 0xff
			return e
		}()}, ErrChain},
		{"envelope copied mismatch", []events.Event{func() events.Event {
			e := base()
			e.Actor = "mallory"
			return e
		}()}, ErrRowColumns},
		{"writer role", []events.Event{makeEvent(t, org, 1, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC), "fixture.added", "alice", "s1", "mc_other", map[string]any{}, [32]byte{})}, ErrRowColumns},
		{"noncanonical body", []events.Event{func() events.Event {
			e := base()
			e.Body = append(append([]byte{}, e.Body...), ' ')
			e.Hash = events.Hash(e.PrevHash, e.Body)
			return e
		}()}, ErrBodyInvalid},
		{"invalid body", []events.Event{func() events.Event {
			e := base()
			e.Body = []byte("{}")
			return e
		}()}, ErrBodyInvalid},
		{"body too large", []events.Event{func() events.Event {
			e := base()
			e.Body = bytes.Repeat([]byte("a"), events.MaxBodyBytes+1)
			return e
		}()}, ErrLimits},
	}
	for _, tc := range writerCases {
		t.Run(tc.name, func(t *testing.T) {
			w, err := NewSegmentWriter(io.Discard, WriterOptions{Org: org, SegmentID: segID})
			if err != nil {
				t.Fatal(err)
			}
			var werr error
			for _, e := range tc.evs {
				if werr = w.WriteEvent(e); werr != nil {
					break
				}
			}
			assertErr(t, werr, tc.want)
			if _, cerr := w.Close(); cerr == nil {
				t.Fatal("Close after failed write reported success")
			}
		})
	}

	// Limits: segment events, segment body bytes, row-group byte bound.
	evs := makeChain(t, org, 1, 3, [32]byte{}, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC))
	for _, tc := range []struct {
		name   string
		limits Limits
	}{
		{"segment events", Limits{SegmentMaxEvents: 2}},
		{"segment body", Limits{SegmentMaxBodyBytes: int64(len(evs[0].Body))}},
		{"row group bytes", Limits{RowGroupMaxBytes: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, err := NewSegmentWriter(io.Discard, WriterOptions{Org: org, SegmentID: segID, Limits: tc.limits})
			if err != nil {
				t.Fatal(err)
			}
			var werr error
			for _, e := range evs {
				if werr = w.WriteEvent(e); werr != nil {
					break
				}
			}
			assertErr(t, werr, ErrLimits)
			assertNoLeak(t, werr, "café", string(evs[0].Body))
		})
	}
}

func cloneEvent(ev events.Event) events.Event {
	out := ev
	out.Body = append([]byte(nil), ev.Body...)
	return out
}

type failingWriter struct {
	err error
	n   int
}

func (f *failingWriter) Write(p []byte) (int, error) {
	if f.n == 0 {
		return 0, f.err
	}
	if len(p) > f.n {
		p = p[:f.n]
	}
	f.n -= len(p)
	return len(p), nil
}

func TestS_72_1_WriterStreamingAndWriteErrors(t *testing.T) {
	org := "acme"
	segID := strings.Repeat("12", 16)
	evs := makeChain(t, org, 1, 3, [32]byte{}, time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC))
	limits := DefaultLimits()
	limits.RowGroupMaxRows = 1

	var buf bytes.Buffer
	w, err := NewSegmentWriter(&buf, WriterOptions{Org: org, SegmentID: segID, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteEvent(evs[0]); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("unexpected bytes written for open first row group: %d", buf.Len())
	}
	// Writing the second row flushes the first one-row group to the writer.
	if err := w.WriteEvent(evs[1]); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("row group bytes did not reach the io.Writer before Close")
	}
	beforeClose := buf.Len()
	if err := w.WriteEvent(evs[2]); err != nil {
		t.Fatal(err)
	}
	if buf.Len() <= beforeClose {
		t.Fatal("expected a second flushed row group before Close")
	}
	res, err := w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if int64(buf.Len()) != res.ObjectBytes || buf.Len() <= beforeClose {
		t.Fatalf("final size %d / result %d", buf.Len(), res.ObjectBytes)
	}

	// A writer error propagates from the flush path and sticks.
	sentinel := errors.New("disk full")
	fw := &failingWriter{err: sentinel, n: 4} // allow the header magic then fail
	w2, err := NewSegmentWriter(fw, WriterOptions{Org: org, SegmentID: segID, Limits: limits})
	if err != nil {
		t.Fatal(err)
	}
	if err := w2.WriteEvent(evs[0]); err != nil {
		t.Fatalf("first write should buffer: %v", err)
	}
	err = w2.WriteEvent(evs[1])
	if !errors.Is(err, sentinel) {
		t.Fatalf("flush error = %v, want %v", err, sentinel)
	}
	if _, cerr := w2.Close(); !errors.Is(cerr, sentinel) {
		t.Fatalf("Close after write error = %v, want %v", cerr, sentinel)
	}
}

// rawParquetOptions controls writeRawParquet for reader fail-closed tests.
type rawParquetOptions struct {
	codec      compress.Codec
	kv         map[string]string
	skipOK     bool
	pageBuffer int
}

func writeRawParquet(t *testing.T, schema *parquet.Schema, rows []parquet.Row, opts rawParquetOptions) []byte {
	t.Helper()
	if opts.codec == nil {
		opts.codec = &zstd.Codec{Level: zstd.SpeedDefault}
	}
	var buf bytes.Buffer
	cfg := parquet.DefaultWriterConfig()
	cfg.Schema = schema
	cfg.CreatedBy = fixedCreatedBy
	cfg.DataPageVersion = fixedDataPageVer
	cfg.DataPageStatistics = true
	cfg.PageBufferSize = fixedPageBuffer
	if opts.pageBuffer > 0 {
		cfg.PageBufferSize = opts.pageBuffer
	}
	cfg.WriteBufferSize = -1
	cfg.Compression = opts.codec
	cfg.Encodings = plainEncodings()
	cfg.KeyValueMetadata = opts.kv
	if opts.skipOK {
		for _, name := range []string{"org", "type", "actor", "subject", "writer", "prev_hash", "hash", "body"} {
			cfg.SkipPageStatistics = append(cfg.SkipPageStatistics, []string{name})
			cfg.SkipPageBounds = append(cfg.SkipPageBounds, []string{name})
		}
	}
	pw := parquet.NewWriter(&buf, cfg)
	if len(rows) > 0 {
		if _, err := pw.WriteRows(rows); err != nil {
			t.Fatalf("raw WriteRows: %v", err)
		}
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("raw Close: %v", err)
	}
	return buf.Bytes()
}

var _ = hex.DecodeString
var _ = snappy.Codec{}
var _ = gzip.Codec{}
var _ = brotli.Codec{}
var _ = lz4.Codec{}
var _ = uncompressed.Codec{}
