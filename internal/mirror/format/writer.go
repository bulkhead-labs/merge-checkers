package format

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"sort"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/parquet-go/parquet-go/encoding"
)

// WriterOptions configures a SegmentWriter.
type WriterOptions struct {
	Org       string
	SegmentID string
	Limits    Limits
}

// SegmentWriter writes one deterministic mc-event-mirror-v1 Parquet segment
// to an io.Writer (never seeking). It buffers only the current row group and
// flushes it before a row would exceed the row count or uncompressed byte
// bound; a row is never split.
type SegmentWriter struct {
	hw      *hashWriter
	pw      *parquet.Writer
	schema  *parquet.Schema
	limits  Limits
	summary Summary

	rg        rowGroupEstimate
	bodyBytes int64
	rowGroups int64

	failed error
	closed bool
	result SegmentResult
}

// NewSegmentWriter creates a streaming segment writer for opts.Org and
// opts.SegmentID. Zero Limits fields use DefaultLimits.
func NewSegmentWriter(w io.Writer, opts WriterOptions) (*SegmentWriter, error) {
	if w == nil {
		return nil, newErr(ErrInvalidArgument, "new writer", "", "nil writer")
	}
	if err := validateOrg(opts.Org); err != nil {
		return nil, err
	}
	if !isLowerHex(opts.SegmentID, SegmentIDHexLen) {
		return nil, newErr(ErrInvalidArgument, "new writer", "segment_id", "must be 32 lowercase hex characters")
	}
	limits, err := opts.Limits.withDefaults()
	if err != nil {
		return nil, err
	}
	schema := segmentSchema()
	cfg := parquet.DefaultWriterConfig()
	cfg.Schema = schema
	cfg.CreatedBy = fixedCreatedBy
	cfg.DataPageVersion = fixedDataPageVer
	cfg.DataPageStatistics = true
	cfg.PageBufferSize = fixedPageBuffer
	// A non-positive WriteBufferSize in the applied config makes parquet-go
	// write directly to the caller's writer (no internal bufio), so Flush
	// streams row-group bytes before Close. The config merger treats zero as
	// unset, so -1 selects the direct path. It does not affect encoded bytes.
	cfg.WriteBufferSize = -1
	cfg.MaxRowsPerRowGroup = math.MaxInt64
	cfg.Compression = &zstd.Codec{Level: zstd.SpeedDefault}
	// Use the canonical safe subset: DATA_PAGE_V2 data pages encoded PLAIN on
	// every column, with no dictionary pages or expanding encodings.
	cfg.Encodings = plainEncodings()
	// Parquet page/footer statistics can duplicate arbitrary byte-array values
	// (including body) into headers and the footer. Keep statistics deterministic
	// on fixed-width seq/at rows only; skip page stats/bounds for byte arrays.
	for _, name := range []string{"org", "type", "actor", "subject", "writer", "prev_hash", "hash", "body"} {
		cfg.SkipPageStatistics = append(cfg.SkipPageStatistics, []string{name})
		cfg.SkipPageBounds = append(cfg.SkipPageBounds, []string{name})
	}
	hw := &hashWriter{w: w, h: sha256.New()}
	pw := parquet.NewWriter(hw, cfg)
	return &SegmentWriter{
		hw:     hw,
		pw:     pw,
		schema: schema,
		limits: limits,
		summary: Summary{
			Org:       opts.Org,
			SegmentID: opts.SegmentID,
		},
	}, nil
}

// plainEncodings forces PLAIN data encoding for every physical kind so the
// writer never emits dictionary or expanding encodings.
func plainEncodings() map[parquet.Kind]encoding.Encoding {
	plain := &parquet.Plain
	return map[parquet.Kind]encoding.Encoding{
		parquet.Boolean:           plain,
		parquet.Int32:             plain,
		parquet.Int64:             plain,
		parquet.Int96:             plain,
		parquet.Float:             plain,
		parquet.Double:            plain,
		parquet.ByteArray:         plain,
		parquet.FixedLenByteArray: plain,
	}
}

type hashWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (hw *hashWriter) Write(p []byte) (int, error) {
	n, err := hw.w.Write(p)
	if n > 0 {
		_, _ = hw.h.Write(p[:n])
		hw.n += int64(n)
	}
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

type rowGroupEstimate struct {
	rows int64
	raw  [numColumns]int64
}

func (e *rowGroupEstimate) pageThreshold() int64 {
	return fixedPageBuffer * 98 / 100
}

func (e *rowGroupEstimate) add(raw [numColumns]int64) {
	e.rows++
	for c := range raw {
		e.raw[c] += raw[c]
	}
}

// estimate returns a conservative upper bound on the Parquet row group's
// TotalByteSize (the sum of column chunk TotalUncompressedSize, which includes
// page headers and statistics). The bound covers the determined writer
// encodings (PLAIN for int64, default delta-length for byte arrays) and page
// headers without page/footer statistics on byte-array columns.
func (e *rowGroupEstimate) estimate() int64 {
	threshold := e.pageThreshold()
	var total int64
	for c := 0; c < numColumns; c++ {
		raw := e.raw[c]
		if raw == 0 {
			continue
		}
		// Upper bound on page count: one page plus one per full page threshold
		// plus one per value larger than the page buffer.
		pages := int64(1) + raw/threshold
		if c == colSeq || c == colAt {
			total += raw + pages*(512+16)
		} else {
			// 2x covers byte-array value encoding plus headers/length framing.
			total += 2*raw + pages*512
		}
	}
	return total
}

func rowSizes(org string, seq, atMicros int64, typ, actor, subject, writer, prevHash, hash string, body []byte) [numColumns]int64 {
	var s [numColumns]int64
	s[colOrg] = 4 + int64(len(org))
	s[colSeq] = 8
	s[colAt] = 8
	s[colType] = 4 + int64(len(typ))
	s[colActor] = 4 + int64(len(actor))
	s[colSubject] = 4 + int64(len(subject))
	s[colWriter] = 4 + int64(len(writer))
	s[colPrevHash] = 4 + int64(len(prevHash))
	s[colHash] = 4 + int64(len(hash))
	s[colBody] = 4 + int64(len(body))
	return s
}

func (w *SegmentWriter) fail(err error) error {
	if w.failed == nil {
		w.failed = err
	}
	return w.failed
}

func wrapWriteErr(op string, err error) error {
	if err == nil {
		return nil
	}
	var fe *Error
	if errors.As(err, &fe) {
		return err
	}
	return fmt.Errorf("mirror format %s: %w", op, err)
}

// WriteEvent validates an event and appends its row. It re-decodes the body
// with events.Decode, checks copied envelope columns, writer role, org/seq
// continuity, genesis and hash chain rules, and all limits before writing.
// After any error the writer is failed and must not be reused.
func (w *SegmentWriter) WriteEvent(ev events.Event) error {
	const op = "write event"
	if w.closed || w.failed != nil {
		if w.failed != nil {
			return w.failed
		}
		return newErr(ErrInvalidArgument, op, "", "writer is closed")
	}
	seq := ev.Seq
	if seq < 0 {
		seq = 0
	}
	if len(ev.Body) > events.MaxBodyBytes {
		return w.fail(seqErr(ErrLimits, op, seq, "body", fmt.Sprintf("length %d exceeds per-row limit", len(ev.Body))))
	}
	env, err := events.Decode(ev.Body)
	if err != nil {
		if errors.Is(err, events.ErrNotCanonical) {
			return w.fail(seqErr(ErrBodyInvalid, op, seq, "body", "body is not canonical JCS"))
		}
		return w.fail(seqErr(ErrBodyInvalid, op, seq, "body", "body failed strict canonical decode"))
	}
	if ev.V != env.V || ev.Org != env.Org || ev.Seq != env.Seq || ev.At != env.At ||
		ev.Type != env.Type || ev.Actor != env.Actor || ev.Subject != env.Subject || ev.Writer != env.Writer {
		return w.fail(seqErr(ErrRowColumns, op, env.Seq, "envelope", "event envelope differs from canonical body"))
	}
	if !validWriterRole(env.Writer) {
		return w.fail(seqErr(ErrRowColumns, op, env.Seq, "writer", "writer role is not permitted"))
	}
	if env.Org != w.summary.Org {
		return w.fail(seqErr(ErrChain, op, env.Seq, "org", "event org differs from segment org"))
	}
	if ev.Hash != events.Hash(ev.PrevHash, ev.Body) {
		return w.fail(seqErr(ErrChain, op, env.Seq, "hash", "hash does not equal sha256(prev_hash || body)"))
	}
	at, err := time.Parse(AtLayout, env.At)
	if err != nil {
		return w.fail(seqErr(ErrBodyInvalid, op, env.Seq, "at", "invalid at timestamp"))
	}
	at = at.UTC()
	prevHex := hex.EncodeToString(ev.PrevHash[:])
	hashHex := hex.EncodeToString(ev.Hash[:])

	if w.summary.Count == 0 {
		if env.Seq == 1 {
			if prevHex != GenesisHashHex {
				return w.fail(seqErr(ErrChain, op, env.Seq, "prev_hash", "seq 1 requires the all-zero genesis hash"))
			}
		} else if prevHex == GenesisHashHex {
			return w.fail(seqErr(ErrChain, op, env.Seq, "prev_hash", "non-genesis first row requires a non-zero previous hash"))
		}
	} else {
		if env.Seq != w.summary.LastSeq+1 {
			return w.fail(seqErr(ErrChain, op, env.Seq, "seq", "sequence is not contiguous"))
		}
		if prevHex != w.summary.LastHash {
			return w.fail(seqErr(ErrChain, op, env.Seq, "prev_hash", "prev_hash does not match previous hash"))
		}
	}

	if w.summary.Count+1 > w.limits.SegmentMaxEvents {
		return w.fail(seqErr(ErrLimits, op, env.Seq, "segment", "segment event limit exceeded"))
	}
	if w.bodyBytes+int64(len(ev.Body)) > w.limits.SegmentMaxBodyBytes {
		return w.fail(seqErr(ErrLimits, op, env.Seq, "segment", "segment body byte limit exceeded"))
	}

	sizes := rowSizes(env.Org, env.Seq, at.UnixMicro(), env.Type, env.Actor, env.Subject, env.Writer, prevHex, hashHex, ev.Body)
	next := w.rg
	next.add(sizes)
	if w.rg.rows > 0 && (next.rows > w.limits.RowGroupMaxRows || next.estimate() > w.limits.RowGroupMaxBytes) {
		// Flushing opens room for this row in a new row group, so the segment
		// would hold at least rowGroups+2 groups.
		if w.rowGroups+2 > w.limits.MaxRowGroupsPerSegment {
			return w.fail(seqErr(ErrLimits, op, env.Seq, "row group", "segment row group limit exceeded"))
		}
		if err := w.flushRowGroup(); err != nil {
			return w.fail(err)
		}
		next = rowGroupEstimate{}
		next.add(sizes)
	}
	if next.estimate() > w.limits.RowGroupMaxBytes {
		return w.fail(seqErr(ErrLimits, op, env.Seq, "row group", "single row exceeds row group byte limit"))
	}

	row := parquet.Row{
		parquet.ValueOf(env.Org).Level(0, 0, colOrg),
		parquet.ValueOf(env.Seq).Level(0, 0, colSeq),
		parquet.ValueOf(at.UnixMicro()).Level(0, 0, colAt),
		parquet.ValueOf(env.Type).Level(0, 0, colType),
		parquet.ValueOf(env.Actor).Level(0, 0, colActor),
		parquet.ValueOf(env.Subject).Level(0, 0, colSubject),
		parquet.ValueOf(env.Writer).Level(0, 0, colWriter),
		parquet.ValueOf(prevHex).Level(0, 0, colPrevHash),
		parquet.ValueOf(hashHex).Level(0, 0, colHash),
		parquet.ValueOf(ev.Body).Level(0, 0, colBody),
	}
	n, err := w.pw.WriteRows([]parquet.Row{row})
	if err != nil {
		return w.fail(wrapWriteErr(op, err))
	}
	if n != 1 {
		return w.fail(seqErr(ErrInvalidParquet, op, env.Seq, "row", "parquet writer did not accept row"))
	}
	w.rg = next
	w.bodyBytes += int64(len(ev.Body))
	if w.summary.Count == 0 {
		w.summary.FirstSeq = env.Seq
		w.summary.FirstPrevHash = prevHex
		w.summary.FirstAt = at
	}
	w.summary.LastSeq = env.Seq
	w.summary.LastHash = hashHex
	w.summary.LastAt = at
	w.summary.Count++
	return nil
}

func (w *SegmentWriter) flushRowGroup() error {
	if w.rg.rows == 0 {
		return nil
	}
	if w.rowGroups >= w.limits.MaxRowGroupsPerSegment {
		return newErr(ErrLimits, "flush row group", "row_groups", "segment row group limit exceeded")
	}
	if err := w.pw.Flush(); err != nil {
		return wrapWriteErr("flush row group", err)
	}
	w.rg = rowGroupEstimate{}
	w.rowGroups++
	return nil
}

// Close flushes the last row group, writes the exact eight footer metadata
// keys and the Parquet footer, and returns the completed segment summary,
// object byte length and SHA-256. Closing with zero rows returns
// ErrEmptySegment and writes no valid segment. Underlying write errors
// propagate; there is no partial success.
func (w *SegmentWriter) Close() (SegmentResult, error) {
	const op = "close"
	if w.closed {
		if w.failed != nil {
			return SegmentResult{}, w.failed
		}
		return w.result, nil
	}
	if w.failed != nil {
		w.closed = true
		return SegmentResult{}, w.failed
	}
	if w.summary.Count == 0 {
		w.closed = true
		w.failed = newErr(ErrEmptySegment, op, "", "segment has no events")
		return SegmentResult{}, w.failed
	}
	if err := w.summaryCheck(); err != nil {
		w.closed = true
		return SegmentResult{}, w.fail(err)
	}
	if err := w.flushRowGroup(); err != nil {
		w.closed = true
		return SegmentResult{}, w.fail(err)
	}
	meta := footerMetadataFor(w.summary)
	keys := make([]string, 0, len(footerKeys))
	for _, k := range footerKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v, ok := meta[k]
		if !ok || v == "" {
			w.closed = true
			return SegmentResult{}, w.fail(newErr(ErrFooterMetadata, op, k, "missing footer value"))
		}
		w.pw.SetKeyValueMetadata(k, v)
	}
	if err := w.pw.Close(); err != nil {
		w.closed = true
		return SegmentResult{}, w.fail(wrapWriteErr("write footer", err))
	}
	if w.hw.n < 12 {
		w.closed = true
		return SegmentResult{}, w.fail(newErr(ErrInvalidParquet, "close", "object", "parquet output is too short"))
	}
	sum := w.summary
	sum.Count = sum.LastSeq - sum.FirstSeq + 1
	w.result = SegmentResult{
		Summary:      sum,
		ObjectBytes:  w.hw.n,
		ObjectSHA256: hex.EncodeToString(w.hw.h.Sum(nil)),
	}
	w.closed = true
	return w.result, nil
}

func (w *SegmentWriter) summaryCheck() error {
	return validateSummary(w.summary, "close")
}
