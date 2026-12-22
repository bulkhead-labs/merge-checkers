package audit_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/compress/zstd"
	"github.com/parquet-go/parquet-go/deprecated"
	"github.com/parquet-go/parquet-go/encoding"
	pformat "github.com/parquet-go/parquet-go/format"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
)

const s114RawSegID = "0123456789abcdef0123456789abcdef"

type s114RawRow struct {
	Org      string
	Seq      int64
	At       time.Time
	Type     string
	Actor    string
	Subject  string
	Writer   string
	PrevHash string
	Hash     string
	Body     []byte
}

type s114PlainInt64Type struct{ parquet.Type }

func (s114PlainInt64Type) Length() int                              { return 0 }
func (s114PlainInt64Type) LogicalType() *pformat.LogicalType        { return nil }
func (s114PlainInt64Type) ConvertedType() *deprecated.ConvertedType { return nil }

type s114NoLengthTimestampType struct{ parquet.Type }

func (s114NoLengthTimestampType) Length() int { return 0 }

type s114OrderedGroup struct {
	parquet.Group
	order []string
}

func (g s114OrderedGroup) Fields() []parquet.Field {
	all := g.Group.Fields()
	byName := make(map[string]parquet.Field, len(all))
	for _, f := range all {
		byName[f.Name()] = f
	}
	out := make([]parquet.Field, 0, len(g.order))
	for _, name := range g.order {
		out = append(out, &s114OrderedField{Field: byName[name], name: name})
	}
	return out
}

type s114OrderedField struct {
	parquet.Field
	name string
}

func (f *s114OrderedField) Name() string { return f.name }
func (f *s114OrderedField) Value(base reflect.Value) reflect.Value {
	return f.Field.Value(base)
}

var s114ColumnNames = []string{
	"org", "seq", "at", "type", "actor", "subject", "writer", "prev_hash", "hash", "body",
}

func s114RawSchema() *parquet.Schema {
	g := s114OrderedGroup{Group: parquet.Group{}, order: s114ColumnNames}
	str := func() parquet.Node { return parquet.Required(parquet.String()) }
	g.Group["org"] = str()
	g.Group["seq"] = parquet.Required(parquet.Leaf(s114PlainInt64Type{Type: parquet.Int64Type}))
	g.Group["at"] = parquet.Required(parquet.Leaf(s114NoLengthTimestampType{Type: parquet.TimestampAdjusted(parquet.Microsecond, true).Type()}))
	g.Group["type"] = str()
	g.Group["actor"] = str()
	g.Group["subject"] = str()
	g.Group["writer"] = str()
	g.Group["prev_hash"] = str()
	g.Group["hash"] = str()
	g.Group["body"] = parquet.Required(parquet.Leaf(parquet.ByteArrayType))
	return parquet.NewSchema("mc_event_mirror_v1", g)
}

func s114RawParquet(t *testing.T, rows []s114RawRow, footer map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	cfg := parquet.DefaultWriterConfig()
	cfg.Schema = s114RawSchema()
	cfg.CreatedBy = "mc-event-mirror"
	cfg.DataPageVersion = 2
	cfg.DataPageStatistics = true
	cfg.PageBufferSize = 256 * 1024
	cfg.WriteBufferSize = -1
	cfg.MaxRowsPerRowGroup = math.MaxInt64
	cfg.Compression = &zstd.Codec{Level: zstd.SpeedDefault}
	plain := &parquet.Plain
	cfg.Encodings = map[parquet.Kind]encoding.Encoding{
		parquet.Boolean: plain, parquet.Int32: plain, parquet.Int64: plain,
		parquet.Int96: plain, parquet.Float: plain, parquet.Double: plain,
		parquet.ByteArray: plain, parquet.FixedLenByteArray: plain,
	}
	cfg.KeyValueMetadata = footer
	for _, name := range []string{"org", "type", "actor", "subject", "writer", "prev_hash", "hash", "body"} {
		cfg.SkipPageStatistics = append(cfg.SkipPageStatistics, []string{name})
		cfg.SkipPageBounds = append(cfg.SkipPageBounds, []string{name})
	}
	pw := parquet.NewWriter(&buf, cfg)
	prows := make([]parquet.Row, 0, len(rows))
	for _, r := range rows {
		prows = append(prows, parquet.Row{
			parquet.ValueOf(r.Org).Level(0, 0, 0),
			parquet.ValueOf(r.Seq).Level(0, 0, 1),
			parquet.ValueOf(r.At.UTC().UnixMicro()).Level(0, 0, 2),
			parquet.ValueOf(r.Type).Level(0, 0, 3),
			parquet.ValueOf(r.Actor).Level(0, 0, 4),
			parquet.ValueOf(r.Subject).Level(0, 0, 5),
			parquet.ValueOf(r.Writer).Level(0, 0, 6),
			parquet.ValueOf(r.PrevHash).Level(0, 0, 7),
			parquet.ValueOf(r.Hash).Level(0, 0, 8),
			parquet.ValueOf(r.Body).Level(0, 0, 9),
		})
	}
	if _, err := pw.WriteRows(prows); err != nil {
		t.Fatalf("raw WriteRows: %v", err)
	}
	if err := pw.Close(); err != nil {
		t.Fatalf("raw Close: %v", err)
	}
	return buf.Bytes()
}

func s114RawFooter(org, segID string, first, last int64, firstPrev, lastHash string) map[string]string {
	return map[string]string{
		"mc_format":          "mc-event-mirror-parquet",
		"mc_schema_version":  "1",
		"mc_org":             org,
		"mc_first_seq":       fmt.Sprintf("%d", first),
		"mc_last_seq":        fmt.Sprintf("%d", last),
		"mc_first_prev_hash": firstPrev,
		"mc_last_hash":       lastHash,
		"mc_segment_id":      segID,
	}
}

func (e *s114Env) uploadRawSegment(t *testing.T, org, segID string, first, last int64, firstPrev, lastHash string, firstAt, lastAt time.Time, rows []s114RawRow) s114Segment {
	t.Helper()
	// Build manifest first to derive exact object key; the Parquet footer is
	// generated with the same manifest endpoints.
	layout := format.KeyLayout{Prefix: e.prefix}
	sealedAt := lastAt.Add(time.Second)
	tmpSeq := format.Summary{
		Org: org, SegmentID: segID, FirstSeq: first, LastSeq: last, Count: last - first + 1,
		FirstPrevHash: firstPrev, LastHash: lastHash, FirstAt: firstAt, LastAt: lastAt,
	}
	// Compute manifest fields using placeholder object bytes, then rewrite
	// with actual bytes after building the Parquet file.
	placeholder := []byte("placeholder")
	pm, err := format.BuildManifest(tmpSeq, int64(len(placeholder)), s114Sha256Hex(placeholder), "mc 0.1.0", sealedAt, e.prefix)
	if err != nil {
		t.Fatalf("BuildManifest placeholder: %v", err)
	}
	footer := s114RawFooter(org, segID, first, last, firstPrev, lastHash)
	data := s114RawParquet(t, rows, footer)
	p, err := layout.ParseKey(pm.ObjectKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = p
	m, err := format.BuildManifest(tmpSeq, int64(len(data)), s114Sha256Hex(data), "mc 0.1.0", sealedAt, e.prefix)
	if err != nil {
		t.Fatalf("BuildManifest raw: %v", err)
	}
	if m.ObjectKey != pm.ObjectKey {
		t.Fatalf("object key changed between builds")
	}
	mb, err := m.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	a, err := format.BuildAnchor(m, e.prefix)
	if err != nil {
		t.Fatal(err)
	}
	ab, err := a.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	manifestKey, _ := layout.ManifestKey(org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	anchorKey, _ := layout.AnchorKey(org, m.FirstSeq, m.LastSeq, m.SegmentID, p.Date)
	seg := s114Segment{data: data, m: m, manifestKey: manifestKey, anchorKey: anchorKey, mb: mb, ab: ab, anchor: a}
	e.uploadSegment(t, t.Context(), org, seg)
	return seg
}

func s114Sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

var _ = events.Hash
