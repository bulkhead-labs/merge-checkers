package format

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/parquet-go/parquet-go"
	"github.com/parquet-go/parquet-go/deprecated"
	"github.com/parquet-go/parquet-go/format"
)

// Format identifiers and bounds from docs/spec/event-log-mirror.md.
const (
	SchemaID       = "mc-event-mirror-v1"
	SchemaVersion  = 1
	FormatParquet  = "mc-event-mirror-parquet"
	FormatManifest = "mc-event-mirror-manifest-v1"
	FormatAnchor   = "mc-event-mirror-anchor-v1"

	RootSchemaName = "mc_event_mirror_v1"
	ManifestFormat = "parquet"
	ManifestCodec  = "zstd"
	ManifestV      = 1
	AnchorV        = 1

	SegmentIDHexLen   = 32
	HashHexLen        = 64
	MaxOrgBytes       = 255
	MaxWriterVerBytes = 128

	DateLayout     = "2006-01-02"
	AtLayout       = events.AtLayout
	GenesisHashHex = "0000000000000000000000000000000000000000000000000000000000000000"

	// MaxManifestBytes and MaxAnchorBytes cap strict JSON inputs before parse.
	MaxManifestBytes = 64 * 1024
	MaxAnchorBytes   = 16 * 1024

	// Parquet writer determinism controls.
	fixedCreatedBy   = "mc-event-mirror"
	fixedPageBuffer  = 256 * 1024
	fixedDataPageVer = 2
)

// Column order and names, matching the spec table and the committed fixture.
const (
	colOrg = iota
	colSeq
	colAt
	colType
	colActor
	colSubject
	colWriter
	colPrevHash
	colHash
	colBody
	numColumns
)

var columnNames = [numColumns]string{
	colOrg:      "org",
	colSeq:      "seq",
	colAt:       "at",
	colType:     "type",
	colActor:    "actor",
	colSubject:  "subject",
	colWriter:   "writer",
	colPrevHash: "prev_hash",
	colHash:     "hash",
	colBody:     "body",
}

var footerKeys = [8]string{
	"mc_format",
	"mc_schema_version",
	"mc_org",
	"mc_first_seq",
	"mc_last_seq",
	"mc_first_prev_hash",
	"mc_last_hash",
	"mc_segment_id",
}

var (
	hexLowerPattern = regexp.MustCompile(`^[0-9a-f]+$`)
	datePattern     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

const (
	// DefaultSegmentMaxEvents is the spec default segment event bound.
	DefaultSegmentMaxEvents int64 = 10000
	// DefaultSegmentMaxBodyBytes is the spec default raw body bound (64 MiB).
	DefaultSegmentMaxBodyBytes int64 = 64 * 1024 * 1024
	// DefaultRowGroupMaxRows is the spec default row group row bound.
	DefaultRowGroupMaxRows int64 = 2000
	// DefaultRowGroupMaxBytes is the spec default uncompressed row group bound (4 MiB).
	DefaultRowGroupMaxBytes int64 = 4 * 1024 * 1024
	// DefaultMaxObjectBytes bounds a Parquet segment read into memory buffers.
	// A segment holds at most 64 MiB of raw body bytes; 256 MiB leaves room for
	// column overhead and incompressible data while still bounding hostile input.
	DefaultMaxObjectBytes int64 = 256 * 1024 * 1024
	// DefaultMaxFooterBytes bounds the Parquet footer read before parsing.
	DefaultMaxFooterBytes int64 = 4 * 1024 * 1024
	// DefaultMaxPageBytes bounds each Parquet page's compressed and uncompressed
	// body size before parquet-go allocates a page buffer.
	DefaultMaxPageBytes int64 = 4 * 1024 * 1024
	// DefaultMaxPageHeaderBytes bounds each compact-Thrift Parquet page header.
	DefaultMaxPageHeaderBytes int64 = 64 * 1024
	// DefaultMaxPagesPerChunk bounds the number of pages scanned in one column
	// chunk before failing closed.
	DefaultMaxPagesPerChunk int64 = 4096
	// DefaultMaxRowGroupsPerSegment bounds the number of row groups in one
	// segment before failing closed, both when writing and before footer parse.
	DefaultMaxRowGroupsPerSegment int64 = 1024
)

// Limits bounds segment, row group and reader resources. Zero fields take the
// DefaultLimits value; negative values are rejected. WriterOptions and
// OpenSegment normalize zero fields with withDefaults.
type Limits struct {
	SegmentMaxEvents       int64
	SegmentMaxBodyBytes    int64
	RowGroupMaxRows        int64
	RowGroupMaxBytes       int64
	MaxObjectBytes         int64
	MaxFooterBytes         int64
	MaxPageBytes           int64
	MaxPageHeaderBytes     int64
	MaxPagesPerChunk       int64
	MaxRowGroupsPerSegment int64
}

// DefaultLimits returns the spec defaults plus reader safety bounds.
func DefaultLimits() Limits {
	return Limits{
		SegmentMaxEvents:       DefaultSegmentMaxEvents,
		SegmentMaxBodyBytes:    DefaultSegmentMaxBodyBytes,
		RowGroupMaxRows:        DefaultRowGroupMaxRows,
		RowGroupMaxBytes:       DefaultRowGroupMaxBytes,
		MaxObjectBytes:         DefaultMaxObjectBytes,
		MaxFooterBytes:         DefaultMaxFooterBytes,
		MaxPageBytes:           DefaultMaxPageBytes,
		MaxPageHeaderBytes:     DefaultMaxPageHeaderBytes,
		MaxPagesPerChunk:       DefaultMaxPagesPerChunk,
		MaxRowGroupsPerSegment: DefaultMaxRowGroupsPerSegment,
	}
}

func (l Limits) withDefaults() (Limits, error) {
	def := DefaultLimits()
	if l.SegmentMaxEvents < 0 || l.SegmentMaxBodyBytes < 0 || l.RowGroupMaxRows < 0 ||
		l.RowGroupMaxBytes < 0 || l.MaxObjectBytes < 0 || l.MaxFooterBytes < 0 ||
		l.MaxPageBytes < 0 || l.MaxPageHeaderBytes < 0 || l.MaxPagesPerChunk < 0 ||
		l.MaxRowGroupsPerSegment < 0 {
		return Limits{}, newErr(ErrLimits, "limits", "", "negative limit")
	}
	if l.SegmentMaxEvents == 0 {
		l.SegmentMaxEvents = def.SegmentMaxEvents
	}
	if l.SegmentMaxBodyBytes == 0 {
		l.SegmentMaxBodyBytes = def.SegmentMaxBodyBytes
	}
	if l.RowGroupMaxRows == 0 {
		l.RowGroupMaxRows = def.RowGroupMaxRows
	}
	if l.RowGroupMaxBytes == 0 {
		l.RowGroupMaxBytes = def.RowGroupMaxBytes
	}
	if l.MaxObjectBytes == 0 {
		l.MaxObjectBytes = def.MaxObjectBytes
	}
	if l.MaxFooterBytes == 0 {
		l.MaxFooterBytes = def.MaxFooterBytes
	}
	if l.MaxPageBytes == 0 {
		l.MaxPageBytes = def.MaxPageBytes
	}
	if l.MaxPageHeaderBytes == 0 {
		l.MaxPageHeaderBytes = def.MaxPageHeaderBytes
	}
	if l.MaxPagesPerChunk == 0 {
		l.MaxPagesPerChunk = def.MaxPagesPerChunk
	}
	if l.MaxRowGroupsPerSegment == 0 {
		l.MaxRowGroupsPerSegment = def.MaxRowGroupsPerSegment
	}
	if l.RowGroupMaxRows < 1 || l.RowGroupMaxBytes < 1 || l.SegmentMaxEvents < 1 ||
		l.SegmentMaxBodyBytes < 1 || l.MaxObjectBytes < 12 || l.MaxFooterBytes < 1 ||
		l.MaxPageBytes < 1 || l.MaxPageHeaderBytes < 1 || l.MaxPagesPerChunk < 1 ||
		l.MaxRowGroupsPerSegment < 1 {
		return Limits{}, newErr(ErrLimits, "limits", "", "limit below minimum")
	}
	return l, nil
}

// Summary is the segment-level identity and endpoint set shared by the writer
// result, reader summary and manifest checks.
type Summary struct {
	Org           string
	SegmentID     string
	FirstSeq      int64
	LastSeq       int64
	Count         int64
	FirstPrevHash string
	LastHash      string
	FirstAt       time.Time
	LastAt        time.Time
}

// SegmentResult is returned by SegmentWriter.Close.
type SegmentResult struct {
	Summary
	ObjectBytes  int64
	ObjectSHA256 string
}

// Row is one validated Parquet row. At is UTC truncated to microseconds.
type Row struct {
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

// Envelope returns the decoded event envelope and chain fields.
func (r Row) Event() events.Event {
	var prev, hash [32]byte
	_, _ = hex.Decode(prev[:], []byte(r.PrevHash))
	_, _ = hex.Decode(hash[:], []byte(r.Hash))
	env, _ := events.Decode(r.Body)
	return events.Event{Envelope: env, Body: r.Body, PrevHash: prev, Hash: hash}
}

// validateOrg mirrors internal/events' org rule: valid UTF-8, 1..255 bytes,
// no control characters.
func validateOrg(org string) error {
	if !utf8.ValidString(org) {
		return newErr(ErrInvalidArgument, "org", "org", "invalid UTF-8")
	}
	if n := len(org); n < 1 || n > MaxOrgBytes {
		return newErr(ErrInvalidArgument, "org", "org", fmt.Sprintf("length %d outside 1..%d", n, MaxOrgBytes))
	}
	for _, r := range org {
		if unicode.IsControl(r) {
			return newErr(ErrInvalidArgument, "org", "org", "contains control character")
		}
	}
	return nil
}

func isLowerHex(s string, n int) bool {
	return len(s) == n && hexLowerPattern.MatchString(s)
}

func decodeHashHex(s string) ([32]byte, bool) {
	var out [32]byte
	if !isLowerHex(s, HashHexLen) {
		return out, false
	}
	_, err := hex.Decode(out[:], []byte(s))
	return out, err == nil
}

func validateDate(date string) error {
	if !datePattern.MatchString(date) {
		return newErr(ErrInvalidArgument, "key", "date", "date is not YYYY-MM-DD")
	}
	t, err := time.Parse(DateLayout, date)
	if err != nil || t.UTC().Format(DateLayout) != date {
		return newErr(ErrInvalidArgument, "key", "date", "invalid calendar date")
	}
	return nil
}

// validateAtFormat validates the exact envelope timestamp layout.
func validateAtFormat(s string) (time.Time, error) {
	if len(s) != len(AtLayout) {
		return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "wrong timestamp length")
	}
	// The atPattern check is cheap and rejects structural mismatches before
	// time.Parse; time.Parse alone accepts some layouts too loosely.
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 4, 7:
			if c != '-' {
				return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid timestamp separator")
			}
		case 10:
			if c != 'T' {
				return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid timestamp separator")
			}
		case 13, 16:
			if c != ':' {
				return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid timestamp separator")
			}
		case 19:
			if c != '.' {
				return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid timestamp separator")
			}
		case 26:
			if c != 'Z' {
				return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid timestamp suffix")
			}
		default:
			if c < '0' || c > '9' {
				return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid timestamp digit")
			}
		}
	}
	t, err := time.Parse(AtLayout, s)
	if err != nil || t.UTC().Format(AtLayout) != s {
		return time.Time{}, newErr(ErrInvalidArgument, "timestamp", "sealed_at", "invalid UTC timestamp")
	}
	return t.UTC(), nil
}

// plainInt64Type is the Parquet INT64 physical type with no logical or
// converted annotation, as required by the spec for seq.
type plainInt64Type struct{ parquet.Type }

func (plainInt64Type) Length() int                              { return 0 }
func (plainInt64Type) LogicalType() *format.LogicalType         { return nil }
func (plainInt64Type) ConvertedType() *deprecated.ConvertedType { return nil }

// noLengthTimestampType keeps the adjusted microsecond TIMESTAMP logical and
// converted types but omits the optional type_length annotation.
type noLengthTimestampType struct{ parquet.Type }

func (noLengthTimestampType) Length() int { return 0 }

// orderedGroup preserves the spec's column order (parquet.Group sorts its
// fields alphabetically by name).
type orderedGroup struct {
	parquet.Group
	order []string
}

func (g orderedGroup) Fields() []parquet.Field {
	all := g.Group.Fields()
	byName := make(map[string]parquet.Field, len(all))
	for _, f := range all {
		byName[f.Name()] = f
	}
	out := make([]parquet.Field, 0, len(g.order))
	for _, name := range g.order {
		out = append(out, &orderedField{Field: byName[name], name: name})
	}
	return out
}

type orderedField struct {
	parquet.Field
	name string
}

func (f *orderedField) Name() string { return f.name }

func (f *orderedField) Value(base reflect.Value) reflect.Value {
	return f.Field.Value(base)
}

func columnNode(i int) parquet.Node {
	str := func() parquet.Node { return parquet.Required(parquet.String()) }
	switch i {
	case colOrg, colType, colActor, colSubject, colWriter, colPrevHash, colHash:
		return str()
	case colSeq:
		return parquet.Required(parquet.Leaf(plainInt64Type{Type: parquet.Int64Type}))
	case colAt:
		return parquet.Required(parquet.Leaf(noLengthTimestampType{Type: parquet.TimestampAdjusted(parquet.Microsecond, true).Type()}))
	case colBody:
		return parquet.Required(parquet.Leaf(parquet.ByteArrayType))
	default:
		panic("unknown column index")
	}
}

func segmentSchema() *parquet.Schema {
	g := orderedGroup{
		Group: parquet.Group{},
		order: columnNames[:],
	}
	for i, name := range columnNames {
		g.Group[name] = columnNode(i)
	}
	return parquet.NewSchema(RootSchemaName, g)
}

// footerValue expected formats.
func footerMetadataFor(s Summary) map[string]string {
	return map[string]string{
		"mc_format":          FormatParquet,
		"mc_schema_version":  fmt.Sprintf("%d", SchemaVersion),
		"mc_org":             s.Org,
		"mc_first_seq":       fmt.Sprintf("%d", s.FirstSeq),
		"mc_last_seq":        fmt.Sprintf("%d", s.LastSeq),
		"mc_first_prev_hash": s.FirstPrevHash,
		"mc_last_hash":       s.LastHash,
		"mc_segment_id":      s.SegmentID,
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isGenesisHash(h string) bool { return h == GenesisHashHex }

// segmentKeyDate returns the UTC date component of an event time.
func segmentKeyDate(t time.Time) string {
	return t.UTC().Format(DateLayout)
}

// validateSummary checks the shared segment-level endpoint invariants.
func validateSummary(s Summary, op string) error {
	if err := validateOrg(s.Org); err != nil {
		return newErr(ErrInvalidArgument, op, "org", "invalid org")
	}
	if !isLowerHex(s.SegmentID, SegmentIDHexLen) {
		return newErr(ErrInvalidArgument, op, "segment_id", "must be 32 lowercase hex characters")
	}
	if s.FirstSeq < 1 {
		return newErr(ErrInvalidArgument, op, "first_seq", "must be at least 1")
	}
	if s.LastSeq < s.FirstSeq {
		return newErr(ErrInvalidArgument, op, "last_seq", "must be at least first_seq")
	}
	if s.Count != s.LastSeq-s.FirstSeq+1 {
		return newErr(ErrInvalidArgument, op, "count", "must equal last_seq-first_seq+1")
	}
	if _, ok := decodeHashHex(s.FirstPrevHash); !ok {
		return newErr(ErrInvalidArgument, op, "first_prev_hash", "must be 64 lowercase hex characters")
	}
	if _, ok := decodeHashHex(s.LastHash); !ok {
		return newErr(ErrInvalidArgument, op, "last_hash", "must be 64 lowercase hex characters")
	}
	if s.FirstSeq == 1 {
		if !isGenesisHash(s.FirstPrevHash) {
			return newErr(ErrChain, op, "first_prev_hash", "first_seq 1 requires the all-zero genesis hash")
		}
	} else if isGenesisHash(s.FirstPrevHash) {
		return newErr(ErrChain, op, "first_prev_hash", "nonzero first_seq requires a non-zero previous hash")
	}
	if s.FirstAt.IsZero() || s.LastAt.IsZero() {
		return newErr(ErrInvalidArgument, op, "at", "first/last at must be set")
	}
	return nil
}

func validWriterRole(w string) bool {
	return w == "mc_app" || w == "mc_worker" || w == "mc_signer"
}

func validateWriterVersion(v string) error {
	if len(v) == 0 || len(v) > MaxWriterVerBytes {
		return newErr(ErrManifestInvalid, "manifest", "writer_version", "length outside 1..128 bytes")
	}
	if !utf8.ValidString(v) {
		return newErr(ErrManifestInvalid, "manifest", "writer_version", "invalid UTF-8")
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return newErr(ErrManifestInvalid, "manifest", "writer_version", "contains control character")
		}
	}
	if !strings.HasPrefix(v, "mc ") || len(v) == len("mc ") {
		return newErr(ErrManifestInvalid, "manifest", "writer_version", "must have the form mc <version>")
	}
	ver := v[len("mc "):]
	if strings.TrimSpace(ver) != ver || ver == "" {
		return newErr(ErrManifestInvalid, "manifest", "writer_version", "version must be non-empty without surrounding whitespace")
	}
	return nil
}
