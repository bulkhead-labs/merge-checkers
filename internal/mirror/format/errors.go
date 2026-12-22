package format

import (
	"errors"
	"fmt"
)

// Sentinel error kinds. Every returned format error wraps exactly one of these
// (or an underlying I/O error from a writer), so callers can classify failures
// with errors.Is. Error messages never contain event bodies, payload fields,
// manifest/anchor string values or secrets; they carry only the kind, operation,
// field name, sequence and length/hex metadata.
var (
	// ErrManifestInvalid means a manifest failed strict JSON/JCS decoding,
	// size cap, or field/key/range validation.
	ErrManifestInvalid = errors.New("mirror format: manifest invalid")
	// ErrAnchorInvalid means an anchor failed strict JSON/JCS decoding, size
	// cap, field, key or manifest-consistency validation.
	ErrAnchorInvalid = errors.New("mirror format: anchor invalid")
	// ErrUnsupportedVersion means a known-format object declares a schema,
	// manifest or anchor version other than 1.
	ErrUnsupportedVersion = errors.New("mirror format: unsupported version")
	// ErrSchema means the Parquet root schema or a column definition does not
	// exactly match mc-event-mirror-v1.
	ErrSchema = errors.New("mirror format: schema mismatch")
	// ErrFooterMetadata means the Parquet key-value metadata set or a footer
	// value is missing, extra or malformed.
	ErrFooterMetadata = errors.New("mirror format: footer metadata invalid")
	// ErrCompression means a column chunk does not use zstd compression.
	ErrCompression = errors.New("mirror format: unsupported compression")
	// ErrLimits means a Parquet object, footer, footer container/string,
	// column chunk, page, row group, row group count or row exceeds a
	// configured or format limit.
	ErrLimits = errors.New("mirror format: limit exceeded")
	// ErrInvalidParquet means the input is not a valid plain-footer Parquet
	// file (magic, footer structure, pages or metadata).
	ErrInvalidParquet = errors.New("mirror format: invalid parquet")
	// ErrTruncated means the object is shorter than its declared structure.
	ErrTruncated = errors.New("mirror format: truncated")
	// ErrBodyInvalid means a row body failed strict canonical event decoding.
	ErrBodyInvalid = errors.New("mirror format: body invalid")
	// ErrChain means sequence, prev_hash, hash or genesis chain rules failed.
	ErrChain = errors.New("mirror format: chain mismatch")
	// ErrRowColumns means row shape, column order/type or copied columns do
	// not match the decoded envelope.
	ErrRowColumns = errors.New("mirror format: row columns invalid")
	// ErrEmptySegment means Close was called on a segment with no rows.
	ErrEmptySegment = errors.New("mirror format: empty segment")
	// ErrInvalidArgument means a caller supplied an invalid option or key
	// component (for example a bad org, segment id or prefix).
	ErrInvalidArgument = errors.New("mirror format: invalid argument")
)

// Error is a sanitized format error. Kind is one of the sentinel errors above
// (or an underlying writer error for write propagation). Detail must never
// contain body bytes, payload fields, manifest/anchor string values or secrets.
type Error struct {
	Kind   error
	Op     string
	Seq    int64
	Field  string
	Detail string
}

// Error implements error.
func (e *Error) Error() string {
	msg := "mirror format"
	if e.Op != "" {
		msg += " " + e.Op
	}
	if e.Kind != nil {
		msg += ": " + e.Kind.Error()
	}
	if e.Field != "" {
		msg += " field=" + e.Field
	}
	if e.Seq != 0 {
		msg += fmt.Sprintf(" seq=%d", e.Seq)
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

// Unwrap returns Kind so errors.Is matches the sentinel.
func (e *Error) Unwrap() error { return e.Kind }

func newErr(kind error, op, field, detail string) *Error {
	return &Error{Kind: kind, Op: op, Field: field, Detail: detail}
}

func seqErr(kind error, op string, seq int64, field, detail string) *Error {
	return &Error{Kind: kind, Op: op, Seq: seq, Field: field, Detail: detail}
}
