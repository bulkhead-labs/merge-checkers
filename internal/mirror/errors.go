package mirror

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/bulkhead-labs/merge-checkers/internal/mirror/format"
	"github.com/bulkhead-labs/merge-checkers/internal/s3"
)

// verifyError is a failed closed event/head verification failure. Its text
// carries only the reason code and sequence, never event bytes or payload.
type verifyError struct {
	reason string
	seq    int64
}

func (e *verifyError) Error() string {
	return fmt.Sprintf("verify failed: reason=%s first_bad_seq=%d", e.reason, e.seq)
}

// conflictError is a sanitized write-once/state conflict. It never carries
// existing object bytes, credentials, signatures or error bodies.
type conflictError struct {
	op     string
	reason string
}

func (e *conflictError) Error() string {
	if e.op == "" {
		return "mirror conflict: " + e.reason
	}
	return "mirror conflict " + e.op + ": " + e.reason
}

// mirrorError is a controlled sanitized failure with a fixed phase/detail.
type mirrorError struct {
	phase  string
	detail string
}

func (e *mirrorError) Error() string {
	if e.detail == "" {
		return "mirror " + e.phase + " failed"
	}
	return "mirror " + e.phase + ": " + e.detail
}

const maxLastErrorBytes = 512

// sanitizeError converts any error from the exporter's dependencies into a
// bounded, secret-free string suitable for logs and mirror_state.last_error.
// S3 and format errors are designed to be sanitized already; unexpected
// dependency errors (for example database driver errors) are reduced to a
// fixed phase message so raw text can never leak values.
func sanitizeError(err error, phase string) string {
	if err == nil {
		return ""
	}
	var out string
	var ve *verifyError
	var ce *conflictError
	var me *mirrorError
	var se *s3.Error
	var fe *format.Error
	switch {
	case errors.As(err, &ve):
		out = ve.Error()
	case errors.As(err, &ce):
		out = ce.Error()
	case errors.As(err, &me):
		out = me.Error()
	case errors.As(err, &se):
		out = se.Error()
	case errors.As(err, &fe):
		out = fe.Error()
	case errors.Is(err, context.DeadlineExceeded):
		out = phase + ": deadline exceeded"
	case errors.Is(err, context.Canceled):
		out = phase + ": canceled"
	default:
		out = phase + ": failed"
	}
	out = strings.ToValidUTF8(out, "?")
	if len(out) > maxLastErrorBytes {
		cut := maxLastErrorBytes
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out
}
