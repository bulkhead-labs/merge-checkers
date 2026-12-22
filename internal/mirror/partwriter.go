package mirror

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"time"

	"github.com/bulkhead-labs/merge-checkers/internal/s3"
)

// partWriter is a bounded streaming io.Writer for one data object. It buffers
// at most partBytes: if the whole object fits it is uploaded with a single
// conditional PutObject on Close; once the buffer fills it creates a multipart
// upload and UploadParts full buffers as they fill, holding at most one part
// buffer in memory. Any upload/complete failure aborts the multipart upload.
// The object key must be known before the first write.
type partWriter struct {
	ctx         context.Context
	client      *s3.Client
	key         string
	partBytes   int
	contentType string
	metadata    map[string]string
	onAbort     func()

	buf       []byte
	total     int64
	sha       hash.Hash
	uploadID  string
	parts     []s3.CompletedPart
	nextPart  int
	failed    error
	closed    bool
	completed bool
	bytes     int64
	digest    string
}

func newPartWriter(ctx context.Context, client *s3.Client, key string, partBytes int, contentType string, metadata map[string]string, onAbort func()) *partWriter {
	if partBytes < 1 {
		partBytes = 1
	}
	return &partWriter{
		ctx:         ctx,
		client:      client,
		key:         key,
		partBytes:   partBytes,
		contentType: contentType,
		metadata:    metadata,
		onAbort:     onAbort,
		sha:         sha256.New(),
	}
}

func (w *partWriter) fail(err error) error {
	if w.failed == nil {
		w.failed = err
		w.abort()
	}
	return w.failed
}

func (w *partWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, &mirrorError{phase: "upload data object", detail: "writer is closed"}
	}
	if w.failed != nil {
		return 0, w.failed
	}
	written := 0
	for len(p) > 0 {
		room := w.partBytes - len(w.buf)
		if room > len(p) {
			room = len(p)
		}
		w.buf = append(w.buf, p[:room]...)
		_, _ = w.sha.Write(p[:room])
		w.total += int64(room)
		p = p[room:]
		written += room
		if len(w.buf) == w.partBytes {
			if err := w.flushFullPart(); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

func (w *partWriter) ensureMultipart() error {
	if w.uploadID != "" {
		return nil
	}
	opts := s3.PutOptions{
		IfNoneMatch: "*",
		ContentType: w.contentType,
		Metadata:    w.metadata,
	}
	uploadID, err := w.client.CreateMultipartUpload(w.ctx, w.key, opts)
	if err != nil {
		return err
	}
	w.uploadID = uploadID
	return nil
}

func (w *partWriter) uploadPart(data []byte) error {
	if len(data) == 0 {
		return &mirrorError{phase: "upload data object", detail: "empty multipart part"}
	}
	if err := w.ensureMultipart(); err != nil {
		return err
	}
	if w.nextPart >= s3.MaxParts {
		return &mirrorError{phase: "upload data object", detail: "multipart part limit exceeded"}
	}
	partNumber := w.nextPart + 1
	part, err := w.client.UploadPart(w.ctx, w.key, w.uploadID, partNumber, s3.BytesPayload(data))
	if err != nil {
		return err
	}
	w.parts = append(w.parts, part)
	w.nextPart = partNumber
	return nil
}

func (w *partWriter) flushFullPart() error {
	if err := w.uploadPart(w.buf); err != nil {
		return w.fail(err)
	}
	// The part is uploaded; clear the buffer without retaining prior body
	// bytes in the backing array.
	clear(w.buf)
	w.buf = w.buf[:0]
	return nil
}

// Close completes the data object upload and returns its exact byte length and
// lower-hex SHA-256. A multipart upload is completed only after its final
// part; any error aborts it and publishes no complete object.
func (w *partWriter) Close() (int64, string, error) {
	if w.closed {
		return w.bytes, w.digest, w.failed
	}
	w.closed = true
	if w.failed != nil {
		w.abort()
		return 0, "", w.failed
	}
	if w.total == 0 {
		w.fail(&mirrorError{phase: "upload data object", detail: "empty data object"})
		return 0, "", w.failed
	}
	if w.uploadID == "" {
		// The whole object fits in one part buffer: signed conditional PUT.
		opts := s3.PutOptions{
			IfNoneMatch: "*",
			ContentType: w.contentType,
			Metadata:    w.metadata,
		}
		if _, err := w.client.PutObject(w.ctx, w.key, s3.BytesPayload(w.buf), opts); err != nil {
			var se *s3.Error
			if errors.As(err, &se) && se.IsConditional() {
				w.fail(&conflictError{op: "upload data object", reason: "existing object differs"})
			} else {
				w.fail(err)
			}
			return 0, "", w.failed
		}
		w.digest = hex.EncodeToString(w.sha.Sum(nil))
		w.bytes = w.total
		clear(w.buf)
		w.buf = nil
		w.completed = true
		return w.bytes, w.digest, nil
	}
	if len(w.buf) > 0 {
		if err := w.uploadPart(w.buf); err != nil {
			w.fail(err)
			return 0, "", w.failed
		}
		clear(w.buf)
		w.buf = nil
	}
	if len(w.parts) == 0 {
		w.fail(&mirrorError{phase: "upload data object", detail: "multipart upload has no parts"})
		return 0, "", w.failed
	}
	if _, err := w.client.CompleteMultipartUpload(w.ctx, w.key, w.uploadID, w.parts); err != nil {
		w.fail(err)
		return 0, "", w.failed
	}
	w.completed = true
	w.uploadID = ""
	w.digest = hex.EncodeToString(w.sha.Sum(nil))
	w.bytes = w.total
	return w.bytes, w.digest, nil
}

// abort best-effort aborts an in-progress multipart upload and clears the
// buffered part bytes. It is safe to call after Close or more than once.
func (w *partWriter) abort() {
	if w.buf != nil {
		clear(w.buf)
		w.buf = nil
	}
	if w.completed || w.uploadID == "" {
		return
	}
	uploadID := w.uploadID
	w.uploadID = ""
	ctx := w.ctx
	cancel := func() {}
	if ctx == nil || ctx.Err() != nil {
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	}
	defer cancel()
	_ = w.client.AbortMultipartUpload(ctx, w.key, uploadID)
	if w.onAbort != nil {
		w.onAbort()
	}
}

// discard drops a writer that has not completed an upload (for example a
// segment writer that failed before Close) and aborts any started multipart.
func (w *partWriter) discard() {
	if w.closed {
		return
	}
	w.closed = true
	w.fail(&mirrorError{phase: "upload data object", detail: "upload discarded"})
}
