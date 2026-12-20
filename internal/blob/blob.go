// Package blob defines a content-addressed byte store. Postgres in v0.1;
// S3 can come later behind the same interface.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// MaxBlobBytes caps one blob at 16 MiB.
const MaxBlobBytes int64 = 16 << 20

var (
	// ErrNotFound means the org has no blob with that digest.
	ErrNotFound = errors.New("blob: not found")
	// ErrDigestMismatch means stored bytes do not match the requested digest.
	ErrDigestMismatch = errors.New("blob: digest mismatch")
	// ErrTooLarge means bytes exceed MaxBlobBytes.
	ErrTooLarge = errors.New("blob: exceeds size limit")
)

// Digest is the SHA-256 content address of a blob.
type Digest [32]byte

// DigestOf returns the SHA-256 digest of data.
func DigestOf(data []byte) Digest {
	return Digest(sha256.Sum256(data))
}

// Hex returns the lowercase hex digest.
func (d Digest) Hex() string { return hex.EncodeToString(d[:]) }

// String returns the lowercase hex digest.
func (d Digest) String() string { return d.Hex() }

// ParseDigest parses a 64-character lowercase hex digest.
func ParseDigest(s string) (Digest, error) {
	var d Digest
	if len(s) != 64 {
		return d, fmt.Errorf("blob: digest must be 64 hex characters")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return d, fmt.Errorf("blob: invalid digest")
	}
	copy(d[:], b)
	return d, nil
}

// Store stores and fetches content-addressed bytes for one org.
type Store interface {
	// Put stores data under its SHA-256 digest and returns that digest.
	// Putting the same bytes again is a no-op.
	Put(ctx context.Context, org string, data []byte) (Digest, error)
	// Get returns the bytes for digest, fail-closed on a hash or size mismatch.
	Get(ctx context.Context, org string, digest Digest) ([]byte, error)
}
