// Package pgblob implements blob.Store over Postgres with an insert-only,
// digest-checked blobs table.
package pgblob

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Store is the Postgres content-addressed blob store.
type Store struct {
	pool *pgxpool.Pool
}

var _ blob.Store = (*Store)(nil)

// New returns a Postgres blob store on pool.
func New(pool *pgxpool.Pool) (*Store, error) {
	if pool == nil {
		return nil, errors.New("pgblob: database pool is required")
	}
	return &Store{pool: pool}, nil
}

// Put stores data under its SHA-256 digest. Repeated puts are no-ops.
func (s *Store) Put(ctx context.Context, org string, data []byte) (blob.Digest, error) {
	if s == nil || s.pool == nil {
		return blob.Digest{}, errors.New("pgblob: nil store")
	}
	if org == "" {
		return blob.Digest{}, errors.New("pgblob: org is required")
	}
	if int64(len(data)) > blob.MaxBlobBytes {
		return blob.Digest{}, fmt.Errorf("%w: %d bytes", blob.ErrTooLarge, len(data))
	}
	d := blob.DigestOf(data)
	q := queries.New(s.pool)
	if err := q.PutBlob(ctx, queries.PutBlobParams{
		OrgID:  org,
		Digest: d[:],
		Size:   int64(len(data)),
		Data:   data,
	}); err != nil {
		return blob.Digest{}, fmt.Errorf("pgblob: put: %w", err)
	}
	return d, nil
}

// Get fetches the bytes for digest and fails closed on a mismatch.
func (s *Store) Get(ctx context.Context, org string, digest blob.Digest) ([]byte, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("pgblob: nil store")
	}
	if org == "" {
		return nil, errors.New("pgblob: org is required")
	}
	q := queries.New(s.pool)
	row, err := q.GetBlob(ctx, queries.GetBlobParams{OrgID: org, Digest: digest[:]})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, blob.ErrNotFound
		}
		return nil, fmt.Errorf("pgblob: get: %w", err)
	}
	if row.Size != int64(len(row.Data)) {
		return nil, fmt.Errorf("%w: stored size does not match data", blob.ErrDigestMismatch)
	}
	if got := blob.DigestOf(row.Data); got != digest {
		return nil, fmt.Errorf("%w: stored bytes do not match digest", blob.ErrDigestMismatch)
	}
	return append([]byte(nil), row.Data...), nil
}
