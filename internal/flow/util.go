package flow

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/keys"
	"github.com/bulkhead-labs/merge-checkers/internal/prinput"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
)

func pgText(s string) pgtype.Text {
	return pgtype.Text{String: s, Valid: true}
}

func pgInt8(n int64) pgtype.Int8 {
	return pgtype.Int8{Int64: n, Valid: true}
}

func policyCheckIDs(policy engine.Policy) []string {
	ids := make([]string, 0, len(policy.Checks))
	for _, c := range policy.Checks {
		ids = append(ids, c.ID)
	}
	sort.Strings(ids)
	return ids
}

// lockHead serializes appends for org inside tx, matching events.Append and
// ingest's persist path.
func lockHead(ctx context.Context, tx pgx.Tx, org string) error {
	var seq int64
	var hash []byte
	var writer string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, org).
		Scan(&seq, &hash, &writer); err != nil {
		return fmt.Errorf("flow: lock head: %w", err)
	}
	return nil
}

// txBlobStore is a blob.Store that can also read and write blobs through the
// caller's transaction. Flow code calls these inside a transaction that holds
// the org head lock or a decision row lock; taking a second pool connection
// there can deadlock the pool when other jobs wait on the lock (for example
// decision.open workers on a 4-connection pool).
type txBlobStore interface {
	GetTx(ctx context.Context, tx pgx.Tx, org string, digest blob.Digest) ([]byte, error)
	PutTx(ctx context.Context, tx pgx.Tx, org string, data []byte) (blob.Digest, error)
}

// loadBlobTx reads a blob through tx. It refuses a store that cannot read
// transactionally instead of taking a second connection under a lock.
func (s *Service) loadBlobTx(ctx context.Context, tx pgx.Tx, org string, digest blob.Digest) ([]byte, error) {
	store, ok := s.blobs.(txBlobStore)
	if !ok {
		return nil, errors.New("flow: blob store does not support transactional reads")
	}
	return store.GetTx(ctx, tx, org, digest)
}

// putBlobTx stores a blob through tx for the same reason as loadBlobTx.
func (s *Service) putBlobTx(ctx context.Context, tx pgx.Tx, org string, data []byte) (blob.Digest, error) {
	store, ok := s.blobs.(txBlobStore)
	if !ok {
		return blob.Digest{}, errors.New("flow: blob store does not support transactional writes")
	}
	return store.PutTx(ctx, tx, org, data)
}

// inputBuiltForPolicy reports whether the pr.input manifest blob for
// inputHash was built for policyHash. The manifest is immutable and
// content-addressed; it is read through the caller's transaction so no second
// pool connection is taken while the caller holds the org head lock. A
// missing or undecodable manifest is not treated as a policy mismatch here:
// the decision still opens and check.run records its input_invalid verdict,
// preserving the existing fail-closed path for bad input blobs.
func (s *Service) inputBuiltForPolicy(ctx context.Context, tx pgx.Tx, org, inputHash, policyHash string) (bool, error) {
	if s.blobs == nil {
		return true, nil
	}
	digest, err := blob.ParseDigest(inputHash)
	if err != nil {
		return true, nil
	}
	raw, err := s.loadBlobTx(ctx, tx, org, digest)
	if err != nil {
		if errors.Is(err, blob.ErrNotFound) {
			return true, nil
		}
		return false, fmt.Errorf("flow: load input manifest: %w", err)
	}
	manifest, err := prinput.DecodeManifest(raw)
	if err != nil {
		return true, nil
	}
	return manifest.PolicyHash == policyHash, nil
}

// Enqueuer is an events.Projector on pr.input that inserts the next
// decision.open job in the same transaction. Register it only on the live
// event log, never on Replay.
type Enqueuer struct {
	Producer *queue.Client
}

// NewEnqueuer returns the pr.input projector.
func NewEnqueuer(producer *queue.Client) *Enqueuer {
	return &Enqueuer{Producer: producer}
}

// Types implements events.Projector.
func (e *Enqueuer) Types() []string { return []string{facts.TypePRInput} }

// Apply inserts decision.open for the ingested PR inside tx.
func (e *Enqueuer) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	var in facts.PRInput
	if err := facts.DecodePayload(ev.Body, []string{"repo", "pr", "head", "base", "input_hash", "complete", "readable", "reasons"}, &in); err != nil {
		return fmt.Errorf("pr.input payload: %w", err)
	}
	if err := facts.ValidatePRInput(in); err != nil {
		return fmt.Errorf("pr.input payload: %w", err)
	}
	if want := fmt.Sprintf("%s#%d", in.Repo, in.PR); ev.Subject != want {
		return fmt.Errorf("pr.input subject %q does not match payload %q", ev.Subject, want)
	}
	if e == nil || e.Producer == nil {
		return errors.New("flow: enqueuer producer is required")
	}
	if _, err := e.Producer.InsertTx(ctx, tx, DecisionOpenArgs{Org: ev.Org, Repo: in.Repo, PR: in.PR}, nil); err != nil {
		return fmt.Errorf("flow: enqueue decision.open: %w", err)
	}
	return nil
}

// LiveLog returns the live event log used by ingest (including the serve
// ingest receiver and reconciler): flow projections, key/roster/repo-identity
// projections and the pr.input enqueuer. Ingest writes repo.identified, so a
// log without keys.Projectors() would leave repo_identities empty and fail
// LoadRepoIndex closed.
func LiveLog(producer *queue.Client) *events.Log {
	ps := append([]events.Projector{}, Projectors()...)
	ps = append(ps, keys.Projectors()...)
	ps = append(ps, NewEnqueuer(producer))
	return events.NewLog(ps...)
}
