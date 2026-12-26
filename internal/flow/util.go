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

// inputBuiltForPolicy reports whether the pr.input manifest blob for
// inputHash was built for policyHash. The manifest is immutable and
// content-addressed, so it can be read without the event transaction. A
// missing or undecodable manifest is not treated as a policy mismatch here:
// the decision still opens and check.run records its input_invalid verdict,
// preserving the existing fail-closed path for bad input blobs.
func (s *Service) inputBuiltForPolicy(ctx context.Context, org, inputHash, policyHash string) (bool, error) {
	if s.blobs == nil {
		return true, nil
	}
	digest, err := blob.ParseDigest(inputHash)
	if err != nil {
		return true, nil
	}
	raw, err := s.blobs.Get(ctx, org, digest)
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

// LiveLog returns the event log with flow projections and the pr.input
// enqueuer for ingest.
func LiveLog(producer *queue.Client) *events.Log {
	ps := Projectors()
	ps = append(ps, NewEnqueuer(producer))
	return events.NewLog(ps...)
}
