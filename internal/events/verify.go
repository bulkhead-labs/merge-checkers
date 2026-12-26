package events

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Verification reason codes reported in Report.Reason and by the CLI.
const (
	ReasonSeqGap           = "seq_gap"
	ReasonPrevHashMismatch = "prev_hash_mismatch"
	ReasonHashMismatch     = "hash_mismatch"
	ReasonNotCanonical     = "not_canonical"
	ReasonInvalidBody      = "invalid_body"
	ReasonColumnMismatch   = "column_mismatch"
	ReasonHeadMissing      = "head_missing"
	ReasonTailTruncated    = "tail_truncated"
	ReasonHeadMismatch     = "head_mismatch"
)

const pageSize = 500

// Report is the result of verifying one org. Reason is empty when OK.
type Report struct {
	Org      string
	Events   int64
	Head     [32]byte
	FirstBad int64
	Reason   string
}

// OK reports whether the org's chain and head verified.
func (r Report) OK() bool { return r.Reason == "" }

// Verify verifies the chain and head of one org, or every org in events and
// event_heads when org is empty. Each org is read in a REPEATABLE READ,
// READ ONLY transaction so every page and the head come from one snapshot.
func Verify(ctx context.Context, pool *pgxpool.Pool, org string) ([]Report, error) {
	var orgs []string
	if org != "" {
		orgs = []string{org}
	} else {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, fmt.Errorf("events: begin verify transaction: %w", err)
		}
		var listErr error
		orgs, listErr = queries.New(tx).ListOrgs(ctx)
		_ = tx.Rollback(ctx)
		if listErr != nil {
			return nil, fmt.Errorf("events: list orgs: %w", listErr)
		}
	}

	reports := make([]Report, 0, len(orgs))
	for _, o := range orgs {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			return nil, fmt.Errorf("events: begin verify transaction: %w", err)
		}
		rep, verifyErr := scanOrg(ctx, tx, o, nil)
		_ = tx.Rollback(ctx)
		if verifyErr != nil {
			return nil, verifyErr
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

// VerifyOrg verifies one org's chain and head inside the caller's transaction
// snapshot. The caller owns tx and must begin it READ ONLY / REPEATABLE READ
// for snapshot consistency. Behavior matches Verify's per-org report.
func VerifyOrg(ctx context.Context, tx pgx.Tx, org string) (Report, error) {
	return scanOrg(ctx, tx, org, nil)
}

// HashRow is one verified-log entry's chain fields read from Postgres for
// lockstep comparison with a mirror. Hash and PrevHash are 32-byte hashes.
type HashRow struct {
	Seq      int64
	PrevHash [32]byte
	Hash     [32]byte
}

// ReadHashPage reads one bounded page of (seq, prev_hash, hash) rows for org
// with seq > afterSeq in ascending seq order from the caller's transaction
// snapshot. It returns at most limit rows and never event bodies.
func ReadHashPage(ctx context.Context, tx pgx.Tx, org string, afterSeq int64, limit int) ([]HashRow, error) {
	if limit < 1 || limit > pageSize {
		return nil, fmt.Errorf("events: hash page limit %d outside 1..%d", limit, pageSize)
	}
	rows, err := tx.Query(ctx, `
		SELECT seq, prev_hash, hash
		FROM public.events
		WHERE org_id = $1 AND seq > $2
		ORDER BY seq ASC
		LIMIT $3`, org, afterSeq, limit)
	if err != nil {
		return nil, fmt.Errorf("events: read hash page for org: %w", err)
	}
	defer rows.Close()
	var out []HashRow
	for rows.Next() {
		var seq int64
		var prev, hash []byte
		if err := rows.Scan(&seq, &prev, &hash); err != nil {
			return nil, fmt.Errorf("events: scan hash page for org: %w", err)
		}
		if len(prev) != 32 || len(hash) != 32 {
			return nil, fmt.Errorf("events: hash row has invalid hash length")
		}
		var row HashRow
		row.Seq = seq
		copy(row.PrevHash[:], prev)
		copy(row.Hash[:], hash)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("events: read hash page for org: %w", err)
	}
	return out, nil
}

// Replay streams the log for org through the verifying reader and applies
// projectors to each verified event. It appends nothing; the caller owns tx.
func Replay(ctx context.Context, tx pgx.Tx, org string, projectors ...Projector) error {
	if err := validateOrg(org); err != nil {
		return err
	}
	apply := func(ev Event) error {
		return applyProjectors(ctx, tx, ev, projectors)
	}
	rep, err := scanOrg(ctx, tx, org, apply)
	if err != nil {
		return err
	}
	if !rep.OK() {
		return fmt.Errorf("events: replay org failed at seq %d: %s", rep.FirstBad, rep.Reason)
	}
	if err := finalizeProjectors(ctx, tx, org, projectors, nil); err != nil {
		return err
	}
	return nil
}

// VerifyRow checks one stored event row against the expected org, sequence
// and previous hash. It returns the decoded Event with its exact bytes and
// chain hashes, and an empty reason when the row is valid; otherwise the
// returned reason is one of the Reason* codes. It performs the same checks as
// Verify/Replay for a single row and never returns a partial Event.
func VerifyRow(row queries.Event, wantOrg string, expectedSeq int64, prev [32]byte) (Event, string) {
	if row.Seq != expectedSeq {
		return Event{}, ReasonSeqGap
	}
	if row.OrgID != wantOrg {
		return Event{}, ReasonColumnMismatch
	}
	if len(row.PrevHash) != 32 || !bytes.Equal(row.PrevHash, prev[:]) {
		return Event{}, ReasonPrevHashMismatch
	}
	if len(row.Hash) != 32 {
		return Event{}, ReasonHashMismatch
	}
	var rowHash [32]byte
	copy(rowHash[:], row.Hash)
	if Hash(prev, row.Body) != rowHash {
		return Event{}, ReasonHashMismatch
	}
	env, err := Decode(row.Body)
	if err != nil {
		if errors.Is(err, ErrNotCanonical) {
			return Event{}, ReasonNotCanonical
		}
		return Event{}, ReasonInvalidBody
	}
	if !columnsMatch(row, env) {
		return Event{}, ReasonColumnMismatch
	}
	return Event{Envelope: env, Body: row.Body, PrevHash: prev, Hash: rowHash}, ""
}

// scanOrg walks the org's log in pages, checking each row and then the head.
// apply, when non-nil, runs for each verified row (used by Replay).
func scanOrg(ctx context.Context, tx pgx.Tx, org string, apply func(Event) error) (Report, error) {
	q := queries.New(tx)
	report := Report{Org: org}

	head, err := q.GetHead(ctx, org)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			report.Reason = ReasonHeadMissing
			return report, nil
		}
		return report, fmt.Errorf("events: get head for org: %w", err)
	}
	if len(head.Hash) != 32 {
		return report, fmt.Errorf("events: head hash has length %d", len(head.Hash))
	}
	copy(report.Head[:], head.Hash)

	expectedSeq := int64(1)
	var prev [32]byte
	for {
		rows, err := q.EventsPage(ctx, queries.EventsPageParams{
			OrgID: org,
			Seq:   expectedSeq - 1,
			Limit: pageSize,
		})
		if err != nil {
			return report, fmt.Errorf("events: read page for org: %w", err)
		}
		if len(rows) == 0 {
			break
		}
		for _, row := range rows {
			ev, reason := VerifyRow(row, org, expectedSeq, prev)
			if reason != "" {
				if reason == ReasonSeqGap {
					report.FirstBad = expectedSeq
				} else {
					report.FirstBad = row.Seq
				}
				report.Reason = reason
				return report, nil
			}
			if apply != nil {
				if err := apply(ev); err != nil {
					return report, err
				}
			}
			prev = ev.Hash
			expectedSeq++
			report.Events++
		}
	}

	lastSeq := expectedSeq - 1
	switch {
	case lastSeq < head.Seq:
		report.FirstBad = lastSeq + 1
		report.Reason = ReasonTailTruncated
	case lastSeq > head.Seq:
		report.FirstBad = head.Seq + 1
		report.Reason = ReasonHeadMismatch
	case !bytes.Equal(prev[:], head.Hash):
		report.FirstBad = lastSeq
		report.Reason = ReasonHeadMismatch
	}
	return report, nil
}

func columnsMatch(row queries.Event, env Envelope) bool {
	if row.OrgID != env.Org ||
		row.Seq != env.Seq ||
		row.Type != env.Type ||
		row.Actor != env.Actor ||
		row.Subject != env.Subject ||
		row.Writer != env.Writer {
		return false
	}
	at, err := parseAt(env.At)
	if err != nil {
		return false
	}
	return row.At.Equal(at)
}
