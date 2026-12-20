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
	return nil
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
			if row.Seq != expectedSeq {
				report.FirstBad = expectedSeq
				report.Reason = ReasonSeqGap
				return report, nil
			}
			if len(row.PrevHash) != 32 || !bytes.Equal(row.PrevHash, prev[:]) {
				report.FirstBad = row.Seq
				report.Reason = ReasonPrevHashMismatch
				return report, nil
			}
			if len(row.Hash) != 32 {
				report.FirstBad = row.Seq
				report.Reason = ReasonHashMismatch
				return report, nil
			}
			var rowHash [32]byte
			copy(rowHash[:], row.Hash)
			if got := Hash(prev, row.Body); got != rowHash {
				report.FirstBad = row.Seq
				report.Reason = ReasonHashMismatch
				return report, nil
			}
			env, err := Decode(row.Body)
			if err != nil {
				report.FirstBad = row.Seq
				if errors.Is(err, ErrNotCanonical) {
					report.Reason = ReasonNotCanonical
				} else {
					report.Reason = ReasonInvalidBody
				}
				return report, nil
			}
			if !columnsMatch(row, env) {
				report.FirstBad = row.Seq
				report.Reason = ReasonColumnMismatch
				return report, nil
			}
			if apply != nil {
				ev := Event{Envelope: env, Body: row.Body, PrevHash: prev, Hash: rowHash}
				if err := apply(ev); err != nil {
					return report, err
				}
			}
			prev = rowHash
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
