package events

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Log appends drafts to the event log and runs projectors in the same
// transaction.
type Log struct {
	// Clock supplies event timestamps when Draft.At is zero. Nil means time.Now.
	Clock func() time.Time
	// Projectors receive every appended event whose type they declare.
	Projectors []Projector
}

// NewLog returns a Log with the given projectors and the system clock.
func NewLog(projectors ...Projector) *Log {
	return &Log{Clock: time.Now, Projectors: projectors}
}

func (l *Log) now() time.Time {
	if l != nil && l.Clock != nil {
		return l.Clock()
	}
	return time.Now()
}

// Append appends drafts for org inside tx, building each envelope from the
// locked head row, inserting the event and running matching projectors. The
// caller must roll back tx when Append returns an error.
func (l *Log) Append(ctx context.Context, tx pgx.Tx, org string, drafts ...Draft) ([]Event, error) {
	if err := validateOrg(org); err != nil {
		return nil, err
	}

	// Hand-written with pgx because sqlc does not resolve the RETURNS TABLE
	// columns of the PL/pgSQL SECURITY DEFINER function mc_lock_head.
	var headSeq int64
	var headHash []byte
	var writer string
	if err := tx.QueryRow(ctx,
		`SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, org,
	).Scan(&headSeq, &headHash, &writer); err != nil {
		return nil, fmt.Errorf("events: lock head for org: %w", err)
	}
	if len(headHash) != 32 {
		return nil, fmt.Errorf("events: head hash has length %d", len(headHash))
	}
	var prev [32]byte
	copy(prev[:], headHash)

	q := queries.New(tx)
	out := make([]Event, 0, len(drafts))
	for _, d := range drafts {
		seq := headSeq + 1
		at := d.At
		if at.IsZero() {
			at = l.now()
		}
		at = at.UTC().Truncate(time.Microsecond)
		env := Envelope{
			V:       Version,
			Org:     org,
			Seq:     seq,
			At:      at.Format(AtLayout),
			Type:    d.Type,
			Actor:   d.Actor,
			Subject: d.Subject,
			Writer:  writer,
			Payload: d.Payload,
		}
		body, err := CanonicalBody(env)
		if err != nil {
			return nil, err
		}
		decoded, err := Decode(body)
		if err != nil {
			return nil, err
		}
		hash := Hash(prev, body)
		if err := q.InsertEvent(ctx, queries.InsertEventParams{
			OrgID:    org,
			Seq:      seq,
			At:       at,
			Type:     decoded.Type,
			Actor:    decoded.Actor,
			Subject:  decoded.Subject,
			Writer:   writer,
			Body:     body,
			PrevHash: prev[:],
			Hash:     hash[:],
		}); err != nil {
			return nil, fmt.Errorf("events: insert seq %d: %w", seq, err)
		}
		ev := Event{Envelope: decoded, Body: body, PrevHash: prev, Hash: hash}
		if err := applyProjectors(ctx, tx, ev, l.Projectors); err != nil {
			return nil, err
		}
		out = append(out, ev)
		headSeq = seq
		prev = hash
	}
	if err := finalizeProjectors(ctx, tx, org, l.Projectors, out); err != nil {
		return nil, err
	}
	return out, nil
}
