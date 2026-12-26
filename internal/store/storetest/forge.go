package storetest

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
)

// AppendForged appends drafts to the event log as writer with the events and
// event_heads triggers disabled, using an owner/superuser pool. Test-only: it
// builds rows that the writer/type trigger would refuse (for example a
// policy.version written by mc_worker) so loaders and projectors can be tested
// against rows that already exist in a log. The caller's org head advances to
// the new chain, and the events and event_heads triggers (all ENABLE ALWAYS)
// are restored to ENABLE ALWAYS before AppendForged returns.
func AppendForged(ctx context.Context, admin *pgxpool.Pool, org, writer string, drafts ...events.Draft) ([]events.Event, error) {
	if admin == nil {
		return nil, fmt.Errorf("storetest: admin pool is required")
	}
	tx, err := admin.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("storetest: begin forged append: %w", err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `
		ALTER TABLE public.events DISABLE TRIGGER ALL;
		ALTER TABLE public.event_heads DISABLE TRIGGER ALL;`); err != nil {
		return nil, fmt.Errorf("storetest: disable event triggers: %w", err)
	}

	var headSeq int64
	var headHash []byte
	var haveHead bool
	err = tx.QueryRow(ctx, `SELECT seq, hash FROM public.event_heads WHERE org_id = $1 FOR UPDATE`, org).Scan(&headSeq, &headHash)
	switch {
	case err == nil:
		haveHead = true
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return nil, fmt.Errorf("storetest: read event head: %w", err)
	}
	if haveHead && len(headHash) != 32 {
		return nil, fmt.Errorf("storetest: head hash has length %d", len(headHash))
	}
	var prev [32]byte
	if haveHead {
		copy(prev[:], headHash)
	}

	lastAt := time.Now().UTC().Truncate(time.Microsecond)
	out := make([]events.Event, 0, len(drafts))
	for _, d := range drafts {
		headSeq++
		at := d.At
		if at.IsZero() {
			at = lastAt
		}
		at = at.UTC().Truncate(time.Microsecond)
		body, err := events.CanonicalBody(events.Envelope{
			V:       events.Version,
			Org:     org,
			Seq:     headSeq,
			At:      at.Format(events.AtLayout),
			Type:    d.Type,
			Actor:   d.Actor,
			Subject: d.Subject,
			Writer:  writer,
			Payload: d.Payload,
		})
		if err != nil {
			return nil, fmt.Errorf("storetest: forge seq %d body: %w", headSeq, err)
		}
		decoded, err := events.Decode(body)
		if err != nil {
			return nil, fmt.Errorf("storetest: forge seq %d decode: %w", headSeq, err)
		}
		hash := events.Hash(prev, body)
		if _, err := tx.Exec(ctx, `
			INSERT INTO public.events (org_id, seq, at, type, actor, subject, writer, body, prev_hash, hash)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			org, headSeq, at, decoded.Type, decoded.Actor, decoded.Subject, decoded.Writer, body, prev[:], hash[:]); err != nil {
			return nil, fmt.Errorf("storetest: forge insert seq %d: %w", headSeq, err)
		}
		ev := events.Event{Envelope: decoded, Body: body, PrevHash: prev, Hash: hash}
		out = append(out, ev)
		prev = hash
		lastAt = at
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO public.event_heads (org_id, seq, hash, updated_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (org_id) DO UPDATE
		SET seq = EXCLUDED.seq, hash = EXCLUDED.hash, updated_at = EXCLUDED.updated_at`,
		org, headSeq, prev[:], lastAt); err != nil {
		return nil, fmt.Errorf("storetest: forge update head: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		ALTER TABLE public.events ENABLE ALWAYS TRIGGER events_before_insert;
		ALTER TABLE public.events ENABLE ALWAYS TRIGGER events_refuse_update_delete;
		ALTER TABLE public.events ENABLE ALWAYS TRIGGER events_refuse_truncate;
		ALTER TABLE public.event_heads ENABLE ALWAYS TRIGGER event_heads_guard_update_delete;
		ALTER TABLE public.event_heads ENABLE ALWAYS TRIGGER event_heads_guard_truncate;`); err != nil {
		return nil, fmt.Errorf("storetest: restore event triggers: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("storetest: commit forged append: %w", err)
	}
	return out, nil
}
