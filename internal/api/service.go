package api

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// MaxPageSize is the largest batch ListEvents returns at once.
const MaxPageSize = 500

// Page is one verified batch of event records and the cursor to resume after.
// Next is the last emitted seq, or the input cursor when Events is empty. Head
// is the org's current head seq and More reports whether events remain after
// this page.
type Page struct {
	Events []apigen.EventRecord
	Next   int64
	Head   int64
	More   bool
}

// Service is the single door for API handlers and future MCP tools. Every
// exported method takes a Principal and authorizes it before doing any work.
type Service struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewService returns a Service reading pool.
func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, now: time.Now}
}

func authorize(p Principal, required Scope) error {
	if p.Org == "" || p.TokenID == "" || !p.Scope.Valid() {
		return ErrUnauthenticated
	}
	if !p.Scope.Allows(required) {
		return ErrInsufficientScope
	}
	return nil
}

// CheckScope authorizes p for an operation requiring the given scope and
// revalidates p's token against the database in a read-only snapshot. It is
// the shared authorization gate for service methods and future MCP tools.
func (s *Service) CheckScope(ctx context.Context, p Principal, required Scope) error {
	if err := authorize(p, required); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("api: begin scope read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return s.revalidate(ctx, queries.New(tx), p, required)
}

func (s *Service) revalidate(ctx context.Context, q *queries.Queries, p Principal, required Scope) error {
	row, err := q.GetAPIToken(ctx, queries.GetAPITokenParams{OrgID: p.Org, TokenID: p.TokenID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthenticated
		}
		return fmt.Errorf("api: revalidate token: %w", err)
	}
	if err := checkTokenRow(row, s.now()); err != nil {
		return err
	}
	scope, err := ParseScope(row.Scope)
	if err != nil {
		return ErrUnauthenticated
	}
	if !scope.Allows(required) {
		return ErrInsufficientScope
	}
	return nil
}

// ListEvents returns verified events for p.Org with seq greater than after.
// Every row is checked against the hash chain before any row is returned; an
// invalid row returns ErrChainInvalid and no partial page. A cursor beyond the
// org's head returns ErrInvalidCursor.
func (s *Service) ListEvents(ctx context.Context, p Principal, after int64, limit int) (Page, error) {
	if err := authorize(p, ScopeRead); err != nil {
		return Page{}, err
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Page{}, fmt.Errorf("api: begin events read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)

	if err := s.revalidate(ctx, q, p, ScopeRead); err != nil {
		return Page{}, err
	}
	if after < 0 {
		return Page{}, ErrInvalidCursor
	}
	if limit <= 0 || limit > MaxPageSize {
		limit = MaxPageSize
	}

	head, err := q.GetHead(ctx, p.Org)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// A fresh org with no events has no head row. If events exist
			// without a head, the log is damaged.
			probe, perr := q.EventsPage(ctx, queries.EventsPageParams{OrgID: p.Org, Seq: 0, Limit: 1})
			if perr != nil {
				return Page{}, fmt.Errorf("api: probe events: %w", perr)
			}
			if len(probe) > 0 {
				return Page{}, ErrChainInvalid
			}
			if after != 0 {
				return Page{}, ErrInvalidCursor
			}
			return Page{Events: []apigen.EventRecord{}, Next: 0, Head: 0, More: false}, nil
		}
		return Page{}, fmt.Errorf("api: get head: %w", err)
	}
	if after > head.Seq {
		return Page{}, ErrInvalidCursor
	}

	var prev [32]byte
	if after > 0 {
		anchor, err := q.GetEvent(ctx, queries.GetEventParams{OrgID: p.Org, Seq: after})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return Page{}, ErrChainInvalid
			}
			return Page{}, fmt.Errorf("api: get anchor event: %w", err)
		}
		if len(anchor.PrevHash) != 32 || len(anchor.Hash) != 32 {
			return Page{}, ErrChainInvalid
		}
		var anchorPrev [32]byte
		copy(anchorPrev[:], anchor.PrevHash)
		if _, reason := events.VerifyRow(anchor, p.Org, after, anchorPrev); reason != "" {
			return Page{}, ErrChainInvalid
		}
		copy(prev[:], anchor.Hash)
	}

	rows, err := q.EventsPage(ctx, queries.EventsPageParams{
		OrgID: p.Org,
		Seq:   after,
		Limit: int32(limit),
	})
	if err != nil {
		return Page{}, fmt.Errorf("api: read events page: %w", err)
	}

	out := make([]apigen.EventRecord, 0, len(rows))
	expected := after + 1
	for _, row := range rows {
		ev, reason := events.VerifyRow(row, p.Org, expected, prev)
		if reason != "" {
			return Page{}, ErrChainInvalid
		}
		payload, ok := ev.Payload.(map[string]any)
		if !ok {
			return Page{}, ErrChainInvalid
		}
		out = append(out, apigen.EventRecord{
			V:        ev.V,
			Org:      ev.Org,
			Seq:      ev.Seq,
			At:       ev.At,
			Type:     ev.Type,
			Actor:    ev.Actor,
			Subject:  ev.Subject,
			Writer:   ev.Writer,
			Payload:  payload,
			PrevHash: hex.EncodeToString(ev.PrevHash[:]),
			Hash:     hex.EncodeToString(ev.Hash[:]),
		})
		prev = ev.Hash
		expected++
	}

	lastSeq := after
	if len(out) > 0 {
		lastSeq = out[len(out)-1].Seq
	}
	if lastSeq > head.Seq {
		return Page{}, ErrChainInvalid
	}
	if len(rows) < limit && lastSeq < head.Seq {
		// The log ended before the head row says it should.
		return Page{}, ErrChainInvalid
	}
	return Page{Events: out, Next: lastSeq, Head: head.Seq, More: lastSeq < head.Seq}, nil
}
