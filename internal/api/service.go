package api

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api/apigen"
	"github.com/bulkhead-labs/merge-checkers/internal/authz"
	"github.com/bulkhead-labs/merge-checkers/internal/blob"
	"github.com/bulkhead-labs/merge-checkers/internal/doctor"
	"github.com/bulkhead-labs/merge-checkers/internal/engine"
	"github.com/bulkhead-labs/merge-checkers/internal/enroll"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	gh "github.com/bulkhead-labs/merge-checkers/internal/github"
	"github.com/bulkhead-labs/merge-checkers/internal/proposals"
	"github.com/bulkhead-labs/merge-checkers/internal/queue"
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

// Options configures a Service. Tests inject a clock and producer; roles use
// NewService with options.
type Options struct {
	Now      func() time.Time
	Producer *queue.Client
	// Blobs is the content-addressed blob store for read endpoints that
	// render verified input content (getPRContent/explainHold detail). Nil
	// fails closed.
	Blobs blob.Store
	// DoctorClient and DoctorTokens are the existing GitHub read client and
	// signer doctor-purpose token source used by runDoctor. Nil fails closed.
	DoctorClient *gh.Client
	DoctorTokens doctor.TokenSource
	// DoctorAppID is the pinned GitHub App id for the doctor check-pin probe.
	DoctorAppID int64
	// Enroll registers the new key when a signed-in person adds one. Nil fails
	// closed.
	Enroll *enroll.Service
}

// Service is the single door for API handlers and future MCP tools. Every
// exported method takes a Principal and authorizes it before doing any work.
type Service struct {
	pool         *pgxpool.Pool
	now          func() time.Time
	producer     *queue.Client
	blobs        blob.Store
	doctorClient *gh.Client
	doctorTokens doctor.TokenSource
	doctorAppID  int64
	enroll       *enroll.Service
	addKeys      *addKeyStore
	denies       *pendingStore[engine.DenyAction]
	rejects      *pendingStore[engine.RejectAction]
}

// NewService returns a Service reading pool.
func NewService(pool *pgxpool.Pool) *Service {
	return NewServiceWithOptions(pool, Options{})
}

// NewServiceWithClock returns a Service using now for token and session
// expiry checks. Tests inject a clock; roles use NewService.
func NewServiceWithClock(pool *pgxpool.Pool, now func() time.Time) *Service {
	return NewServiceWithOptions(pool, Options{Now: now})
}

// NewServiceWithOptions returns a Service configured by opts.
func NewServiceWithOptions(pool *pgxpool.Pool, opts Options) *Service {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		pool: pool, now: now, producer: opts.Producer, blobs: opts.Blobs,
		doctorClient: opts.DoctorClient, doctorTokens: opts.DoctorTokens, doctorAppID: opts.DoctorAppID,
		enroll: opts.Enroll, addKeys: newAddKeyStore(defaultMaxAddKeys),
		denies:  newPendingStore[engine.DenyAction](),
		rejects: newPendingStore[engine.RejectAction](),
	}
}

func validatePrincipal(p Principal) error {
	switch p.Kind {
	case KindBearer:
		if p.Org == "" || p.TokenID == "" || !p.Scope.Valid() ||
			p.SessionID != "" || p.PersonID != "" || p.CredentialID != "" || !p.ExpiresAt.IsZero() ||
			len(p.Roles) != 0 {
			return ErrUnauthenticated
		}
		return nil
	case KindSession:
		if p.Org == "" || p.SessionID == "" || p.PersonID == "" || p.CredentialID == "" || p.ExpiresAt.IsZero() ||
			p.TokenID != "" || p.Scope != "" || len(p.Roles) == 0 {
			return ErrUnauthenticated
		}
		if facts.ValidateSessionID(p.SessionID) != nil || facts.ValidatePersonID(p.PersonID) != nil {
			return ErrUnauthenticated
		}
		if _, err := facts.ValidateCredentialID(p.CredentialID); err != nil {
			return ErrUnauthenticated
		}
		for _, role := range p.Roles {
			if !authz.IsBuiltInRole(role) {
				return ErrUnauthenticated
			}
		}
		return nil
	default:
		return ErrUnauthenticated
	}
}

// authorize admits a bearer whose token scope can carry perm or a session
// principal for a permissioned read/propose-start service method. Bearer
// principals keep the read/propose scope matrix; session role semantics are
// rechecked against verified facts in revalidate. PermissionNone is admitted
// only for session principals (session-only operations).
func authorize(p Principal, perm authz.Permission) error {
	if err := validatePrincipal(p); err != nil {
		return err
	}
	if perm != authz.PermissionNone && !perm.Valid() {
		return ErrInsufficientScope
	}
	switch p.Kind {
	case KindBearer:
		if perm == authz.PermissionNone || !ScopeAllowsPermission(p.Scope, perm) {
			return ErrInsufficientScope
		}
		return nil
	case KindSession:
		// #231 PR 1 keeps today's session rights: any verified session may
		// read, propose and request releases. The built-in role table in
		// internal/authz is defined and golden-tested but enforced from PR 3;
		// effective-admin permissions for #200 (backtest.run, settings.propose)
		// are decided in revalidate where verified policy facts and roles are
		// available.
		return nil
	default:
		return ErrUnauthenticated
	}
}

// authorizeSession admits only a session principal. Bearer tokens are refused
// on session-only operations.
func authorizeSession(p Principal) error {
	if err := validatePrincipal(p); err != nil {
		return err
	}
	if p.Kind != KindSession {
		return ErrInsufficientScope
	}
	return nil
}

// RequirePermission authorizes p for perm and revalidates p's token or session
// (with current verified roles) against the database in a read-only snapshot.
// It is the shared authorization gate for service methods, MCP tools and future
// backed backtest/settings callers (#200, #231).
func (s *Service) RequirePermission(ctx context.Context, p Principal, perm authz.Permission) error {
	if err := authorize(p, perm); err != nil {
		return err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("api: begin permission read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return s.requirePermission(ctx, tx, p, perm)
}

// requirePermission is the single permission decision shared by API, MCP and
// future backtest/settings callers (#200, #231): authorize the principal for
// perm and revalidate its token or session and current roles inside tx.
func (s *Service) requirePermission(ctx context.Context, tx pgx.Tx, p Principal, perm authz.Permission) error {
	if err := authorize(p, perm); err != nil {
		return err
	}
	return s.revalidate(ctx, tx, p, perm)
}

// sessionHasPermission applies the #231 PR 1 compatibility rules to a verified
// session's current roles. Today roles are admin and member and both keep
// today's rights for every existing operation (read, propose and
// release.request). Until #231 PR 3, #200's backtest.read is allowed for any
// signed-in person, while backtest.run and settings.propose require an
// effective admin of the current policy. Roles from internal/authz are not yet
// enforced for the existing operations.
func (s *Service) sessionHasPermission(ctx context.Context, tx pgx.Tx, p Principal, roles []string, perm authz.Permission) (bool, error) {
	if !perm.Valid() {
		return false, nil
	}
	switch perm {
	case authz.PermissionSettingsPropose, authz.PermissionBacktestRun:
		policy, _, err := facts.LatestPolicy(ctx, tx, p.Org)
		if err != nil {
			switch {
			case errors.Is(err, facts.ErrNotFound):
				return false, nil
			case errors.Is(err, facts.ErrInvalid):
				return false, ErrChainInvalid
			default:
				return false, fmt.Errorf("api: load policy for admin permission: %w", err)
			}
		}
		admins, _, err := proposals.EffectiveAdmins(ctx, tx, p.Org, policy, 0)
		if err != nil {
			if errors.Is(err, facts.ErrInvalid) || errors.Is(err, proposals.ErrInvalidAdmins) {
				return false, ErrChainInvalid
			}
			return false, fmt.Errorf("api: resolve effective admins: %w", err)
		}
		return slices.Contains(admins, p.PersonID), nil
	default:
		if len(roles) == 0 {
			return false, nil
		}
		for _, role := range roles {
			if !authz.IsBuiltInRole(role) {
				return false, nil
			}
		}
		return true, nil
	}
}

func (s *Service) revalidate(ctx context.Context, tx pgx.Tx, p Principal, perm authz.Permission) error {
	switch p.Kind {
	case KindBearer:
		if perm == authz.PermissionNone {
			return ErrInsufficientScope
		}
		q := queries.New(tx)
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
		if !ScopeAllowsPermission(scope, perm) {
			return ErrInsufficientScope
		}
		return nil
	case KindSession:
		got, view, err := loadSessionState(ctx, tx, p.Org, p.SessionID, nil, s.now())
		if err != nil {
			return err
		}
		if got.PersonID != p.PersonID || got.CredentialID != p.CredentialID || !got.ExpiresAt.Equal(p.ExpiresAt) {
			return ErrUnauthenticated
		}
		if perm == authz.PermissionNone {
			return nil
		}
		// Decide from the freshly verified roles, not the Principal copy, so a
		// role change is observed on the next request and mid-request writes
		// re-check after revalidation. (#231 PR 3 adds the org-lock re-check.)
		allowed, err := s.sessionHasPermission(ctx, tx, p, view.Person.Roles, perm)
		if err != nil {
			return err
		}
		if !allowed {
			return ErrForbidden
		}
		return nil
	default:
		return ErrUnauthenticated
	}
}

// ListEvents returns verified events for p.Org with seq greater than after.
// Every row is checked against the hash chain before any row is returned; an
// invalid row returns ErrChainInvalid and no partial page. A cursor beyond the
// org's head returns ErrInvalidCursor.
func (s *Service) ListEvents(ctx context.Context, p Principal, after int64, limit int) (Page, error) {
	if err := authorize(p, authz.PermissionAuditRead); err != nil {
		return Page{}, err
	}

	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return Page{}, fmt.Errorf("api: begin events read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	q := queries.New(tx)

	if err := s.requirePermission(ctx, tx, p, authz.PermissionAuditRead); err != nil {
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

// GetSession returns the current browser session built from verified facts. It
// accepts only a session principal.
func (s *Service) GetSession(ctx context.Context, p Principal) (apigen.Session, error) {
	if err := authorizeSession(p); err != nil {
		return apigen.Session{}, err
	}
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return apigen.Session{}, fmt.Errorf("api: begin session read: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	got, view, err := loadSessionState(ctx, tx, p.Org, p.SessionID, nil, s.now())
	if err != nil {
		return apigen.Session{}, err
	}
	if got.PersonID != p.PersonID || got.CredentialID != p.CredentialID || !got.ExpiresAt.Equal(p.ExpiresAt) {
		return apigen.Session{}, ErrUnauthenticated
	}
	return apigen.Session{
		Org:       p.Org,
		Person:    PersonFromFacts(got.PersonID, view.Person, view.Link),
		ExpiresAt: got.ExpiresAt,
	}, nil
}

// EndSession signs out a session by appending session.ended through the key
// event writer. It accepts only a session principal.
func (s *Service) EndSession(ctx context.Context, p Principal) error {
	if err := authorizeSession(p); err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("api: begin session end: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := s.requirePermission(ctx, tx, p, authz.PermissionNone); err != nil {
		return err
	}
	now := s.now().UTC()
	writer := keyWriterAt(now)
	if _, err := writer.EndSession(ctx, tx, p.Org, actorApp, p.SessionID); err != nil {
		return ErrUnauthenticated
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("api: commit session end: %w", err)
	}
	return nil
}
