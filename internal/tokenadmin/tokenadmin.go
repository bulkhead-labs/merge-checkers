// Package tokenadmin issues, revokes and lists scoped API tokens through the
// real event log. It is host-side administration: only cmd/mc and the test
// helper internal/api/apitest may import it, and there is no HTTP, MCP or UI
// path that calls it.
package tokenadmin

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/api"
	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

// Actors recorded on api_token events.
const (
	ActorHostCLI = "host-cli"
	ActorTest    = "apitest"
)

// Status values reported by List.
const (
	StatusActive  = "active"
	StatusExpired = "expired"
	StatusRevoked = "revoked"
)

// ErrNotFound means the org has no token with the given id.
var ErrNotFound = errors.New("tokenadmin: token not found")

// ErrInvalidTokenID means a token id is not tok_ plus 32 lowercase hex chars.
var ErrInvalidTokenID = errors.New("tokenadmin: invalid token id")

// WrongRoleError means the database session is not mc_app.
type WrongRoleError struct{ Current string }

func (e *WrongRoleError) Error() string {
	return fmt.Sprintf("must connect as mc_app (connected as %q)", e.Current)
}

// RequireAppRole checks that the connection is authenticated as mc_app. Any
// other role is refused before a command appends or reads anything.
func RequireAppRole(ctx context.Context, pool *pgxpool.Pool) error {
	var current string
	if err := pool.QueryRow(ctx, `SELECT current_user`).Scan(&current); err != nil {
		return fmt.Errorf("tokenadmin: check current role: %w", err)
	}
	if current != store.RoleApp {
		return &WrongRoleError{Current: current}
	}
	return nil
}

// ValidTokenID reports whether id is tok_ followed by 32 lowercase hex chars.
func ValidTokenID(id string) bool {
	if len(id) != len("tok_")+32 || !strings.HasPrefix(id, "tok_") {
		return false
	}
	for i := len("tok_"); i < len(id); i++ {
		c := id[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Issued is the result of Issue. Token is the plaintext shown exactly once;
// it is never stored or logged.
type Issued struct {
	Token     string
	TokenID   string
	Org       string
	Scope     api.Scope
	Owner     string
	ExpiresAt time.Time
}

// Token is one row from List. It intentionally carries no hash and no
// plaintext.
type Token struct {
	TokenID   string
	Org       string
	Scope     api.Scope
	Owner     string
	CreatedAt time.Time
	ExpiresAt time.Time
	RevokedAt *time.Time
	Status    string
}

// Admin issues, revokes and lists API tokens. actor is recorded on the
// api_token events ("host-cli" for the CLI, "apitest" for tests).
type Admin struct {
	pool  *pgxpool.Pool
	actor string
	now   func() time.Time
}

// New returns an Admin using pool and recording actor on appended events.
func New(pool *pgxpool.Pool, actor string) (*Admin, error) {
	if pool == nil {
		return nil, errors.New("tokenadmin: database pool is required")
	}
	if actor == "" {
		return nil, errors.New("tokenadmin: actor is required")
	}
	return &Admin{pool: pool, actor: actor, now: time.Now}, nil
}

// Issue generates a fresh token, appends api_token.issued through the event
// log and TokenProjector, and returns the plaintext exactly once.
func (a *Admin) Issue(ctx context.Context, org string, scope api.Scope, owner string, ttl time.Duration) (Issued, error) {
	if !scope.Valid() {
		return Issued{}, fmt.Errorf("tokenadmin: invalid scope %q", scope)
	}
	if owner == "" || len(owner) > 128 || !utf8.ValidString(owner) {
		return Issued{}, errors.New("tokenadmin: owner must be 1-128 bytes of UTF-8")
	}
	if err := RequireAppRole(ctx, a.pool); err != nil {
		return Issued{}, err
	}
	plaintext, hash, err := api.GenerateToken()
	if err != nil {
		return Issued{}, err
	}
	tokenID, err := api.NewTokenID()
	if err != nil {
		return Issued{}, err
	}
	now := a.now().UTC()
	expiresAt := now.Add(ttl).Unix()
	if expiresAt <= 0 {
		return Issued{}, errors.New("tokenadmin: expiry must be after the Unix epoch")
	}
	log := events.NewLog(api.TokenProjector{})
	log.Clock = func() time.Time { return now }
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return Issued{}, fmt.Errorf("tokenadmin: begin issue tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := log.Append(ctx, tx, org, events.Draft{
		Type:    facts.TypeAPITokenIssued,
		Actor:   a.actor,
		Subject: tokenID,
		Payload: facts.APITokenIssued{
			TokenID:   tokenID,
			Scope:     string(scope),
			Owner:     owner,
			ExpiresAt: expiresAt,
			Hash:      hex.EncodeToString(hash[:]),
		},
	}); err != nil {
		return Issued{}, fmt.Errorf("tokenadmin: append api_token.issued: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Issued{}, fmt.Errorf("tokenadmin: commit issue: %w", err)
	}
	return Issued{
		Token:     plaintext,
		TokenID:   tokenID,
		Org:       org,
		Scope:     scope,
		Owner:     owner,
		ExpiresAt: time.Unix(expiresAt, 0).UTC(),
	}, nil
}

// Revoke appends api_token.revoked for tokenID. It locks the org head first
// so concurrent revocations serialize and a second revoke writes nothing.
// already is true when the token was already revoked.
func (a *Admin) Revoke(ctx context.Context, org, tokenID string) (already bool, err error) {
	if !ValidTokenID(tokenID) {
		return false, ErrInvalidTokenID
	}
	if err := RequireAppRole(ctx, a.pool); err != nil {
		return false, err
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("tokenadmin: begin revoke tx: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	// Lock the org head first; events.Log.Append re-enters mc_lock_head in
	// this transaction and re-reads the same (still locked) head.
	var seq int64
	var hash []byte
	var writer string
	if err := tx.QueryRow(ctx, `SELECT seq, hash, writer FROM public.mc_lock_head($1::text)`, org).Scan(&seq, &hash, &writer); err != nil {
		return false, fmt.Errorf("tokenadmin: lock head: %w", err)
	}
	row, err := queries.New(tx).GetAPIToken(ctx, queries.GetAPITokenParams{OrgID: org, TokenID: tokenID})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, fmt.Errorf("%w: token %s in org %q", ErrNotFound, tokenID, org)
		}
		return false, fmt.Errorf("tokenadmin: read token: %w", err)
	}
	if row.RevokedAt.Valid {
		return true, nil
	}
	log := events.NewLog(api.TokenProjector{})
	log.Clock = a.now
	if _, err := log.Append(ctx, tx, org, events.Draft{
		Type:    facts.TypeAPITokenRevoked,
		Actor:   a.actor,
		Subject: tokenID,
		Payload: facts.APITokenRevoked{TokenID: tokenID},
	}); err != nil {
		return false, fmt.Errorf("tokenadmin: append api_token.revoked: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("tokenadmin: commit revoke: %w", err)
	}
	return false, nil
}

// List returns every token for org, newest first, with active, expired or
// revoked status. The hash and plaintext are never returned.
func (a *Admin) List(ctx context.Context, org string) ([]Token, error) {
	if err := RequireAppRole(ctx, a.pool); err != nil {
		return nil, err
	}
	rows, err := queries.New(a.pool).ListAPITokens(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("tokenadmin: list tokens: %w", err)
	}
	now := a.now().UTC()
	out := make([]Token, 0, len(rows))
	for _, row := range rows {
		t := Token{
			TokenID:   row.TokenID,
			Org:       row.OrgID,
			Scope:     api.Scope(row.Scope),
			Owner:     row.Owner,
			CreatedAt: row.CreatedAt.UTC(),
			ExpiresAt: row.ExpiresAt.UTC(),
		}
		if row.RevokedAt.Valid {
			revoked := row.RevokedAt.Time.UTC()
			t.RevokedAt = &revoked
			t.Status = StatusRevoked
		} else if !row.ExpiresAt.After(now) {
			t.Status = StatusExpired
		} else {
			t.Status = StatusActive
		}
		out = append(out, t)
	}
	return out, nil
}
