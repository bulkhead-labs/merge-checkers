package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/bulkhead-labs/merge-checkers/internal/events"
	"github.com/bulkhead-labs/merge-checkers/internal/facts"
	"github.com/bulkhead-labs/merge-checkers/internal/store/queries"
)

const (
	// TokenPrefix marks a Merge Checkers API token.
	TokenPrefix = "mct_"
	tokenBytes  = 32
	tokenLen    = len(TokenPrefix) + 43 // base64url without padding of 32 bytes
)

// GenerateToken returns a fresh random API token and its SHA-256 hash. The
// plaintext is never stored or logged by the API.
func GenerateToken() (string, [32]byte, error) {
	var raw [tokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, fmt.Errorf("api: generate token: %w", err)
	}
	plaintext := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	return plaintext, HashToken(plaintext), nil
}

// HashToken returns sha256(plaintext).
func HashToken(plaintext string) [32]byte {
	return sha256.Sum256([]byte(plaintext))
}

// NewTokenID returns a fresh non-secret token identifier used as the event
// subject and projection key.
func NewTokenID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("api: generate token id: %w", err)
	}
	return "tok_" + hex.EncodeToString(raw[:]), nil
}

// ParseToken validates the strict token format: mct_ followed by the canonical
// base64url encoding of 32 bytes. A malformed token is refused without any
// database lookup.
func ParseToken(raw string) ([32]byte, error) {
	if len(raw) != tokenLen || !strings.HasPrefix(raw, TokenPrefix) {
		return [32]byte{}, ErrUnauthenticated
	}
	suffix := raw[len(TokenPrefix):]
	decoded, err := base64.RawURLEncoding.DecodeString(suffix)
	if err != nil || len(decoded) != tokenBytes || base64.RawURLEncoding.EncodeToString(decoded) != suffix {
		return [32]byte{}, ErrUnauthenticated
	}
	return HashToken(raw), nil
}

// CredentialKind is the kind of API credential a Principal was built from.
type CredentialKind string

const (
	// KindBearer is a scoped API token (mct_).
	KindBearer CredentialKind = "bearer"
	// KindSession is a browser session behind the __Host-mc_session cookie.
	KindSession CredentialKind = "session"
)

// Principal is an authenticated API caller bound to one org and either a
// scoped API token (KindBearer) or a browser session (KindSession). A zero,
// incomplete or mixed principal is never accepted.
type Principal struct {
	Kind CredentialKind
	Org  string

	// Bearer credentials.
	TokenID string
	Scope   Scope

	// Session credentials. Roles are the person's verified roles loaded with
	// the session (sorted; #231 PR 1 defines the seven built-in roles but keeps
	// today's admin/member behavior).
	SessionID    string
	PersonID     string
	CredentialID string
	ExpiresAt    time.Time
	Roles        []string
}

// Authenticator authenticates bearer tokens against the api_tokens
// projection. It is separate from Service so every exported Service method
// takes a Principal and authorizes it.
type Authenticator struct {
	pool *pgxpool.Pool
	now  func() time.Time
}

// NewAuthenticator returns an Authenticator reading pool.
func NewAuthenticator(pool *pgxpool.Pool) *Authenticator {
	return NewAuthenticatorWithClock(pool, time.Now)
}

// NewAuthenticatorWithClock returns an Authenticator using now for expiry
// checks. Tests inject a clock; roles use NewAuthenticator.
func NewAuthenticatorWithClock(pool *pgxpool.Pool, now func() time.Time) *Authenticator {
	if now == nil {
		now = time.Now
	}
	return &Authenticator{pool: pool, now: now}
}

// Authenticate validates raw and returns its Principal. Missing, malformed,
// unknown, expired and revoked tokens all return ErrUnauthenticated.
func (a *Authenticator) Authenticate(ctx context.Context, raw string) (Principal, error) {
	hash, err := ParseToken(raw)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	row, err := queries.New(a.pool).GetAPITokenByHash(ctx, hash[:])
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Principal{}, ErrUnauthenticated
		}
		return Principal{}, fmt.Errorf("api: authenticate token: %w", err)
	}
	if err := checkTokenRow(row, a.now()); err != nil {
		return Principal{}, err
	}
	scope, err := ParseScope(row.Scope)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Kind: KindBearer, Org: row.OrgID, TokenID: row.TokenID, Scope: scope}, nil
}

func checkTokenRow(row queries.ApiToken, now time.Time) error {
	if row.RevokedAt.Valid {
		return ErrUnauthenticated
	}
	if !row.ExpiresAt.After(now) {
		return ErrUnauthenticated
	}
	return nil
}

// TokenProjector maintains the api_tokens projection from api_token.issued and
// api_token.revoked events. It is run inside the append transaction (and by
// Replay), so the table is rebuildable from the log.
type TokenProjector struct{}

// Types lists the events handled by the projector.
func (TokenProjector) Types() []string {
	return []string{facts.TypeAPITokenIssued, facts.TypeAPITokenRevoked}
}

// Apply updates api_tokens for one verified event.
func (TokenProjector) Apply(ctx context.Context, tx pgx.Tx, ev events.Event) error {
	if ev.Writer != facts.WriterApp {
		return fmt.Errorf("api: %s event writer %q is not %s", ev.Type, ev.Writer, facts.WriterApp)
	}
	q := queries.New(tx)
	switch ev.Type {
	case facts.TypeAPITokenIssued:
		var payload facts.APITokenIssued
		if err := facts.DecodePayload(ev.Body, []string{"token_id", "scope", "owner", "expires_at", "hash"}, &payload); err != nil {
			return fmt.Errorf("api: decode api_token.issued payload: %w", err)
		}
		if payload.TokenID == "" || payload.TokenID != ev.Subject || len(payload.TokenID) > 128 {
			return errors.New("api: api_token.issued token_id does not match subject")
		}
		scope, err := ParseScope(payload.Scope)
		if err != nil {
			return fmt.Errorf("api: api_token.issued: %w", err)
		}
		if payload.Owner == "" {
			return errors.New("api: api_token.issued owner is required")
		}
		if payload.ExpiresAt <= 0 {
			return errors.New("api: api_token.issued expires_at must be positive")
		}
		if len(payload.Hash) != 64 || payload.Hash != strings.ToLower(payload.Hash) {
			return errors.New("api: api_token.issued hash is not 64 lowercase hex characters")
		}
		hash, err := hex.DecodeString(payload.Hash)
		if err != nil || len(hash) != 32 {
			return errors.New("api: api_token.issued hash is not valid hex")
		}
		createdAt, err := time.Parse(events.AtLayout, ev.At)
		if err != nil {
			return fmt.Errorf("api: api_token.issued event time: %w", err)
		}
		if err := q.InsertAPIToken(ctx, queries.InsertAPITokenParams{
			OrgID:     ev.Org,
			TokenID:   payload.TokenID,
			Hash:      hash,
			Scope:     string(scope),
			Owner:     payload.Owner,
			CreatedAt: createdAt.UTC(),
			ExpiresAt: time.Unix(payload.ExpiresAt, 0).UTC(),
		}); err != nil {
			return fmt.Errorf("api: project api_token.issued: %w", err)
		}
	case facts.TypeAPITokenRevoked:
		var payload facts.APITokenRevoked
		if err := facts.DecodePayload(ev.Body, []string{"token_id"}, &payload); err != nil {
			return fmt.Errorf("api: decode api_token.revoked payload: %w", err)
		}
		if payload.TokenID == "" || payload.TokenID != ev.Subject {
			return errors.New("api: api_token.revoked token_id does not match subject")
		}
		revokedAt, err := time.Parse(events.AtLayout, ev.At)
		if err != nil {
			return fmt.Errorf("api: api_token.revoked event time: %w", err)
		}
		n, err := q.RevokeAPIToken(ctx, queries.RevokeAPITokenParams{
			OrgID:     ev.Org,
			TokenID:   payload.TokenID,
			RevokedAt: pgtype.Timestamptz{Time: revokedAt.UTC(), Valid: true},
		})
		if err != nil {
			return fmt.Errorf("api: project api_token.revoked: %w", err)
		}
		if n != 1 {
			return fmt.Errorf("api: api_token.revoked for unknown or already revoked token %q", payload.TokenID)
		}
	default:
		return fmt.Errorf("api: token projector does not handle event type %q", ev.Type)
	}
	return nil
}
